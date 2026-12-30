package buildkitproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/control"
	"github.com/codeswhat/sockguard/v3/app/internal/h2conn"
	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// errMessageTooLarge is returned by limitedReadCloser once a stream's
// cumulative bytes exceed its configured cap. It is a stream-local
// condition, never grounds for tearing down the whole tunnel — see
// bridge.forward's handling.
var errMessageTooLarge = errors.New("buildkitproxy: message exceeds configured size cap")

// bridgeLegs names the two connections a mediated tunnel bridges, already
// assigned to their h2c ROLE (not their client/daemon identity, which
// differs by endpoint — see the doc comments on Mediator.ServeGRPC/
// ServeSession): serverConn is where sockguard runs an HTTP/2 server
// (h2conn.Serve, accepting incoming streams as one *http.Request per stream),
// and clientConn is the connection sockguard sends outbound requests on via
// an HTTP/2 client (h2conn.NewClientConn's *http.ClientConn).
//
// For EndpointGRPC (POST /grpc): serverConn is the hijacked Docker-client
// connection (the client is the gRPC client dialing IN to sockguard),
// clientConn is sockguard's own dial to the daemon (the daemon is the gRPC
// server sockguard dials OUT to).
//
// For EndpointSession (POST /session), per the #185 synthesis's reversed
// roles: serverConn is sockguard's own dial to the daemon (buildkitd
// becomes the gRPC CLIENT, dialing calls in over that connection),
// clientConn is the hijacked Docker-client connection (the CLI runs the
// gRPC SERVER for Auth/Secrets/SSH/FileSync/FileSend/Upload on its side of
// that same hijacked connection).
type bridgeLegs struct {
	endpoint   Endpoint
	serverConn net.Conn
	clientConn net.Conn
}

// clientLegConn is the minimal surface bridge.forward and bridge.closeAll
// need from the client leg's HTTP/2 connection. *http.ClientConn satisfies
// this structurally in production; tests exercising forward()'s error
// handling (a genuine RoundTrip failure vs. a response-body copy failure vs.
// the size-cap path) use a hand-rolled fake instead of driving a real
// network round trip end to end, since those specific failure modes aren't
// reproducible deterministically over a live http.ClientConn.
type clientLegConn interface {
	RoundTrip(*http.Request) (*http.Response, error)
	Close() error
}

// bridge holds the per-tunnel state the routing handler (handleStream)
// closes over: which session this is, what policy/limits govern it, and the
// single client-leg connection every admitted stream is relayed through.
type bridge struct {
	legs     bridgeLegs
	session  *Session
	policy   Policy
	limits   Limits
	logger   *slog.Logger
	guard    *streamAbuseGuard
	registry *SessionRegistry

	// schemaDriftLimiter is where controlinfo.go's reportControlSchemaDrift
	// records which (table, field) pairs it has already warned about. It is
	// a field rather than a straight read of the package-level
	// controlSchemaDrift so that tests can give each bridge its own limiter
	// instead of sharing process-lifetime state across test runs; runBridge
	// defaults it to the package-level one whenever a caller passes nil, so
	// production behavior (one log line per distinct drift for the life of
	// the process) is unchanged.
	schemaDriftLimiter *schemaDriftLimiter

	clientLeg clientLegConn

	// credentialCalls is Phase 4's per-session credential-call counter — see
	// Limits.MaxCredentialCallsPerSession and forwardSessionMediated
	// (bridge_session.go) for what it bounds. atomic.Int64 rather than a
	// mutex-guarded int since concurrent HTTP/2 server handler goroutines (one
	// per stream) may all be admitting Auth/Secrets/SSH calls at once.
	credentialCalls atomic.Int64

	closeOnce sync.Once
	closeMu   sync.Mutex
	closeErr  error
}

// runBridge terminates legs.serverConn as h2c, dials legs.clientConn as an
// h2c client, and relays every admitted stream between them until the
// connection ends (gracefully or otherwise). It blocks until done. A
// non-nil return means the tunnel was torn down because of a protocol/
// transport-level failure — a Deny'd stream or a size-cap trip on an
// otherwise-healthy connection is NOT such a failure and does not produce a
// non-nil return (see bridge.forward and bridge.recordDeniedAndMaybeClose,
// which close early only once the DeniedStreamBudget itself is exceeded).
// registry is the same SessionRegistry session was opened from — Phase 3's
// forwardControlMediated consults it (via SessionKey, not session.ID; see
// SessionRegistry.OwnsRef's doc comment) to admit Control/Solve refs and
// check Control/Status ref ownership. driftLimiter is where
// reportControlSchemaDrift records which (table, field) pairs it has already
// warned about; a nil driftLimiter defaults to the package-level
// controlSchemaDrift, which is what every production caller passes so the
// warning stays deduplicated for the life of the process. Tests that need a
// limiter isolated from every other test (and from repeated runs of the same
// test) pass their own instead.
func runBridge(ctx context.Context, legs bridgeLegs, session *Session, policy Policy, limits Limits, logger *slog.Logger, registry *SessionRegistry, driftLimiter *schemaDriftLimiter) error {
	if driftLimiter == nil {
		driftLimiter = &controlSchemaDrift
	}
	b := &bridge{
		legs:               legs,
		session:            session,
		policy:             policy,
		limits:             limits,
		logger:             logger,
		guard:              newStreamAbuseGuard(limits),
		registry:           registry,
		schemaDriftLimiter: driftLimiter,
	}
	defer b.closeAll(nil)

	cc, err := h2conn.NewClientConn(legs.clientConn, nil)
	if err != nil {
		// Route this through closeAll/finalErr too, rather than returning
		// fmt.Errorf(...) directly: closeOnce still gives at-most-once
		// semantics (the deferred closeAll(nil) above is a no-op once this
		// call has already fired), and it keeps runBridge's error return
		// flowing through the single synchronized path finalErr provides —
		// see closeAll's doc comment for why a direct field read isn't safe.
		b.closeAll(fmt.Errorf("buildkitproxy: establish client leg: %w", err))
		return b.finalErr()
	}
	b.clientLeg = cc

	if err := h2conn.Serve(ctx, legs.serverConn, h2conn.ServerConfig{
		Handler:              http.HandlerFunc(b.handleStream),
		MaxConcurrentStreams: int(limits.MaxConcurrentStreams),
		IdleTimeout:          limits.IdleTimeout,
		ReadIdleTimeout:      limits.ReadIdleTimeout,
	}); err != nil {
		// A server that could not run (GODEBUG=http2server=0) is a fault, not
		// a graceful end: record it so runBridge returns it instead of nil.
		b.closeAll(fmt.Errorf("buildkitproxy: serve tunnel: %w", err))
	}

	return b.finalErr()
}

// closeAll closes both legs of the tunnel exactly once. err, if non-nil, is
// recorded as runBridge's return value — used for genuine protocol/transport
// failures per the #185 Phase 2 scope's fail-closed requirement ("any error
// in the bridge... must terminate the tunnel, never fall back to opaque
// proxying"). A nil err (the normal path, via runBridge's deferred call)
// just performs cleanup after a graceful end.
//
// closeAll is called from both runBridge's own goroutine (the deferred
// cleanup, and the early client-leg-handshake-failure path) and stream
// handler goroutines the HTTP/2 server spawns (recordDeniedAndMaybeClose,
// forward) — closeErr is guarded by closeMu, not just closeOnce, because closing
// legs.serverConn here and runBridge's h2conn.Serve call noticing that closure
// and returning are NOT themselves a synchronization point the Go memory
// model recognizes: without closeMu, runBridge reading closeErr after
// Serve returns would be a data race with a handler goroutine's write
// inside this closure. See finalErr, which every closeErr read must go
// through instead of touching the field directly.
func (b *bridge) closeAll(err error) {
	b.closeOnce.Do(func() {
		b.closeMu.Lock()
		b.closeErr = err
		b.closeMu.Unlock()
		if b.clientLeg != nil {
			_ = b.clientLeg.Close()
		}
		_ = b.legs.clientConn.Close()
		_ = b.legs.serverConn.Close()
	})
}

// finalErr returns the error closeAll recorded (nil if closeAll was never
// called, or was called with nil) — the only safe way to read closeErr once
// more than one goroutine may have touched it. See closeAll's doc comment.
func (b *bridge) finalErr() error {
	b.closeMu.Lock()
	defer b.closeMu.Unlock()
	return b.closeErr
}

// handleStream is the http.Handler net/http's HTTP/2 server invokes
// once per HTTP/2 stream on the server leg — one *http.Request per gRPC
// call, per the #185 synthesis's chosen bridging granularity (see
// registry.go's package doc). It classifies the call's fully-qualified
// method through the Phase 1 registry, then — for a Mediate or Passthrough
// category — checks whether this request's Policy actually turned that
// category on (Policy.Allowed; see its doc comment for why this is a
// separate, necessary gate). A call that clears both checks is relayed
// byte-for-byte to the client leg with no message-content decision (Phase
// 2's scope) unless it is one of the Mediate methods with a dispatcher of
// its own: Control's Solve/Status decode their request
// (forwardControlMediated), Control's Info/ListWorkers rewrite their
// response (forwardControlInfoMediated), and the Session-endpoint methods —
// Auth, Secrets, SSH, FileSync, FileSend, Upload — get their own per-message
// mediation from Phases 4-5. Only the gRPC health checks are left on the
// plain relay.
func (b *bridge) handleStream(w http.ResponseWriter, r *http.Request) {
	// These streams arrive on the connection after a 101 upgrade, so the
	// serve chain's carrier layer never saw their headers. Drop the client
	// credential here, before any forwarder clones the headers upstream.
	headercredential.Extract(r.Header)
	headercredential.StripTrailer(r.Trailer)
	service, method, ok := ParseGRPCPath(r.URL.Path)
	if !ok {
		writeGRPCStatus(w, grpcCodeUnimplemented, "malformed gRPC method path")
		b.audit("", "", Deny, "buildkit_protocol_error")
		b.recordDeniedAndMaybeClose()
		return
	}

	disposition := Classify(b.legs.endpoint, service, method)
	switch disposition {
	case Mediate, Passthrough:
		if !b.policy.Allowed(b.legs.endpoint, service, method) {
			// The method's CATEGORY is eligible for mediation (Classify), but
			// this operator's policy never turned it on (Policy.Allowed) —
			// see policy.go's Allowed doc comment for why this is a separate,
			// necessary gate rather than duplicate denial.
			writeGRPCStatus(w, grpcCodePermissionDenied, fmt.Sprintf("%s/%s is not enabled by this profile's request_body.buildkit policy", service, method))
			b.audit(service, method, Deny, "buildkit_policy_denied")
			b.recordDeniedAndMaybeClose()
			return
		}
		b.forwardAdmitted(w, r, service, method, disposition)
	default:
		// Deny, and (defensively) anything Classify might ever return that
		// isn't Mediate/Passthrough — fail closed rather than assume a new
		// Disposition value is safe to forward.
		writeGRPCStatus(w, grpcCodePermissionDenied, fmt.Sprintf("%s/%s is denied by sockguard's BuildKit mediation policy", service, method))
		b.audit(service, method, Deny, "buildkit_method_denied")
		b.recordDeniedAndMaybeClose()
	}
}

func (b *bridge) forwardAdmitted(w http.ResponseWriter, r *http.Request, service, method string, disposition Disposition) {
	switch disposition {
	case Passthrough:
		b.audit(service, method, Passthrough, "")
		b.forward(w, r, service, method)
	case Mediate:
		if isGatewayMediatedMethod(b.legs.endpoint, service, method) {
			b.forwardGatewayMediated(w, r, method)
			return
		}
		if isControlMediatedMethod(b.legs.endpoint, service, method) {
			// Phase 3: Control/Solve and Control/Status get per-message
			// decode/policy mediation instead of Phase 2's byte-verbatim
			// relay — forwardControlMediated audits its own outcome (Mediate
			// on admit, Deny with a specific reason on any check failure),
			// so it is NOT also audited generically below.
			b.forwardControlMediated(w, r, service, method)
			return
		}
		if isControlResponseFilteredMethod(b.legs.endpoint, service, method) {
			// Control/Info and Control/ListWorkers mediate the RESPONSE
			// rather than the request — forwardControlInfoMediated
			// (controlinfo.go) audits its own outcome, same convention as
			// forwardControlMediated above.
			b.forwardControlInfoMediated(w, r, service, method)
			return
		}
		if isSessionMediatedMethod(b.legs.endpoint, service, method) {
			// Phase 4: Auth/Secrets/SSH get their own per-message decode/
			// policy mediation instead of the plain byte-verbatim relay below
			// — forwardSessionMediated audits its own outcome, so it is NOT
			// also audited generically here.
			b.forwardSessionMediated(w, r, service, method)
			return
		}
		if isStreamMediatedMethod(b.legs.endpoint, service, method) {
			// Phase 5: FileSync/FileSend/Upload get per-message streaming
			// decode/policy mediation instead of Phase 2's byte-verbatim
			// relay -- forwardStreamMediated (streammediation.go) audits its
			// own outcome, same convention as forwardControlMediated above.
			b.forwardStreamMediated(w, r, service, method)
			return
		}
		writeGRPCStatus(w, grpcCodeInternal, "internal routing error")
		b.audit(service, method, Deny, "buildkit_internal_error")
		b.recordDeniedAndMaybeClose()
	default:
		writeGRPCStatus(w, grpcCodeInternal, "internal routing error")
		b.audit(service, method, Deny, "buildkit_internal_error")
		b.recordDeniedAndMaybeClose()
	}
}

// recordDeniedAndMaybeClose records a Deny/protocol-error stream against the
// connection's abuse budget and tears the whole tunnel down once that budget
// is exceeded — see Limits' doc comment for why a burst of denials is
// itself an abuse signal on a connection that should almost never produce
// one.
func (b *bridge) recordDeniedAndMaybeClose() {
	if b.guard.recordDenied() {
		b.logger.Warn("buildkit: denied-stream budget exceeded; terminating tunnel",
			"endpoint", b.legs.endpoint.String(), "session_id", b.session.ID)
		b.closeAll(errors.New("buildkitproxy: denied-stream abuse budget exceeded"))
	}
}

// streamEnded reports whether err came from this one stream ending: its caller
// canceled it (RST_STREAM), or the frontend build it belongs to was canceled,
// finished or ran out of time. Only this stream is over then, so the tunnel's
// other calls keep running. buildkitd cancels an in-flight health Check this
// way in normal use. A caller that is still listening gets a gRPC status, as a
// trailer when responded is true.
func (b *bridge) streamEnded(w http.ResponseWriter, r *http.Request, service, method string, responded bool, err error) bool {
	ctxErr := r.Context().Err()
	if ctxErr == nil {
		return false
	}
	code, message := grpcCodeCanceled, "BuildKit call or its build was canceled"
	if errors.Is(ctxErr, context.DeadlineExceeded) {
		code, message = grpcCodeDeadlineExceeded, "BuildKit call or its build ran out of time"
	}
	if responded {
		writeGRPCTrailerStatus(w, code, message)
	} else {
		writeGRPCStatus(w, code, message)
	}
	b.logger.Debug("buildkit: stream ended early",
		"error", logging.SafeString(err.Error()), "service", logging.SafeString(service), "method", logging.SafeString(method),
		"endpoint", b.legs.endpoint.String(), "session_id", b.session.ID)
	return true
}

// forward relays one admitted (Mediate or Passthrough) stream to the client
// leg, preserving original request/response bytes verbatim — no protobuf
// decode/re-encode on this path (Phase 2 scope, and still true for every
// Phase 3+ method that isn't Control/Solve or Control/Status). It is a thin
// wrapper over forwardWithBody using the stream's own r.Body unmodified;
// forwardControlMediated instead supplies an already-buffered, already
// policy-checked body (the exact bytes readUnaryGRPCMessage read) once its
// own decode/policy checks pass.
func (b *bridge) forward(w http.ResponseWriter, r *http.Request, service, method string) {
	b.forwardWithBody(w, r, service, method, r.Body)
}

// forwardWithBody does forward's actual relay work against an explicit body
// rather than always r.Body — see forward's doc comment for why.  A genuine
// RoundTrip/transport failure tears the whole tunnel down (fail-closed). A
// stream whose own context ended goes alone (see streamEnded), and a
// size-cap trip on either direction ends only this stream with a
// RESOURCE_EXHAUSTED gRPC status, since an oversized single message is a
// per-RPC condition, not evidence the connection itself is compromised.
func (b *bridge) forwardWithBody(w http.ResponseWriter, r *http.Request, service, method string, body io.ReadCloser) {
	host := r.Host
	if host == "" {
		host = "buildkitd"
	}

	outReq := &http.Request{
		Method:        r.Method,
		URL:           &url.URL{Scheme: "http", Host: host, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery},
		Proto:         "HTTP/2.0",
		ProtoMajor:    2,
		ProtoMinor:    0,
		Header:        r.Header.Clone(),
		Host:          host,
		Body:          newLimitedReadCloser(body, b.limits.MaxMessageBytes),
		ContentLength: -1,
	}

	// Carry the inbound stream's context onto the outgoing leg so a client
	// disconnect cancels the daemon-side RoundTrip too, the way
	// httputil.ReverseProxy propagates its inbound request context — a
	// struct-literal http.Request otherwise defaults to context.Background().
	resp, err := b.clientLeg.RoundTrip(outReq.WithContext(r.Context()))
	if err != nil {
		if errors.Is(err, errMessageTooLarge) {
			writeGRPCStatus(w, grpcCodeResourceExhausted, "request message exceeds sockguard's size cap")
			b.audit(service, method, Deny, "buildkit_message_too_large")
			return
		}
		if b.streamEnded(w, r, service, method, false, err) {
			return
		}
		b.logger.Warn("buildkit: forwarding stream failed; terminating tunnel",
			"error", logging.SafeString(err.Error()), "service", logging.SafeString(service), "method", logging.SafeString(method),
			"endpoint", b.legs.endpoint.String(), "session_id", b.session.ID)
		b.audit(service, method, Deny, "buildkit_protocol_error")
		b.closeAll(fmt.Errorf("buildkitproxy: forward %s/%s: %w", service, method, err))
		return
	}
	defer func() { _ = resp.Body.Close() }()

	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)

	var copyErr error
	if b.perFrameResponseCap(service, method) {
		// Control/Status is a server-streaming RPC whose messages carry build
		// logs for as long as the build runs, so it gets a per-message cap
		// rather than the cumulative one every other stream is held to.
		copyErr = relayGRPCFramesPerMessageCap(flushWriter{w}, resp.Body, b.limits.MaxMessageBytes)
	} else {
		limitedBody := newLimitedReadCloser(resp.Body, b.limits.MaxMessageBytes)
		_, copyErr = io.Copy(flushWriter{w}, limitedBody)
	}

	switch {
	case errors.Is(copyErr, errMessageTooLarge):
		writeGRPCTrailerStatus(w, grpcCodeResourceExhausted, "response message exceeds sockguard's size cap")
		b.audit(service, method, Deny, "buildkit_message_too_large")
	case errors.Is(copyErr, errStreamFrameProtocolError):
		// A truncated frame is a per-stream condition like an oversized one:
		// end this stream with a status and leave the tunnel's other streams
		// alone.
		writeGRPCTrailerStatus(w, grpcCodeInternal, "malformed BuildKit gRPC stream framing")
		b.audit(service, method, Deny, "buildkit_protocol_error")
	case copyErr != nil:
		if b.streamEnded(w, r, service, method, true, copyErr) {
			return
		}
		b.logger.Warn("buildkit: relaying stream response failed; terminating tunnel",
			"error", logging.SafeString(copyErr.Error()), "service", logging.SafeString(service), "method", logging.SafeString(method),
			"endpoint", b.legs.endpoint.String(), "session_id", b.session.ID)
		b.audit(service, method, Deny, "buildkit_protocol_error")
		b.closeAll(fmt.Errorf("buildkitproxy: relay %s/%s response: %w", service, method, copyErr))
	default:
		for k, vv := range resp.Trailer {
			for _, v := range vv {
				w.Header().Add(http.TrailerPrefix+k, v)
			}
		}
	}
}

// perFrameResponseCap reports whether service/method's response is capped per
// gRPC message rather than cumulatively: Control/Status on the gRPC endpoint.
func (b *bridge) perFrameResponseCap(service, method string) bool {
	return b.legs.endpoint == EndpointGRPC && service == "moby.buildkit.v1.Control" && method == "Status"
}

// isControlMediatedMethod reports whether service/method on endpoint is one
// of Phase 3's two per-message-mediated Control RPCs — the only methods
// handleStream routes through forwardControlMediated instead of the plain
// byte-verbatim forward. Both are already Classify()'d Mediate and (by the
// time this is consulted) already passed Policy.Allowed — this function
// only decides which forwarding STRATEGY an already-admitted call uses.
func isControlMediatedMethod(endpoint Endpoint, service, method string) bool {
	if endpoint != EndpointGRPC || service != "moby.buildkit.v1.Control" {
		return false
	}
	return method == "Solve" || method == "Status"
}

// forwardControlMediated is Phase 3 (issue #185)'s per-message mediation
// path for Control/Solve and Control/Status: buffer the client's single gRPC
// request message (readUnaryGRPCMessage), decode it with the vendored
// buildkitproto stubs, run policy checks (evaluateSolveRequest /
// evaluateStatusRequest, plus Status's ref-ownership check below), and only
// on admission namespace Ref and Solve.Session before forwarding.
// All other protobuf wire bytes stay original, including LLB operation bytes.
// Every denial
// path here ends the STREAM only (a per-stream gRPC status plus
// recordDeniedAndMaybeClose's soft connection-abuse budget), matching the
// task's fail-closed granularity: "per-stream policy/decode failure -> gRPC
// status on that stream only, session survives."
func (b *bridge) forwardControlMediated(w http.ResponseWriter, r *http.Request, service, method string) {
	_, payload, err := readUnaryGRPCMessage(r.Body, b.limits.MaxMessageBytes)
	if err != nil {
		if errors.Is(err, errGRPCFrameRead) && b.streamEnded(w, r, service, method, false, err) {
			return
		}
		if errors.Is(err, errMessageTooLarge) {
			// Mirrors forward()'s own size-cap handling: a size-cap trip is a
			// per-RPC condition, not evidence of connection-level abuse, so
			// it is audited but not counted against recordDeniedAndMaybeClose
			// (see Limits' doc comment).
			writeGRPCStatus(w, grpcCodeResourceExhausted, "request message exceeds sockguard's size cap")
			b.audit(service, method, Deny, "buildkit_message_too_large")
			return
		}
		writeGRPCStatus(w, grpcCodeInvalidArgument, "malformed BuildKit gRPC request framing")
		b.audit(service, method, Deny, "buildkit_protocol_error")
		b.recordDeniedAndMaybeClose()
		return
	}

	var (
		d        *mediationDenial
		ref      string
		solveReq *control.SolveRequest
	)
	switch method {
	case "Solve":
		solveReq, d = evaluateSolveRequest(payload, b.policy)
		if d == nil {
			d = applySolveImageOwnership(r.Context(), solveReq, b.policy)
			if d == nil && b.policy.ImageOwnership.Owner != "" {
				payload, err = proto.Marshal(solveReq)
				if err != nil {
					d = imageOwnershipDenial()
				}
			}
		}
		if solveReq != nil {
			ref = solveReq.GetRef()
		}
	case "Status":
		var req *control.StatusRequest
		req, d = evaluateStatusRequest(payload)
		if d == nil && !b.registry.OwnsRef(b.session.Key, req.GetRef()) {
			// Buildx opens Status concurrently with its Solve, so the Status
			// can arrive before the Solve's ref is admitted. Wait briefly for
			// that admission in every mode, not only under owner isolation.
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			admitted := b.registry.waitForRef(ctx, b.session.Key, req.GetRef())
			cancel()
			if !admitted {
				if b.streamEnded(w, r, service, method, false, ctx.Err()) {
					return
				}
				d = deny(grpcCodePermissionDenied, "buildkit_ref_not_owned", "this ref does not belong to an admitted Solve for this client/profile")
			}
		}
		if req != nil {
			ref = req.GetRef()
		}
	default:
		// Unreachable today — isControlMediatedMethod only routes Solve and
		// Status here — but if it and this switch ever drift (a method added
		// to one and not the other), fail CLOSED rather than fall through
		// with d and ref left at their zero values, which would forward the
		// message with ZERO policy evaluation in a package whose entire
		// identity is default-deny. See grpcCodeInternal's doc comment.
		d = deny(grpcCodeInternal, "buildkit_internal_error", "internal routing error")
	}

	if d != nil {
		writeGRPCStatus(w, d.code, d.message)
		b.audit(service, method, Deny, d.reasonCode)
		b.recordDeniedAndMaybeClose()
		return
	}

	daemonSession := ""
	if solveReq != nil {
		daemonSession = b.registry.daemonSessionID(b.session.Key, solveReq.GetSession())
	}
	frame, err := controlRefFrame(payload, daemonBuildRef(b.session.Key, ref), daemonSession, b.limits.MaxMessageBytes)
	if err != nil {
		if errors.Is(err, errMessageTooLarge) {
			writeGRPCStatus(w, grpcCodeResourceExhausted, "namespaced request exceeds sockguard's size cap")
			b.audit(service, method, Deny, "buildkit_message_too_large")
			return
		}
		writeGRPCStatus(w, grpcCodeInvalidArgument, "malformed BuildKit control ref")
		b.audit(service, method, Deny, "buildkit_protocol_error")
		b.recordDeniedAndMaybeClose()
		return
	}

	if method == "Solve" {
		if b.policy.Control.Solve.AllowFrontendGateway && solveReq.GetFrontend() == "" && solveReq.Definition == nil {
			gatewayPolicy := b.policy
			gatewayPolicy.ImageOwnership.RequireConfig = hasImageExporter(solveReq)
			g, denied := b.registry.beginGatewayBuild(r.Context(), b.session, ref, solveReq.GetSession(), gatewayPolicy)
			if denied != nil {
				writeGRPCStatus(w, denied.code, denied.message)
				b.audit(service, method, Deny, denied.reasonCode)
				if denied.code != grpcCodeResourceExhausted {
					b.recordDeniedAndMaybeClose()
				}
				return
			}
			defer b.registry.endGatewayBuild(g)
			r = r.WithContext(g.ctx)
		}
		switch b.registry.admitSolve(
			b.session,
			solveReq.GetSession(),
			ref,
			solveUploadKeys(solveReq),
			b.limits.MaxRefsPerSession,
			b.limits.MaxUploadKeysPerSession,
		) {
		case solveAdmissionSucceeded:
		case solveAdmissionRefLimitExceeded:
			writeGRPCStatus(w, grpcCodeResourceExhausted, "too many concurrent BuildKit solve refs admitted for this client")
			b.audit(service, method, Deny, "buildkit_ref_limit_exceeded")
			b.recordDeniedAndMaybeClose()
			return
		case solveAdmissionUploadLimitExceeded:
			writeGRPCStatus(w, grpcCodeResourceExhausted, "too many BuildKit upload-session contexts named by this Solve for this client")
			b.audit(service, method, Deny, "buildkit_upload_key_limit_exceeded")
			b.recordDeniedAndMaybeClose()
			return
		case solveAdmissionSessionIDMissing:
			writeGRPCStatus(w, grpcCodeInvalidArgument, "BuildKit Solve requires a correlated client session")
			b.audit(service, method, Deny, "buildkit_session_mismatch")
			b.recordDeniedAndMaybeClose()
			return
		case solveAdmissionSessionIDInvalid, solveAdmissionRefInvalid, solveAdmissionUploadIDInvalid:
			writeGRPCStatus(w, grpcCodeInvalidArgument, "BuildKit Solve contains an invalid persistent identifier")
			b.audit(service, method, Deny, "buildkit_protocol_error")
			b.recordDeniedAndMaybeClose()
			return
		case solveAdmissionSessionLimitExceeded:
			writeGRPCStatus(w, grpcCodeResourceExhausted, "too many distinct BuildKit session identifiers admitted on this tunnel")
			b.audit(service, method, Deny, "buildkit_session_limit_exceeded")
			b.recordDeniedAndMaybeClose()
			return
		default:
			writeGRPCStatus(w, grpcCodeInternal, "BuildKit session closed during Solve admission")
			b.audit(service, method, Deny, "buildkit_internal_error")
			b.recordDeniedAndMaybeClose()
			return
		}
	}

	b.audit(service, method, Mediate, "")
	b.forwardWithBody(w, r, service, method, io.NopCloser(bytes.NewReader(frame)))
}

// audit emits the #185 synthesis's buildkit_rpc audit event: one line per
// gRPC call carried inside the mediated tunnel. reasonCode is empty for an
// admitted (Mediate/Passthrough) call — only denials and errors carry one of
// the synthesis's low-cardinality reason codes. Never logs message content,
// credentials, or secret/SSH identifiers raw — this event carries only
// method identity and the routing decision, plus whatever extra attrs a
// caller supplies. extra is Phase 4's addition (bridge_session.go's
// forwardAuthMediated/forwardSecretsMediated/forwardCheckAgent/
// forwardSSHAgentStream): a registry host (low-cardinality, safe to log raw)
// or a secret/SSH agent ID hashed via shortHash (never raw) — every other
// caller in this package passes none, which is a no-op append.
func (b *bridge) audit(service, method string, disposition Disposition, reasonCode string, extra ...slog.Attr) {
	attrs := []slog.Attr{
		slog.String("event", "buildkit_rpc"),
		slog.String("endpoint", b.legs.endpoint.String()),
		slog.Uint64("session_id", b.session.ID),
		slog.String("profile", logging.SafeString(b.session.Profile)),
		slog.String("service", logging.SafeString(service)),
		slog.String("method", logging.SafeString(method)),
		slog.String("disposition", disposition.String()),
	}
	if reasonCode != "" {
		attrs = append(attrs, slog.String("reason_code", reasonCode))
	}
	attrs = append(attrs, extra...)
	level := slog.LevelDebug
	if disposition == Deny {
		level = slog.LevelInfo
	}
	b.logger.LogAttrs(context.Background(), level, "buildkit gRPC call routed", attrs...)
}

// flushWriter wraps an http.ResponseWriter so every Write flushes
// immediately, matching sockguard's existing FlushInterval:-1 convention
// (internal/proxy.NewWithTransport) for streaming endpoints — a mediated
// BuildKit stream is exactly that, and gRPC's framing already provides its
// own message boundaries so buffering here would only add latency, never
// throughput.
type flushWriter struct {
	w http.ResponseWriter
}

func (f flushWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if fl, ok := f.w.(http.Flusher); ok {
		fl.Flush()
	}
	return n, err
}

// limitedReadCloser caps the cumulative bytes read from r at limit,
// returning errMessageTooLarge once that many bytes are EXCEEDED — a body of
// exactly limit bytes must still reach the underlying reader's own io.EOF
// cleanly, never errMessageTooLarge. remaining tracks bytes still allowed,
// but Read buffers one byte past it (following the same technique as the
// stdlib's http.MaxBytesReader) so a single Read can distinguish "the
// underlying reader stopped at exactly the cap" from "there was at least one
// more byte beyond it" without needing a lookahead Read of its own. A limit
// <= 0 disables the cap (returns r unchanged).
type limitedReadCloser struct {
	r         io.ReadCloser
	remaining int64
}

func newLimitedReadCloser(r io.ReadCloser, limit int64) io.ReadCloser {
	if limit <= 0 || r == nil {
		return r
	}
	return &limitedReadCloser{r: r, remaining: limit}
}

func (l *limitedReadCloser) Read(p []byte) (int, error) {
	// Compare by subtraction: l.remaining+1 overflows to math.MinInt64 when
	// the cap is math.MaxInt64, and p[:l.remaining+1] would panic. The slice
	// below is only reached when len(p)-1 > remaining, which bounds
	// remaining+1 <= len(p), so the addition there cannot overflow.
	if int64(len(p))-1 > l.remaining {
		p = p[:l.remaining+1]
	}
	n, err := l.r.Read(p)

	if int64(n) <= l.remaining {
		l.remaining -= int64(n)
		return n, err
	}

	// n is the one-byte-past-the-cap sentinel: the body is strictly larger
	// than limit, not merely equal to it. Report exactly limit bytes read
	// (never the sentinel byte itself) and errMessageTooLarge instead of err.
	n = int(l.remaining)
	l.remaining = 0
	return n, errMessageTooLarge
}

func (l *limitedReadCloser) Close() error {
	return l.r.Close()
}
