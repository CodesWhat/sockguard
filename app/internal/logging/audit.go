package logging

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
)

// AuditOptions configures dedicated audit-event fields that come from proxy
// runtime configuration rather than a single request.
type AuditOptions struct {
	// Listener identifies the inbound listener type ("tcp" or "unix").
	// Empty defaults to "tcp" for direct middleware use in tests and embedders.
	Listener          string
	OwnershipOwner    string
	OwnershipLabelKey string
	// ProfileOwnership overrides OwnershipOwner and the scope for requests
	// whose selected profile has its own effective ownership, keyed by profile
	// name. Profiles absent from the map report the root ownership.
	ProfileOwnership map[string]AuditOwnership
}

// AuditOwnership is a client profile's effective ownership for audit events.
// Scope is "owner" (the profile's own resources) or "all" (owner scoping
// lifted).
type AuditOwnership struct {
	Owner string
	Scope string
}

// AuditLogger writes stable JSON audit events to a dedicated sink.
type AuditLogger struct {
	admissionMu sync.RWMutex
	events      chan auditEvent
	done        chan struct{}
	closeOnce   sync.Once
	wg          sync.WaitGroup
	w           io.Writer
	scratch     bytes.Buffer
	// partial is set when the sink took part of a record and then failed, so
	// it holds an unterminated JSON prefix. The next write terminates it with
	// a newline first, or the next event would be glued onto the fragment and
	// neither line would parse. Only the run/drain goroutine touches it.
	partial bool
	now     func() string
	// clock reports the time for the drop and loss warning rate limits. Nil
	// means time.Now; replaced in tests.
	clock    func() time.Time
	dropped  atomic.Uint64
	lastWarn atomic.Int64
	// lost counts events that were dequeued but never reached the sink:
	// serialization failures and failed or short writes.
	lost         atomic.Uint64
	lastLostWarn atomic.Int64
}

const auditLogBufferSize = 1024
const auditDropWarningInterval = time.Minute

// NewAuditLogger constructs a dedicated JSON audit logger.
func NewAuditLogger(w io.Writer) *AuditLogger {
	logger := &AuditLogger{
		events: make(chan auditEvent, auditLogBufferSize),
		done:   make(chan struct{}),
		w:      w,
		now: func() string {
			return time.Now().UTC().Format(time.RFC3339Nano)
		},
	}
	logger.wg.Add(1)
	go logger.run()
	return logger
}

// NewAudit opens a dedicated audit sink and returns a stable JSON audit logger.
func NewAudit(format, output string) (*AuditLogger, io.Closer, error) {
	if format != "json" {
		return nil, nil, fmt.Errorf("unsupported audit log format %q", format)
	}
	writer, closer, err := outputWriter(output)
	if err != nil {
		return nil, nil, err
	}
	logger := NewAuditLogger(writer)
	return logger, auditLogCloser{logger: logger, output: closer}, nil
}

type auditLogCloser struct {
	logger *AuditLogger
	output io.Closer
}

func (c auditLogCloser) Close() error {
	var err error
	if c.logger != nil {
		err = c.logger.Close()
	}
	if c.output != nil {
		if closeErr := c.output.Close(); err == nil {
			err = closeErr
		}
	}
	return err
}

type auditEvent struct {
	EventType       string `json:"event_type"`
	Timestamp       string `json:"timestamp"`
	RequestID       string `json:"request_id"`
	ClientRequestID string `json:"client_request_id"`
	TraceID         string `json:"trace_id"`
	TraceParentID   string `json:"trace_parent_id"`
	TraceSpanID     string `json:"trace_span_id"`
	TraceSampled    bool   `json:"trace_sampled"`
	Method          string `json:"method"`
	RawPath         string `json:"raw_path"`        // Raw client URL path, for forensic replay.
	NormalizedPath  string `json:"normalized_path"` // Canonical policy path, for SIEM correlation.
	Decision        string `json:"decision"`
	ReasonCode      string `json:"reason_code"`
	Reason          string `json:"reason"`
	ApprovalID      string `json:"approval_id,omitempty"`
	MatchedRule     int    `json:"matched_rule"`
	SelectedProfile string `json:"selected_profile"`
	RolloutMode     string `json:"rollout_mode,omitempty"`
	Status          int    `json:"status"`
	ActorRemoteAddr string `json:"actor_remote_addr"`
	ActorSourceIP   string `json:"actor_source_ip"`
	// ActorCredentialID is the id of the header credential that authenticated
	// the request, when one did. Public, never the secret.
	ActorCredentialID string `json:"actor_credential_id,omitempty"`
	// ActorClientCertSHA256 is the SHA-256 fingerprint (lowercase hex of the DER
	// bytes) of the verified client certificate leaf. It is recorded only when a
	// header credential selected the profile on a mutual-TLS connection, because
	// there the certificate still authenticated the connection but no longer
	// picked the profile, and the audit trail should say who held both.
	ActorClientCertSHA256 string                `json:"actor_client_cert_sha256,omitempty"`
	ActorPeerUID          *uint32               `json:"actor_peer_uid,omitempty"` // Unix peer credentials (auditPeerCredentials); nil on TCP.
	ActorPeerGID          *uint32               `json:"actor_peer_gid,omitempty"`
	ActorPeerPID          *int32                `json:"actor_peer_pid,omitempty"`
	TransportListener     string                `json:"transport_listener"`
	TransportScheme       string                `json:"transport_scheme"`
	TransportProtocol     string                `json:"transport_protocol"`
	OwnershipContext      auditOwnershipContext `json:"ownership"`
	// ResourcePolicy is nil (omitted) for every request the #152 resource-limit
	// guard passed through untouched. It is a fresh value built by
	// auditResourcePolicyContextFrom below, never the pooled
	// *logging.ResourcePolicyMeta pointer RequestMeta carries — that pointer
	// is returned to its pool (and zeroed) by the deferred putRequestMeta
	// before this event reaches AuditLogger.run's goroutine, so the audit
	// event must hold its own deep copy taken synchronously here, not an
	// alias into pooled state.
	ResourcePolicy *auditResourcePolicyContext `json:"resource_policy,omitempty"`
	// ListenerName is the operator-configured listener name (#149) —
	// "default" for the legacy singular listen: block, an explicit
	// listeners[*].name, or "admin" for the dedicated admin listener.
	// Additive; TransportListener keeps its pre-existing "unix"/"tcp"
	// transport-kind meaning unchanged.
	ListenerName string `json:"listener_name,omitempty"`
	// Mutation is nil unless the admission-mutation engine evaluated at
	// least one rule against this request (#151). It is built by
	// newAuditMutationRecord as an independent deep copy of the pooled
	// logging.MutationRecord that RequestMeta.Mutation points to — never
	// the pooled pointer/slice itself — because this event is enqueued
	// onto AuditLogger's channel and encoded asynchronously, potentially
	// after the request handler's deferred putRequestMeta has already
	// recycled that pooled record back into mutationRecordPool for reuse
	// by an unrelated request.
	Mutation *auditMutationRecord `json:"mutation,omitempty"`
	// ResponseInterrupted is true when the handler chain unwound without
	// returning, which is how a failed response copy aborts a request served
	// by httputil.ReverseProxy (it panics with http.ErrAbortHandler). The
	// request still reached the policy decision recorded here, and the
	// daemon may already have acted on it, so the event is written anyway.
	// Status is whatever the proxy had sent before the abort, or 0 when
	// nothing had been sent.
	ResponseInterrupted bool `json:"response_interrupted,omitempty"`
	// Approval is set only on event_type "approval" records, which describe
	// one step in the life of a held request. It never carries a leaf value
	// of the request.
	Approval *auditApprovalRecord `json:"approval,omitempty"`

	// ack, when set, receives the outcome of writing this event: nil once the
	// sink took the whole record. It is buffered so the writer never blocks on
	// a caller that stopped waiting.
	ack chan<- error
}

type auditOwnershipContext struct {
	Enabled  bool   `json:"enabled"`
	Owner    string `json:"owner"`
	LabelKey string `json:"label_key"`
	// Scope is "owner" when owner scoping applies, "all" when the selected
	// profile lifted it, and empty when ownership is off for the request.
	Scope string `json:"ownership_scope"`
}

// auditResourcePolicyContext is the audit-log shape of ResourcePolicyMeta.
// Never carries raw current/effective resource values, inspect JSON,
// PreviousSpec content, labels, or identifiers — classification fields only.
type auditResourcePolicyContext struct {
	Kind         string `json:"kind,omitempty"`
	Operation    string `json:"operation,omitempty"`
	StateSource  string `json:"state_source,omitempty"`
	Requirements string `json:"requirements,omitempty"`
	Result       string `json:"result,omitempty"`
	Violation    string `json:"violation,omitempty"`
	StateLookup  bool   `json:"state_lookup,omitempty"`
}

// auditResourcePolicyContextFrom builds a standalone value copy of rp for the
// audit event. Returns nil when the guard did not evaluate policy for this
// request (the common case), so resource_policy is omitted entirely rather
// than emitted as an empty object.
func auditResourcePolicyContextFrom(rp *ResourcePolicyMeta) *auditResourcePolicyContext {
	if rp == nil || !rp.Evaluated {
		return nil
	}
	return &auditResourcePolicyContext{
		Kind:         rp.Kind,
		Operation:    rp.Operation,
		StateSource:  rp.StateSource,
		Requirements: rp.Requirements,
		Result:       rp.Result,
		Violation:    rp.Violation,
		StateLookup:  rp.StateLookup,
	}
}

// auditMutationRuleOutcome is the audit-log JSON shape of one
// MutationRuleOutcome.
type auditMutationRuleOutcome struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Mode    string `json:"mode"`
	Outcome string `json:"outcome"`
}

// auditMutationRecord is the audit-log JSON shape of a request's
// MutationRecord.
type auditMutationRecord struct {
	Rules         []auditMutationRuleOutcome `json:"rules,omitempty"`
	ActualChanged bool                       `json:"actual_changed"`
}

// newAuditMutationRecord deep-copies rec's rule trace into an independent
// value safe to hold past the pooled RequestMeta/MutationRecord's lifetime.
// Returns nil when rec is nil or empty, so the "mutation" field is omitted
// entirely for the overwhelming majority of requests that never matched a
// mutation rule.
func newAuditMutationRecord(rec *MutationRecord) *auditMutationRecord {
	if rec == nil || len(rec.Rules) == 0 {
		return nil
	}
	rules := make([]auditMutationRuleOutcome, len(rec.Rules))
	for i, outcome := range rec.Rules {
		// Field names/order are identical by construction (see
		// auditMutationRuleOutcome's doc comment), so a direct type
		// conversion is safe and staticcheck (S1016) prefers it over a
		// field-by-field literal.
		rules[i] = auditMutationRuleOutcome(outcome)
	}
	return &auditMutationRecord{Rules: rules, ActualChanged: rec.ActualChanged}
}

// auditOwnershipFor returns the ownership context for a request, applying the
// selected profile's effective ownership over the root context.
func auditOwnershipFor(root auditOwnershipContext, opts AuditOptions, profile string) auditOwnershipContext {
	override, ok := opts.ProfileOwnership[profile]
	if !ok || profile == "" {
		return root
	}
	root.Enabled = override.Owner != ""
	root.Owner = override.Owner
	root.Scope = override.Scope
	if !root.Enabled {
		root.Scope = ""
	}
	return root
}

// AuditLogMiddleware emits a dedicated audit event after each request.
func AuditLogMiddleware(logger *AuditLogger, opts AuditOptions) func(http.Handler) http.Handler {
	if logger == nil {
		return func(next http.Handler) http.Handler { return next }
	}

	ownershipContext := auditOwnershipContext{
		Enabled:  opts.OwnershipOwner != "",
		Owner:    opts.OwnershipOwner,
		LabelKey: opts.OwnershipLabelKey,
	}
	if ownershipContext.Enabled {
		ownershipContext.Scope = "owner"
	}
	listener := auditListener(opts.Listener)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rc, ownRC := wrapResponseCapture(w)
			meta, ownMeta := ensureRequestMeta(rc)
			if ownMeta {
				defer putRequestMeta(meta)
			}
			if ownRC {
				defer putResponseCapture(rc)
			}

			// The event is emitted from a defer so a request whose handler
			// chain unwinds instead of returning (a response copy that failed
			// after the daemon had already acted) still leaves its record.
			// The defer is declared after the pool returns above, so it runs
			// first and reads meta before it is recycled. It never calls
			// recover: the panic, and the server's abort semantics, continue.
			completed := false
			defer func() {
				interrupted := !completed
				actorRemoteAddr, actorSourceIP := auditActorIdentity(r)
				peerUID, peerGID, peerPID := auditPeerCredentials(r)
				transportListener, transportScheme, transportProtocol := auditTransportIdentity(r, listener)
				listenerName := ""
				if identity, ok := inbound.FromContext(r.Context()); ok {
					listenerName = identity.Name
				}
				// Deep-copy before the event is ever handed to logger.log — see
				// auditEvent.Mutation's doc comment for why the pooled
				// MutationRecord itself must never be referenced here.
				mutationRecord := newAuditMutationRecord(meta.Mutation)
				event := auditEvent{
					EventType:             "http_request",
					Timestamp:             logger.now(),
					RequestID:             requestIDFromRequest(r),
					ClientRequestID:       clientRequestIDForRequest(r, meta),
					TraceID:               meta.TraceID,
					TraceParentID:         meta.TraceParentID,
					TraceSpanID:           meta.TraceSpanID,
					TraceSampled:          traceSampled(meta.TraceFlags),
					Method:                requestMethod(r),
					RawPath:               requestPath(r),
					NormalizedPath:        meta.NormPath,
					Decision:              meta.Decision,
					ReasonCode:            meta.ReasonCode,
					Reason:                meta.Reason,
					ApprovalID:            meta.ApprovalID,
					MatchedRule:           meta.Rule,
					SelectedProfile:       meta.Profile,
					RolloutMode:           meta.RolloutMode,
					Status:                meta.EffectiveStatus(rc.status),
					ActorRemoteAddr:       actorRemoteAddr,
					ActorSourceIP:         actorSourceIP,
					ActorCredentialID:     meta.CredentialID,
					ActorClientCertSHA256: auditClientCertFingerprint(r, meta.CredentialID),
					ActorPeerUID:          peerUID,
					ActorPeerGID:          peerGID,
					ActorPeerPID:          peerPID,
					TransportListener:     transportListener,
					TransportScheme:       transportScheme,
					TransportProtocol:     transportProtocol,
					ListenerName:          listenerName,
					OwnershipContext:      auditOwnershipFor(ownershipContext, opts, meta.Profile),
					ResourcePolicy:        auditResourcePolicyContextFrom(meta.ResourcePolicy),
					Mutation:              mutationRecord,
					ResponseInterrupted:   interrupted,
				}

				if meta.SkipAudit {
					return
				}
				logger.log(event)
			}()

			next.ServeHTTP(rc, r)
			completed = true
		})
	}
}

func (l *AuditLogger) log(event auditEvent) {
	_ = l.enqueue(event)
}

// enqueue offers one event to the writer and reports whether it was accepted.
// It never blocks: a saturated queue or a closed logger refuses the event and
// counts a drop.
func (l *AuditLogger) enqueue(event auditEvent) bool {
	if l == nil {
		return false
	}
	l.admissionMu.RLock()
	defer l.admissionMu.RUnlock()
	select {
	case <-l.done:
		l.recordDrop()
		return false
	default:
	}
	// Preserve request latency under audit-sink backpressure; a saturated queue
	// drops the event rather than blocking the caller.
	select {
	case l.events <- event:
		return true
	default:
		l.recordDrop()
		return false
	}
}

func (l *AuditLogger) unixNano() int64 {
	if l.clock != nil {
		return l.clock().UnixNano()
	}
	return time.Now().UnixNano()
}

func (l *AuditLogger) recordDrop() {
	total := l.dropped.Add(1)
	now := l.unixNano()
	last := l.lastWarn.Load()
	if now-last < auditDropWarningInterval.Nanoseconds() || !l.lastWarn.CompareAndSwap(last, now) {
		return
	}
	slog.Warn("audit events dropped", "dropped_total", total)
}

// DroppedEvents reports events discarded because the buffer was full or the
// logger had already closed.
func (l *AuditLogger) DroppedEvents() uint64 {
	if l == nil {
		return 0
	}
	return l.dropped.Load()
}

// LostEvents reports events that were accepted and dequeued but never reached
// the sink because serialization or the sink write failed. It is separate from
// DroppedEvents, which counts events refused before they were queued.
func (l *AuditLogger) LostEvents() uint64 {
	if l == nil {
		return 0
	}
	return l.lost.Load()
}

// Close drains queued audit events before returning. It does not close the
// underlying writer; callers that own the sink should close that separately.
func (l *AuditLogger) Close() error {
	if l == nil {
		return nil
	}
	l.closeOnce.Do(func() {
		l.admissionMu.Lock()
		close(l.done)
		l.admissionMu.Unlock()
		l.wg.Wait()
	})
	return nil
}

func (l *AuditLogger) run() {
	defer l.wg.Done()
	for {
		select {
		case event := <-l.events:
			l.writeAndAck(event)
		case <-l.done:
			l.drain()
			return
		}
	}
}

// write serializes one event into a scratch buffer and hands it to the sink as
// a single Write. A fresh encode per event means a failed write can never
// poison later ones (json.Encoder retains its first write error forever), and
// a failure is counted and reported instead of discarded. Only the run/drain
// goroutine calls this, so scratch needs no lock.
func (l *AuditLogger) write(event auditEvent) error {
	l.scratch.Reset()
	enc := json.NewEncoder(&l.scratch)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(event); err != nil {
		l.recordLoss(fmt.Errorf("encode: %w", err))
		return err
	}
	record := l.scratch.Bytes()
	if l.partial {
		record = append([]byte{'\n'}, record...)
	}
	n, err := l.w.Write(record)
	if err == nil && n < len(record) {
		err = io.ErrShortWrite
	}
	if err == nil {
		l.partial = false
		return nil
	}
	if n > 0 && n < len(record) {
		l.partial = true
	}
	l.recordLoss(err)
	return err
}

// writeAndAck writes one event and reports the outcome to a caller waiting on
// it.
func (l *AuditLogger) writeAndAck(event auditEvent) {
	err := l.write(event)
	if event.ack != nil {
		event.ack <- err
	}
}

func (l *AuditLogger) recordLoss(err error) {
	total := l.lost.Add(1)
	now := l.unixNano()
	last := l.lastLostWarn.Load()
	if last != 0 && now-last < auditDropWarningInterval.Nanoseconds() {
		return
	}
	if !l.lastLostWarn.CompareAndSwap(last, now) {
		return
	}
	// Direct stderr write: the audit sink is the thing that failed, and the
	// slog default may itself be routed there.
	_, _ = fmt.Fprintf(os.Stderr, "sockguard: audit event lost: %v (lost_total=%d)\n", err, total)
}

func (l *AuditLogger) drain() {
	for {
		select {
		case event := <-l.events:
			l.writeAndAck(event)
		default:
			return
		}
	}
}

func requestIDFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	return r.Header.Get(requestIDHeader)
}

func requestMethod(r *http.Request) string {
	if r == nil {
		return ""
	}
	return r.Method
}

func requestPath(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	return r.URL.Path
}

// auditPeerCredentials returns the kernel-reported credentials of r's Unix
// peer (inbound.PeerCredentials), so each decision can be attributed to a
// local user. They are fresh pointers so the asynchronously encoded event
// never aliases request state, and nil when the connection carries none (TCP,
// or credentials that could not be read). A root caller renders as 0; the PID
// is nil when the kernel reports 0 (peer in a PID namespace we can't see).
func auditPeerCredentials(r *http.Request) (*uint32, *uint32, *int32) {
	if r == nil {
		return nil, nil, nil
	}
	creds, ok := inbound.PeerCredentialsFromContext(r.Context())
	if !ok {
		return nil, nil, nil
	}
	uid, gid := creds.UID, creds.GID
	if creds.PID <= 0 {
		return &uid, &gid, nil
	}
	pid := creds.PID
	return &uid, &gid, &pid
}

func auditActorIdentity(r *http.Request) (remoteAddr string, sourceIP string) {
	if r == nil {
		return "", ""
	}
	remoteAddr = r.RemoteAddr
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		sourceIP = host
	}
	return remoteAddr, sourceIP
}

// auditClientCertFingerprint returns the verified client certificate leaf's
// SHA-256 fingerprint when a header credential selected the profile and the
// connection carried a verified certificate, and "" otherwise.
func auditClientCertFingerprint(r *http.Request, credentialID string) string {
	if credentialID == "" || r == nil || r.TLS == nil {
		return ""
	}
	if len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return ""
	}
	leaf := r.TLS.VerifiedChains[0][0]
	if leaf == nil || len(leaf.Raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(leaf.Raw)
	return hex.EncodeToString(sum[:])
}

func auditListener(listener string) string {
	if listener == "unix" {
		return "unix"
	}
	return "tcp"
}

func auditTransportIdentity(r *http.Request, listener string) (transportListener string, scheme string, protocol string) {
	transportListener = auditListener(listener)
	scheme = "http"
	if r == nil {
		return transportListener, scheme, ""
	}
	if r.Proto != "" {
		protocol = r.Proto
	}
	if r.TLS != nil {
		scheme = "https"
	}
	return transportListener, scheme, protocol
}
