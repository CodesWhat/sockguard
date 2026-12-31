package buildkitproxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"time"
)

const gatewayService = "moby.buildkit.v1.frontend.LLBBridge"
const gatewayBuildHeader = "buildkit-controlapi-buildid"

func isGatewayMediatedMethod(endpoint Endpoint, service, method string) bool {
	if endpoint != EndpointGRPC || service != gatewayService {
		return false
	}
	switch method {
	case "Ping", "Solve", "ResolveImageConfig", "ResolveSourceMeta", "ReadFile", "ReadDir", "StatFile", "Evaluate", "Return", "Inputs", "Warn":
		return true
	default:
		return false
	}
}

func (b *bridge) forwardGatewayMediated(w http.ResponseWriter, r *http.Request, method string) {
	ids := r.Header.Values(gatewayBuildHeader)
	if len(ids) != 1 || ids[0] == "" || len(ids[0]) > maxBuildkitRefBytes {
		b.denyGateway(w, method, deny(grpcCodeInvalidArgument, "buildkit_invalid_ref", "one frontend build ref is required"))
		return
	}
	g := b.registry.gatewayBuild(b.session.Key, ids[0])
	// The frontend can call the gateway before its Solve is admitted; wait
	// briefly for that admission in every mode, as Control/Status does.
	if g == nil {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		admitted := b.registry.waitForRef(ctx, b.session.Key, ids[0])
		cancel()
		if admitted {
			g = b.registry.gatewayBuild(b.session.Key, ids[0])
		} else if b.streamEnded(w, r, gatewayService, method, false, ctx.Err()) {
			return
		}
	}
	if g == nil {
		b.denyGateway(w, method, deny(grpcCodePermissionDenied, "buildkit_ref_not_owned", "frontend build is not active for this client/profile"))
		return
	}
	frame, payload, err := readUnaryGRPCMessage(r.Body, b.limits.MaxMessageBytes)
	if err != nil {
		if errors.Is(err, errGRPCFrameRead) && b.streamEnded(w, r, gatewayService, method, false, err) {
			return
		}
		if errors.Is(err, errMessageTooLarge) {
			b.denyGateway(w, method, deny(grpcCodeResourceExhausted, "buildkit_message_too_large", "frontend request exceeds sockguard's size cap"))
			return
		}
		b.denyGateway(w, method, deny(grpcCodeInvalidArgument, "buildkit_protocol_error", "invalid frontend request framing"))
		return
	}
	validationPolicy := g.policy
	if method == "Return" {
		validationPolicy.Control.Solve.returnedSourceSession = b.registry.daemonSessionID(b.session.Key, g.sessionID)
	}
	if d := evaluateGatewayRequest(method, payload, validationPolicy); d != nil {
		b.denyGateway(w, method, d)
		return
	}
	if method == "Solve" {
		rewritten, d := rewriteGatewayDockerfile(payload, g.policy, b.limits.MaxMessageBytes)
		if d != nil {
			b.denyGateway(w, method, d)
			return
		}
		if rewritten != nil {
			frame = rewritten
		}
	}
	if method == "Return" && g.policy.ImageOwnership.Owner != "" {
		var d *mediationDenial
		frame, d = rewriteGatewayImageOwnership(payload, g.policy, b.limits.MaxMessageBytes)
		if d != nil {
			b.denyGateway(w, method, d)
			return
		}
	}
	// Keep the ref reserved until this call returns, so it can't land in a
	// later build. Recheck cancellation after the registry operations below.
	acquired := b.registry.acquireGatewayCall(g)
	if acquired {
		defer b.registry.releaseGatewayCall(g)
	}
	solveLimited := method == "Solve" && acquired && r.Context().Err() == nil && !b.registry.admitGatewaySolve(g)
	if err := r.Context().Err(); err != nil {
		b.streamEnded(w, r, gatewayService, method, false, err)
		return
	}
	// An admitted Return can finish its reply after successful build
	// completion. All other calls stop when the build ends.
	stopsReturn := func() bool {
		err := g.ctx.Err()
		return err != nil && err != context.DeadlineExceeded && !errors.Is(context.Cause(g.ctx), errGatewayComplete)
	}
	if err := g.ctx.Err(); err != nil && (!acquired || method != "Return" || stopsReturn()) {
		b.streamEnded(w, r.WithContext(g.ctx), gatewayService, method, false, err)
		return
	}
	if !acquired {
		b.denyGateway(w, method, deny(grpcCodePermissionDenied, "buildkit_ref_not_owned", "frontend build is no longer active"))
		return
	}
	if solveLimited {
		b.denyGateway(w, method, deny(grpcCodeResourceExhausted, "buildkit_ref_limit_exceeded", "frontend solve limit reached or build closed"))
		return
	}
	var ctx context.Context
	if method == "Return" {
		deadline := time.Now().Add(30 * time.Second)
		if buildDeadline, ok := g.ctx.Deadline(); ok && buildDeadline.Before(deadline) {
			deadline = buildDeadline
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(r.Context(), deadline)
		defer cancel()
		stop := context.AfterFunc(g.ctx, func() {
			if stopsReturn() {
				cancel()
			}
		})
		defer stop()
		if stopsReturn() {
			cancel()
		}
	} else {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(g.ctx)
		defer cancel()
		stop := context.AfterFunc(r.Context(), cancel)
		defer stop()
	}
	out := r.Clone(ctx)
	if err := r.Context().Err(); err != nil {
		b.streamEnded(w, r, gatewayService, method, false, err)
		return
	}
	if err := ctx.Err(); err != nil {
		b.streamEnded(w, out, gatewayService, method, false, err)
		return
	}
	out.Header.Set(gatewayBuildHeader, daemonBuildRef(b.session.Key, ids[0]))
	if method == "Ping" {
		out.Body = io.NopCloser(bytes.NewReader(frame))
		b.forwardFilteredUnary(w, out, gatewayService, method, func(src io.Reader, maxLen int64) ([]byte, *mediationDenial) {
			return filterGatewayPong(src, maxLen, g.policy)
		})
		return
	}
	b.audit(gatewayService, method, Mediate, "")
	b.forwardWithBody(w, out, gatewayService, method, io.NopCloser(bytes.NewReader(frame)))
}

func (b *bridge) denyGateway(w http.ResponseWriter, method string, d *mediationDenial) {
	writeGRPCStatus(w, d.code, d.message)
	b.audit(gatewayService, method, Deny, d.reasonCode)
	if d.code != grpcCodeResourceExhausted {
		b.recordDeniedAndMaybeClose()
	}
}
