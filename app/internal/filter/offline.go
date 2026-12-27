package filter

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"

	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// OfflineBodyResult is the outcome of running the request-body inspectors
// against a request without a daemon behind them.
type OfflineBodyResult struct {
	// Inspected is false when no inspector covers the request's method and
	// route, so the body was never read.
	Inspected bool
	// Denied is set when an inspector refused the request.
	Denied bool
	// Reason is the inspector's refusal text, empty unless Denied.
	Reason string
	// ReasonCode is the stable machine-readable code for the refusal
	// (request_body_policy_denied, request_body_too_large, ...).
	ReasonCode string
	// Status is the HTTP status the proxy would answer with, zero unless Denied.
	Status int
	// Hard is set when a warn or audit rollout would not pass the refusal through.
	Hard bool
	// NotEvaluated lists the checks that need the daemon and were skipped.
	NotEvaluated []string
}

// InspectBodyOffline runs the same inspector table the middleware runs, for
// one request, against cfg. normalizedPath must come from NormalizePath. The
// exec inspectors' live lookups (target protection label, existing exec
// instance) stay unset, so they are reported in NotEvaluated instead of
// guessed at. A POST /exec/{id}/start body carries nothing the policy decides
// on, so it is not inspected at all.
func InspectBodyOffline(logger *slog.Logger, r *http.Request, cfg PolicyConfig, mutation MutationOptions) OfflineBodyResult {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	normPath, _, _ := resolveNormalizedRoute(nil, r)

	var out OfflineBodyResult
	if r.Method == http.MethodPost && (isExecStartPath(normPath) || isLibpodExecStartPath(normPath)) {
		out.NotEvaluated = append(out.NotEvaluated, "exec start check (the proxy looks up the existing exec instance on the daemon)")
		return out
	}

	policy := compileRuntimePolicy(nil, cfg, newMutationEngine(mutation))
	hook := hookOf(r.Method, normPath)
	for i := range policy.inspectPoliciesByMethod[r.Method] {
		p := &policy.inspectPoliciesByMethod[r.Method][i]
		if p.hook == hook {
			out.Inspected = true
			break
		}
	}
	if !out.Inspected {
		return out
	}
	if hook == route.HookExec {
		out.NotEvaluated = append(out.NotEvaluated, "exec target protection label (the proxy reads it from the container on the daemon)")
	}

	if hook == route.HookContainerCreate || hook == route.HookBuild || hook == route.HookImagePush {
		out.NotEvaluated = append(out.NotEvaluated, "upstream engine checks (Docker or Podman flavor and cgroup version are unknown offline, so engine-specific gates ran with their defaults)")
	}

	reason, code, status, hard := policy.inspectAllowedRequestMeta(logger, r, normPath, nil)
	// Node label verification and body read failures share a reason code.
	// Only the former returns a bad gateway response.
	if hook == route.HookNode && cfg.Node.InspectNode == nil &&
		code == reasonCodeRequestBodyInspectionFailed && status == http.StatusBadGateway {
		out.NotEvaluated = append(out.NotEvaluated, "current node labels (the proxy reads them from the daemon)")
	}
	if removeSpooled := closeSpooledRequestBody(logger, r); removeSpooled != nil {
		defer removeSpooled()
	}
	if reason != "" {
		out.Denied = true
		out.Reason = reason
		out.ReasonCode = code
		out.Status = status
		out.Hard = hard
	}
	return out
}

// OfflineOverLimit is what a rule's over_limit block would do with a create.
type OfflineOverLimit struct {
	// Refused is the reason the profile's own limits give.
	Refused string
	// Exceeded names every over_limit key the request is past.
	Exceeded []string
}

// InspectOverLimitOffline runs the two passes the proxy runs under a rule with
// over_limit on body, the create r carries. It returns nil unless the request
// would be held: the profile's limits refuse it over one of the six keys and
// the wider ones pass it.
func InspectOverLimitOffline(logger *slog.Logger, r *http.Request, body []byte, cfg PolicyConfig, mutation MutationOptions, over OverLimit) *OfflineOverLimit {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	normPath, _, _ := resolveNormalizedRoute(nil, r)
	base, creates := compileRuntimePolicyParts(nil, cfg, newMutationEngine(mutation))
	passes := newOverLimitPolicy(base, creates, cfg, over)

	request := func() *http.Request {
		pass := r.Clone(r.Context())
		pass.Body = io.NopCloser(bytes.NewReader(body))
		pass.ContentLength = int64(len(body))
		return pass
	}
	reason, _, _, _, exceeded := passes.normal.inspectAllowedRequestLimits(logger, request(), normPath, nil)
	if len(exceeded) == 0 {
		return nil
	}
	if wider, _, _ := passes.wider.inspectAllowedRequest(logger, request(), normPath); wider != "" {
		return nil
	}
	out := &OfflineOverLimit{Refused: reason, Exceeded: make([]string, len(exceeded))}
	for i, limit := range exceeded {
		out.Exceeded[i] = limit.Key
	}
	return out
}
