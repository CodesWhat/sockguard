package filter

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// bodyReadTimeout is the per-request deadline applied when reading the
// request body for inspection. It guards non-streaming paths against
// slowloris-style body-stall attacks. Streaming/hijack paths are handled
// by the proxy.HijackHandler layer and are unaffected.
//
// var rather than const so the slowloris regression suite can dial it down
// to a few hundred ms without sleeping 30s of wall clock. The
// TestBodyReadTimeoutIs30Seconds mutation-kill test pins the default; any
// override must be scoped via t.Cleanup.
var bodyReadTimeout = 30 * time.Second

// DenialResponse is the JSON body returned when a request is denied.
type DenialResponse struct {
	Message string `json:"message"`
	Method  string `json:"method,omitempty"`
	Path    string `json:"path,omitempty"`
	Reason  string `json:"reason,omitempty"`
	// ReasonCode is the stable machine-readable code the access and audit logs
	// record for the same request. Minimal verbosity omits it, since a code
	// names the guard that refused the request.
	ReasonCode string `json:"reason_code,omitempty"`
}

// DenyResponseVerbosity controls how much detail filter denial responses include.
type DenyResponseVerbosity string

const (
	// DenyResponseVerbosityVerbose includes request details in the denial response body.
	DenyResponseVerbosityVerbose DenyResponseVerbosity = "verbose"
	// DenyResponseVerbosityMinimal returns only a generic denial message.
	DenyResponseVerbosityMinimal DenyResponseVerbosity = "minimal"
)

const (
	reasonCodeMatchedAllowRule              = "matched_allow_rule"
	reasonCodeMatchedDenyRule               = "matched_deny_rule"
	reasonCodeMatchedHoldRule               = "matched_hold_rule"
	reasonCodeNoMatchingAllowRule           = "no_matching_allow_rule"
	reasonCodeClientPolicyProfileUnresolved = "client_policy_profile_unresolved"
	reasonCodeRequestBodyPolicyDenied       = "request_body_policy_denied"
	reasonCodeRequestBodyTooLarge           = "request_body_too_large"
	reasonCodeRequestBodyInspectionFailed   = "request_body_inspection_failed"
	reasonCodeRequestBodyAmbiguous          = "request_body_ambiguous"
	reasonCodeReadExfiltrationAckRequired   = "read_exfiltration_acknowledgment_required"
	reasonCodeNonCanonicalMethod            = "non_canonical_method"
)

// PolicyConfig configures deny-response behavior plus request-body inspection
// policies shared by the default middleware policy and named client profiles.
type PolicyConfig struct {
	// DenyResponseVerbosity controls how much detail denied requests include in
	// the JSON response body.
	DenyResponseVerbosity DenyResponseVerbosity
	// ContainerCreate configures request-body policy checks for
	// POST /containers/create.
	ContainerCreate ContainerCreateOptions
	// LibpodContainerCreate configures request-body policy checks for
	// POST /libpod/containers/create (Podman's native SpecGenerator create
	// endpoint, distinct from the Docker-compat ContainerCreate above).
	LibpodContainerCreate LibpodContainerCreateOptions
	// Exec configures request-body policy checks for exec create/start.
	Exec ExecOptions
	// ImagePull configures request/query inspection for POST /images/create.
	ImagePull ImagePullOptions
	// ImagePush configures the registry allowlist for image, plugin and
	// manifest pushes. Inactive unless AllowedRegistries is non-empty.
	ImagePush ImagePushOptions
	// Build configures request-body/query inspection for POST /build.
	Build BuildOptions
	// ContainerUpdate configures request-body inspection for
	// POST /containers/*/update.
	ContainerUpdate ContainerUpdateOptions
	// ContainerRemove configures query inspection for
	// DELETE /containers/{id} and DELETE /libpod/containers/{id}, and the
	// gates on DELETE /libpod/pods/{name} and kube down.
	ContainerRemove ContainerRemoveOptions
	// ContainerArchive configures request-body inspection for
	// PUT /containers/*/archive.
	ContainerArchive ContainerArchiveOptions
	// ImageLoad configures request-body inspection for POST /images/load.
	ImageLoad ImageLoadOptions
	// Volume configures request-body inspection for POST /volumes/create.
	Volume VolumeOptions
	// Network configures request-body inspection for network writes.
	Network NetworkOptions
	// Secret configures request-body inspection for POST /secrets/create.
	Secret SecretOptions
	// Config configures request-body inspection for POST /configs/create.
	Config ConfigOptions
	// Service configures request-body inspection for service create/update.
	Service ServiceOptions
	// Swarm configures request-body inspection for swarm writes.
	Swarm SwarmOptions
	// Node configures request-body inspection for node update.
	Node NodeOptions
	// Plugin configures request-body inspection for plugin write endpoints.
	Plugin PluginOptions
	// LibpodPodCreate configures request-body inspection for
	// POST /libpod/pods/create. #148.
	LibpodPodCreate LibpodPodCreateOptions
	// LibpodPlayKube configures the log driver allowlist for the logDriver and
	// logOptions query parameters of POST /libpod/play/kube. The YAML body is
	// not inspected.
	LibpodPlayKube LibpodPlayKubeOptions
	// LibpodVolume configures request-body inspection for
	// POST /libpod/volumes/create. #148.
	LibpodVolume VolumeOptions
	// LibpodNetwork configures request-body inspection for the libpod
	// network write surface: POST /libpod/networks/create (#148) plus
	// POST /libpod/networks/{name}/connect and .../disconnect, whose
	// endpoint-config and disconnect-force gates are the same ones
	// Network applies to the Docker-compat spellings.
	LibpodNetwork NetworkOptions
	// LibpodSecret configures request-body inspection for
	// POST /libpod/secrets/create. #148.
	LibpodSecret SecretOptions
	// Buildkit carries #185 phase 1's single deny-only signal for the
	// opaque BuildKit tunnel endpoints (POST /session, POST /grpc) — see
	// buildkitPolicy.inspect's doc comment in buildkit.go for why this
	// exists and why it is deliberately not the richer buildkitproxy.Policy
	// translation.
	Buildkit BuildkitOptions
}

// Options configures filter middleware behavior.
type Options struct {
	PolicyConfig
	// AllowReadExfiltration carries the global
	// insecure_allow_read_exfiltration acknowledgment into request-time
	// enforcement. It is intentionally not part of PolicyConfig because named
	// client profiles cannot weaken or override this top-level setting.
	AllowReadExfiltration bool
	// Profiles defines named per-client policy overrides selected at request time.
	Profiles map[string]Policy
	// ResolveProfile returns the named policy to apply for the request.
	ResolveProfile func(*http.Request) (string, bool)
	// Mutation configures declarative admission-mutation rules. Global —
	// applied identically regardless of which client profile is active —
	// because mutation config is not part of PolicyConfig/per-profile
	// overrides (v1 has a single mutation authority).
	Mutation MutationOptions
	// ExecSessions, when non-nil, turns on the exec session registry: exec
	// start and resize are refused for a session this proxy did not admit
	// under the same client profile. It is global, shared by the default policy
	// and every profile, because the point is to tell profiles apart. Nil
	// (the default) leaves exec start and resize unchanged. The caller owns
	// recording sessions, by running ExecSessionRegistry.ModifyResponse on
	// the upstream responses.
	ExecSessions *ExecSessionRegistry
	// Approvals, when non-nil, holds a request that matches a hold rule for an
	// operator's decision instead of denying it outright. Nil leaves hold rules
	// as the plain denies they compile to. It is global, shared by the default
	// policy and every profile.
	Approvals *ApprovalOptions
}

// Policy defines a named request policy profile that can override the global
// rules and request-body inspection options for a single request.
type Policy struct {
	Rules []*CompiledRule
	PolicyConfig
}

// ParseDenyResponseVerbosity normalizes a configured deny verbosity value.
// Empty or unknown values default to DenyResponseVerbosityMinimal so the proxy
// never leaks the raw request path on an unknown or missing config — verbose
// is an explicit opt-in for rule authoring and dev work only.
func ParseDenyResponseVerbosity(value string) DenyResponseVerbosity {
	switch DenyResponseVerbosity(value) {
	case DenyResponseVerbosityMinimal:
		return DenyResponseVerbosityMinimal
	case DenyResponseVerbosityVerbose:
		return DenyResponseVerbosityVerbose
	default:
		return DenyResponseVerbosityMinimal
	}
}

func (c PolicyConfig) normalized() PolicyConfig {
	c.DenyResponseVerbosity = ParseDenyResponseVerbosity(string(c.DenyResponseVerbosity))
	return c
}

func (o Options) normalized() Options {
	o.PolicyConfig = o.PolicyConfig.normalized()
	return o
}

type runtimePolicy struct {
	rules []*CompiledRule
	// holdRules holds the Index of every rule configured as action: hold.
	// Indexes that more than one rule shares, with any of them not a hold,
	// are left out so an ambiguous match reads as a plain deny.
	holdRules               map[int]struct{}
	denyResponseVerbosity   DenyResponseVerbosity
	inspectPoliciesByMethod map[string][]requestInspectPolicy
	// requiredMutations are the admission-mutation entries that must also run
	// on a request a warn or audit rollout forwards after its rule denied it.
	// Those requests never reach the inspectors, and an enforce-mode rewrite
	// is mandatory in every rollout mode.
	requiredMutations []requiredMutation
}

// requiredMutation is one admission-mutation entry plus the lookup that says
// whether any enforce-mode rule applies to the request it matches.
type requiredMutation struct {
	policy   requestInspectPolicy
	mutation mutationPolicy
}

type inspectSeverity int

const (
	inspectSeverityMedium inspectSeverity = iota
	inspectSeverityHigh
	inspectSeverityCritical
)

// Compile-time assertion: the bucket walk in inspectAllowedRequest descends
// from len(buckets)-1 to 0, so index order must match ascending severity.
// If the iota block is reordered (e.g. a new severityLow inserted before
// Medium), this assignment fails to compile because the array size becomes 0.
var _ [1]struct{} = [inspectSeverityCritical - inspectSeverityHigh]struct{}{}
var _ [1]struct{} = [inspectSeverityHigh - inspectSeverityMedium]struct{}{}

// inspectorFunc is the common signature for request-body / query inspectors
// dispatched by the filter middleware. Inspectors that don't log anything
// receive the logger but ignore it; that keeps the bucket walk in
// inspectAllowedRequest monomorphic instead of paying for a per-policy bridge.
type inspectorFunc func(*slog.Logger, *http.Request, string) (string, error)

func logRequestError(logger *slog.Logger, r *http.Request, level slog.Level, message string, err error) {
	if logger == nil || r == nil {
		return
	}
	errorText := ""
	if err != nil {
		errorText = err.Error()
	}
	logger.Log(r.Context(), level, logging.SafeString(message),
		"error", logging.SafeString(errorText),
		"method", logging.SafeString(r.Method),
		"path", logging.SafeString(r.URL.Path),
	)
}

type requestInspectPolicy struct {
	method            string
	matches           func(string) bool
	severity          inspectSeverity
	inspect           inspectorFunc
	errorLogMessage   string
	denyReasonOnError string
}

// MiddlewareWithOptions returns HTTP middleware that evaluates each request
// against compiled rules and allows deny response detail to be configured.
func MiddlewareWithOptions(rules []*CompiledRule, logger *slog.Logger, opts Options) func(http.Handler) http.Handler {
	opts = opts.normalized()
	// Compiled once and shared by the default policy and every client
	// profile: mutation config is global, not per-profile (see
	// Options.Mutation's doc comment).
	mutationEng := newMutationEngine(opts.Mutation)
	opts.Exec.sessions = opts.ExecSessions
	defaultPolicy := compileRuntimePolicy(rules, opts.PolicyConfig, mutationEng)
	profilePolicies := make(map[string]runtimePolicy, len(opts.Profiles))
	for name, profile := range opts.Profiles {
		profile.Exec.sessions = opts.ExecSessions
		profilePolicies[name] = compileRuntimePolicy(profile.Rules, profile.PolicyConfig, mutationEng)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Resolve the request meta once: subsequent decision stamps, deny
			// pass-through checks, and profile/rule annotations all read or
			// write the same pointer, so paying for the type assertion plus
			// context fallback once per request is the minimal correct cost.
			meta := logging.MetaForRequest(w, r)
			// Stash meta onto the request's own context so inspectors deep
			// in the bucket walk (which only ever receive *http.Request —
			// see inspectorFunc) can record structured per-request state,
			// such as the admission-mutation engine's rule-outcome trace,
			// without widening that signature for all existing inspectors.
			// logging.Meta reads this back; see mutation.go's
			// recordMutationOutcome.
			if meta != nil {
				r = r.WithContext(logging.WithMeta(r.Context(), meta))
			}

			activePolicy, ok := resolveActivePolicy(opts, profilePolicies, defaultPolicy, w, r, meta, logger)
			if !ok {
				return
			}

			// Rule matching folds method case, but every layer behind an allow
			// verdict (inspectors, ownership, visibility, hijack) compares
			// r.Method exactly. A lowercase wire method would match an allow
			// rule and skip all of them, so it is refused outright, in every
			// rollout mode.
			if isNonCanonicalMethodSpelling(r.Method) {
				denyWithReasonCode(w, r, logger, reasonCodeNonCanonicalMethod, "request method must use its canonical upper-case spelling", activePolicy.denyResponseVerbosity)
				return
			}

			normPath, scpRoutePath, encodedScp := resolveNormalizedRoute(meta, r)
			action, ruleIndex, reason, normPath := evaluateRequestPolicyBounded(logger, w, r, activePolicy.rules, normPath, scpRoutePath, encodedScp)
			denyStatus := http.StatusForbidden
			reasonCode := ruleDecisionReasonCode(action, reason)
			if action == ActionDeny && activePolicy.isHoldRule(ruleIndex) {
				reasonCode = reasonCodeMatchedHoldRule
			}
			stampDecisionOnMeta(meta, r.Method, action, ruleIndex, reasonCode, reason, normPath)
			action, acknowledgmentReason, hardDeny := EnforceReadExfiltrationAcknowledgment(action, r.Method, normPath, opts.AllowReadExfiltration)
			if acknowledgmentReason != "" {
				reasonCode = reasonCodeReadExfiltrationAckRequired
				reason = acknowledgmentReason
				stampDecisionOnMeta(meta, r.Method, action, ruleIndex, reasonCode, reason, normPath)
			}

			// A request a hold rule matched is asked about instead of denied
			// when approvals are on and the rollout enforces. Warn and audit
			// rollouts keep today's would_deny pass-through below.
			if action == ActionDeny && !hardDeny && reasonCode == reasonCodeMatchedHoldRule &&
				opts.Approvals != nil && opts.Approvals.Registry != nil && !meta.AllowsPassThrough() {
				hold := holdRequest{
					w: w, r: r, logger: logger, meta: meta,
					a: opts.Approvals, allowReadExfil: opts.AllowReadExfiltration,
					policy:   activePolicy,
					normPath: normPath, scpRoutePath: scpRoutePath, encodedScp: encodedScp,
					ruleIndex: ruleIndex,
				}
				if hold.run() {
					next.ServeHTTP(w, r)
				}
				return
			}

			inspected := action == ActionAllow
			if action == ActionAllow {
				denyReason, denyReasonCode, status, hardInspection := runAllowedInspectionDetail(activePolicy, logger, w, r, normPath)
				if removeSpooledBody := closeSpooledRequestBody(logger, r); removeSpooledBody != nil {
					defer removeSpooledBody()
				}
				if denyReason != "" {
					action = ActionDeny
					hardDeny = hardDeny || hardInspection
					reasonCode = denyReasonCode
					reason = denyReason
					if status != 0 {
						denyStatus = status
					}
					if meta != nil {
						meta.Decision = string(action)
						meta.ReasonCode = reasonCode
						meta.Reason = reason
					}
				}
			}

			if action == ActionDeny {
				if !hardDeny && meta.AllowsPassThrough() && !inspected {
					// The rule denial skipped the inspectors, including the
					// admission mutations. Rollout forwards the request, so
					// the enforce-mode rewrites still have to be applied, and
					// a rewrite that cannot be applied stops the forward.
					if mutationReason, mutationCode, mutationStatus, failed := runRequiredMutations(activePolicy, logger, w, r, normPath); failed {
						hardDeny = true
						reasonCode = mutationCode
						reason = mutationReason
						if mutationStatus != 0 {
							denyStatus = mutationStatus
						}
						if meta != nil {
							meta.Decision = string(action)
							meta.ReasonCode = reasonCode
							meta.Reason = reason
						}
					}
				}
				if !hardDeny && meta.AllowsPassThrough() {
					meta.Decision = logging.DecisionWouldDeny
					next.ServeHTTP(w, r)
					return
				}
				if err := httpjson.Write(w, denyStatus, denyResponse(r, reasonCode, reason, activePolicy.denyResponseVerbosity)); err != nil {
					logRequestError(logger, r, slog.LevelError, "failed to encode denial response", err)
				}
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// isNonCanonicalMethodSpelling reports whether method is a case variant of a
// standard HTTP method rather than its upper-case form. Unknown methods are
// left to rule matching.
func isNonCanonicalMethodSpelling(method string) bool {
	upper := upperHTTPMethodASCII(method)
	if upper == method {
		return false
	}
	switch upper {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodOptions, http.MethodConnect, http.MethodTrace:
		return true
	}
	return false
}

// EnforceReadExfiltrationAcknowledgment applies the hard process-list gate
// shared by the runtime middleware and offline rule matcher. normalizedPath
// must already be canonicalized with NormalizePath. The returned reason is
// non-empty only when the gate replaces an allow decision.
func EnforceReadExfiltrationAcknowledgment(action Action, method, normalizedPath string, acknowledged bool) (Action, string, bool) {
	if acknowledged || !isProcessListRead(method, normalizedPath) {
		return action, "", false
	}
	if action == ActionDeny {
		return action, "", true
	}
	return ActionDeny, "process-list reads require insecure_allow_read_exfiltration: true", true
}

// isProcessListRead reports whether normPath is one of the three process-list
// routes. The identifier is everything before a trailing "/top" rather than a
// single leading segment: Docker registers the compat route as
// /containers/{name:.*}/top, so a rule like GET /containers/*/*/top admits a
// slash-bearing name that a first-segment split would walk straight past.
// Podman's {name} is single-segment on both libpod routes, so the extra
// breadth there matches nothing the daemon would route anyway.
func isProcessListRead(method, normPath string) bool {
	if upperHTTPMethodASCII(method) != http.MethodGet {
		return false
	}

	rest, ok := strings.CutPrefix(normPath, "/containers/")
	if !ok {
		rest, ok = strings.CutPrefix(normPath, "/libpod/containers/")
	}
	if !ok {
		rest, ok = strings.CutPrefix(normPath, "/libpod/pods/")
	}
	if !ok {
		return false
	}

	name, ok := strings.CutSuffix(rest, "/top")
	return ok && name != ""
}

// resolveActivePolicy picks the per-request runtimePolicy based on the
// optional profile resolver. Returns ok=false after writing the denial
// response when a profile was named but is not registered.
func resolveActivePolicy(opts Options, profilePolicies map[string]runtimePolicy, defaultPolicy runtimePolicy, w http.ResponseWriter, r *http.Request, meta *logging.RequestMeta, logger *slog.Logger) (runtimePolicy, bool) {
	if opts.ResolveProfile == nil {
		return defaultPolicy, true
	}
	profileName, ok := opts.ResolveProfile(r)
	if !ok {
		return defaultPolicy, true
	}
	if meta != nil && profileName != "" {
		meta.Profile = profileName
	}
	profile, found := profilePolicies[profileName]
	if !found {
		denyWithReasonCode(w, r, logger, reasonCodeClientPolicyProfileUnresolved, "client policy profile could not be resolved", defaultPolicy.denyResponseVerbosity)
		return runtimePolicy{}, false
	}
	return profile, true
}

// resolveNormalizedPath returns the cached normalized path when access logging
// already produced it; otherwise it normalizes once and lets the meta carry
// the value forward to downstream layers.
func resolveNormalizedPath(meta *logging.RequestMeta, r *http.Request) string {
	normPath, _, _ := resolveNormalizedRoute(meta, r)
	return normPath
}

// resolveNormalizedRoute is resolveNormalizedPath plus the libpod image-SCP
// classification it computed, so evaluateRequestPolicy does not repeat it.
// For an encoded SCP route the normalized path is the route path itself.
func resolveNormalizedRoute(meta *logging.RequestMeta, r *http.Request) (normPath, scpRoutePath string, encodedScp bool) {
	if routePath, ok := normalizedLibpodImageScpRoutePath(r); ok {
		return routePath, routePath, true
	}
	if meta != nil && meta.NormPath != "" {
		return meta.NormPath, "", false
	}
	return NormalizePath(r.URL.Path), "", false
}

func stampDecisionOnMeta(meta *logging.RequestMeta, method string, action Action, ruleIndex int, reasonCode, reason, normPath string) {
	if meta == nil {
		return
	}
	meta.Decision = string(action)
	meta.Rule = ruleIndex
	meta.ReasonCode = reasonCode
	meta.Reason = reason
	meta.SetNormPath(method, normPath)
}

// runAllowedInspection runs the request-body inspectors under a slowloris read
// deadline. The deadline is applied only for inspection so a slow-but-honest
// streaming client isn't killed once we hand off to the upstream.
//
// ErrNotSupported on httptest / custom transports is benign; anything else
// surfaces at the usual severity — DEBUG for the set (guard simply doesn't
// apply), ERROR for the clear (a lingering deadline on a proxied connection
// can kill a streaming response mid-body).
func runAllowedInspection(activePolicy runtimePolicy, logger *slog.Logger, w http.ResponseWriter, r *http.Request, normPath string) (string, string, int) {
	reason, code, status, _ := runAllowedInspectionDetail(activePolicy, logger, w, r, normPath)
	return reason, code, status
}

// runAllowedInspectionDetail is runAllowedInspection plus whether the refusal
// is hard, one warn and audit rollout must not pass through.
func runAllowedInspectionDetail(activePolicy runtimePolicy, logger *slog.Logger, w http.ResponseWriter, r *http.Request, normPath string) (string, string, int, bool) {
	rc := http.NewResponseController(w)
	if err := rc.SetReadDeadline(time.Now().Add(bodyReadTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		logger.Debug("filter: slowloris read deadline not applied", "error", err)
	}
	denyReason, denyReasonCode, status, hard := activePolicy.inspectAllowedRequestDetail(logger, r, normPath)
	if err := rc.SetReadDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
		logger.Error("filter: failed to clear slowloris read deadline", "error", err)
	}
	return denyReason, denyReasonCode, status, hard
}

// evaluateRequestPolicyBounded is evaluateRequestPolicy with the slowloris
// read deadline in force while the matcher reads the body for `match.body`
// constraints. The inspectors apply the same deadline to their own reads; the
// matcher reads first, so without it a client that stalls the body holds the
// connection open before any inspector runs. A stalled body is an unreadable
// one, which no allow constraint matches and a deny or hold constraint does.
func evaluateRequestPolicyBounded(logger *slog.Logger, w http.ResponseWriter, r *http.Request, rules []*CompiledRule, normPath, scpRoutePath string, encodedScp bool) (Action, int, string, string) {
	if !rulesNeedRequestBody(rules, r.Method, normPath, scpRoutePath, encodedScp) {
		return evaluateRequestPolicy(rules, r, normPath, scpRoutePath, encodedScp)
	}
	rc := http.NewResponseController(w)
	if err := rc.SetReadDeadline(time.Now().Add(bodyReadTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		logger.Debug("filter: slowloris read deadline not applied", "error", err)
	}
	action, index, reason, path := evaluateRequestPolicy(rules, r, normPath, scpRoutePath, encodedScp)
	if err := rc.SetReadDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
		logger.Error("filter: failed to clear slowloris read deadline", "error", err)
	}
	return action, index, reason, path
}

func compileRuntimePolicy(rules []*CompiledRule, cfg PolicyConfig, mutationEng *mutationEngine) runtimePolicy {
	cfg = cfg.normalized()
	containerCreateMutation := newContainerCreateMutationPolicy(mutationEng)
	libpodContainerCreateMutation := newLibpodContainerCreateMutationPolicy(mutationEng)
	serviceMutation := newServiceMutationPolicy(mutationEng)
	containerCreateMutationEntry := requestInspectPolicy{http.MethodPost, matchesContainerCreateInspection, inspectSeverityCritical, containerCreateMutation.inspect, "failed to apply container create admission mutations", "unable to apply container create admission mutations"}
	libpodContainerCreateMutationEntry := requestInspectPolicy{http.MethodPost, matchesLibpodContainerCreateInspection, inspectSeverityCritical, libpodContainerCreateMutation.inspect, "failed to apply libpod container create admission mutations", "unable to apply libpod container create admission mutations"}
	serviceMutationEntry := requestInspectPolicy{http.MethodPost, matchesServiceInspection, inspectSeverityCritical, serviceMutation.inspect, "failed to apply service admission mutations", "unable to apply service admission mutations"}
	all := []requestInspectPolicy{
		// The two admission-mutation entries are registered BEFORE
		// container_create/service in this same slice, at the same
		// (method, matches, severity) tuple. inspectAllowedRequest buckets
		// matches by severity and runs every policy in the single matched
		// bucket in slice order (see its doc comment and middleware.go's
		// package doc comment) — so mutation always applies/canonicalizes
		// first, and container_create/service's own inspect() always runs
		// second, in the same request, against whatever bytes mutation left
		// in r.Body. Neither entry needs to know the other exists.
		containerCreateMutationEntry,
		libpodContainerCreateMutationEntry,
		{http.MethodPost, matchesContainerCreateInspection, inspectSeverityCritical, newContainerCreatePolicy(cfg.ContainerCreate).inspect, "failed to inspect container create request body", "unable to inspect container create request body"},
		// libpod container-create is path-exclusive with the Docker-compat
		// entry above (isLibpodContainerCreatePath vs
		// matchesContainerCreateInspection never both match the same
		// normalized path — see TestInspectorRoutingIsPathExclusive), so a
		// crafted body can never reach the wrong family's gates regardless
		// of which shape it carries.
		{http.MethodPost, matchesLibpodContainerCreateInspection, inspectSeverityCritical, newLibpodContainerCreatePolicy(cfg.LibpodContainerCreate).inspect, "failed to inspect libpod container create request body", "unable to inspect libpod container create request body"},
		// Docker 24 applies a HostConfig sent as the start body below API 1.24,
		// after every create check has passed, so a start body is refused
		// outright. It is not a create inspector and shares no config.
		{http.MethodPost, matchesContainerStartInspection, inspectSeverityCritical, newContainerStartPolicy().inspect, "failed to inspect container start request body", "unable to inspect container start request body"},
		{http.MethodPost, matchesExecInspection, inspectSeverityHigh, newExecPolicy(cfg.Exec).inspect, "failed to inspect exec request body", "unable to inspect exec request body"},
		{http.MethodPost, matchesImagePullInspection, inspectSeverityHigh, newImagePullPolicy(cfg.ImagePull).inspect, "failed to inspect image pull request", "unable to inspect image pull request"},
		// GET /distribution/{name}/json makes the daemon contact the registry
		// the reference names, so it reuses request_body.image_pull's registry
		// allowlist (imagePullPolicy.inspectDistribution). It is the only GET
		// inspector; when no allowlist is configured the inspector is a no-op,
		// so an unrestricted deployment pays only a path prefix/suffix check.
		{http.MethodGet, matchesDistributionInspection, inspectSeverityHigh, newImagePullPolicy(cfg.ImagePull).inspectDistribution, "failed to inspect distribution request", "unable to inspect distribution request"},
		// Pushes send a local image, plugin or manifest to a registry the caller
		// names. Critical so no other matched entry can shadow it; the inspector
		// is a no-op unless request_body.image_push has an allowlist.
		{http.MethodPost, matchesImagePushInspection, inspectSeverityCritical, newImagePushPolicy(cfg.ImagePush).inspect, "failed to inspect image push request", "unable to inspect image push request"},
		{http.MethodPost, matchesBuildInspection, inspectSeverityCritical, newBuildPolicy(cfg.buildOptions()).inspect, "failed to inspect build request", "unable to inspect build request"},
		{http.MethodPost, matchesContainerUpdateInspection, inspectSeverityHigh, newContainerUpdatePolicy(cfg.ContainerUpdate).inspect, "failed to inspect container update request body", "unable to inspect container update request body"},
		{http.MethodDelete, matchesContainerRemoveInspection, inspectSeverityMedium, newContainerRemovePolicy(cfg.ContainerRemove).inspect, "failed to inspect container remove query", "unable to inspect container remove query"},
		{http.MethodPost, matchesLibpodPodPruneInspection, inspectSeverityMedium, newContainerRemovePolicy(cfg.ContainerRemove).inspectPodPrune, "failed to inspect libpod pod prune request", "unable to inspect libpod pod prune request"},
		// matchesContainerArchiveInspection covers the Docker-compat AND the
		// libpod spelling from one predicate. Podman registers both on the
		// identical compat.Archive handler, so one policy over one wire
		// format is the whole story here — see isContainerArchivePath.
		{http.MethodPut, matchesContainerArchiveInspection, inspectSeverityHigh, newContainerArchivePolicy(cfg.ContainerArchive).inspect, "failed to inspect container archive request body", "unable to inspect container archive request body"},
		{http.MethodPost, matchesImageLoadInspection, inspectSeverityHigh, newImageLoadPolicy(cfg.ImageLoad).inspect, "failed to inspect image load request body", "unable to inspect image load request body"},
		{http.MethodPost, matchesVolumeInspection, inspectSeverityMedium, newVolumePolicy(cfg.Volume).inspect, "failed to inspect volume create request body", "unable to inspect volume create request body"},
		// PUT /volumes/{name} is the Swarm cluster-volume update. It shares
		// cfg.Volume with the create entry above — one config block governs
		// the whole Docker-compat volume write surface — but needs its own
		// entry because it is a different method and a different body shape
		// (volume.UpdateOptions, not volume.CreateOptions). Path-exclusive
		// with the PUT container-archive entry above, so the severity-bucket
		// walk can never hand one body to the other inspector.
		{http.MethodPut, matchesVolumeUpdateInspection, inspectSeverityMedium, newVolumePolicy(cfg.Volume).inspectUpdate, "failed to inspect volume update request body", "unable to inspect volume update request body"},
		{http.MethodPost, matchesNetworkInspection, inspectSeverityHigh, newNetworkPolicy(cfg.Network).inspect, "failed to inspect network request body", "unable to inspect network request body"},
		{http.MethodPost, matchesSecretInspection, inspectSeverityMedium, newSecretPolicy(cfg.Secret).inspect, "failed to inspect secret create request body", "unable to inspect secret create request body"},
		{http.MethodPost, matchesConfigInspection, inspectSeverityMedium, newConfigPolicy(cfg.Config).inspect, "failed to inspect config create request body", "unable to inspect config create request body"},
		serviceMutationEntry,
		{http.MethodPost, matchesServiceInspection, inspectSeverityCritical, newServicePolicy(cfg.Service).inspect, "failed to inspect service request body", "unable to inspect service request body"},
		{http.MethodPost, matchesSwarmInspection, inspectSeverityCritical, newSwarmPolicy(cfg.Swarm).inspect, "failed to inspect swarm request body", "unable to inspect swarm request body"},
		{http.MethodPost, matchesNodeInspection, inspectSeverityHigh, newNodePolicy(cfg.Node).inspect, "failed to inspect node update request body", "unable to inspect node update request body"},
		{http.MethodPost, matchesPluginInspection, inspectSeverityCritical, newPluginPolicy(cfg.Plugin).inspect, "failed to inspect plugin request body", "unable to inspect plugin request body"},
		// libpod-native inspectors (#148). Exec is deliberately NOT listed
		// again here: matchesExecInspection above already covers both the
		// Docker-compat and libpod exec paths against the single shared
		// execPolicy entry (design doc decision C3).
		{http.MethodPost, matchesLibpodPlayKubeInspection, inspectSeverityHigh, newLibpodPlayKubePolicy(cfg.LibpodPlayKube).inspect, "failed to inspect libpod kube play query", "unable to inspect libpod kube play query"},
		{http.MethodPost, matchesLibpodPodCreateInspection, inspectSeverityCritical, newLibpodPodCreatePolicy(libpodPodCreateOptionsWithContainer(cfg)).inspect, "failed to inspect libpod pod create request body", "unable to inspect libpod pod create request body"},
		{http.MethodPost, matchesLibpodVolumeInspection, inspectSeverityMedium, newVolumePolicy(cfg.LibpodVolume).inspectLibpod, "failed to inspect libpod volume create request body", "unable to inspect libpod volume create request body"},
		{http.MethodPost, matchesLibpodNetworkInspection, inspectSeverityHigh, newNetworkPolicy(cfg.LibpodNetwork).inspectLibpod, "failed to inspect libpod network request body", "unable to inspect libpod network request body"},
		{http.MethodPost, matchesLibpodSecretInspection, inspectSeverityMedium, newLibpodSecretPolicy(cfg.LibpodSecret).inspect, "failed to inspect libpod secret create request", "unable to inspect libpod secret create request"},
		// libpod image pull shares cfg.ImagePull with the Docker-compat
		// entry above — one registry allowlist governs both surfaces, so an
		// operator cannot configure one and silently leave the other open.
		// It is a separate entry because libpod's query shape differs
		// (`reference`, case-folded and repeatable, no `fromSrc`); see
		// imagePullPolicy.inspectLibpod.
		{http.MethodPost, matchesLibpodImagePullInspection, inspectSeverityHigh, newImagePullPolicy(cfg.ImagePull).inspectLibpod, "failed to inspect libpod image pull request", "unable to inspect libpod image pull request"},
		// libpod image import is the counterpart of the Docker-compat
		// fromSrc import that the entry above already gates, so it reads the
		// same request_body.image_pull.allow_imports flag rather than a
		// second one. Separate entry because the two live on different
		// paths in Podman's route table — see
		// imagePullPolicy.inspectLibpodImport.
		{http.MethodPost, matchesLibpodImageImportInspection, inspectSeverityHigh, newImagePullPolicy(cfg.ImagePull).inspectLibpodImport, "failed to inspect libpod image import request", "unable to inspect libpod image import request"},
		// libpod container update shares cfg.ContainerUpdate with the
		// Docker-compat entry above — one set of allow_* gates governs both
		// surfaces. It is a separate entry because libpod's body is
		// handlers.UpdateEntities (flattened OCI resources plus healthcheck
		// blocks) and its restart policy lives in the query string, not the
		// body; see containerUpdatePolicy.inspectLibpod.
		{http.MethodPost, matchesLibpodContainerUpdateInspection, inspectSeverityHigh, newContainerUpdatePolicy(cfg.ContainerUpdate).inspectLibpod, "failed to inspect libpod container update request body", "unable to inspect libpod container update request body"},
		// #185 phase 1: deny-only guard for the opaque BuildKit tunnel
		// endpoints when request_body.buildkit is configured — see
		// buildkit.go's buildkitPolicy.inspect doc comment. Never reads the
		// request body, so it costs nothing when TunnelConfigured is false
		// (the default).
		{http.MethodPost, matchesBuildkitTunnelInspection, inspectSeverityCritical, newBuildkitPolicy(cfg.Buildkit).inspect, "failed to inspect buildkit tunnel request", "unable to inspect buildkit tunnel request"},
	}
	byMethod := groupInspectPoliciesByMethod(all)
	return runtimePolicy{
		rules:                   rules,
		holdRules:               holdRuleIndexes(rules),
		denyResponseVerbosity:   cfg.DenyResponseVerbosity,
		inspectPoliciesByMethod: byMethod,
		requiredMutations: []requiredMutation{
			{policy: containerCreateMutationEntry, mutation: containerCreateMutation},
			{policy: libpodContainerCreateMutationEntry, mutation: libpodContainerCreateMutation},
			{policy: serviceMutationEntry, mutation: serviceMutation},
		},
	}
}

// holdRuleIndexes collects the Index of every hold rule in rules. An Index
// shared by a hold and a non-hold rule is dropped, so a match that cannot be
// attributed to one rule is read as the deny it compiles to.
func holdRuleIndexes(rules []*CompiledRule) map[int]struct{} {
	seen := make(map[int]bool)
	for _, rule := range rules {
		if rule == nil {
			continue
		}
		if prev, ok := seen[rule.Index]; ok {
			seen[rule.Index] = prev && rule.Hold
			continue
		}
		seen[rule.Index] = rule.Hold
	}
	var holds map[int]struct{}
	for index, hold := range seen {
		if !hold {
			continue
		}
		if holds == nil {
			holds = make(map[int]struct{})
		}
		holds[index] = struct{}{}
	}
	return holds
}

// isHoldRule reports whether the rule at ruleIndex is a hold rule.
func (p runtimePolicy) isHoldRule(ruleIndex int) bool {
	_, ok := p.holdRules[ruleIndex]
	return ok
}

// runRequiredMutations applies the enforce-mode admission mutations to a
// request that a warn or audit rollout is about to forward after its rule
// denied it. The inspectors never ran for such a request, so without this the
// daemon would receive the client's original body and skip a rewrite the
// operator configured as mandatory. Only surfaces with an enforce rule are
// touched; a rewrite that fails is reported hard, so the request is refused
// instead of forwarded unmodified.
func runRequiredMutations(activePolicy runtimePolicy, logger *slog.Logger, w http.ResponseWriter, r *http.Request, normPath string) (reason, reasonCode string, status int, failed bool) {
	for _, required := range activePolicy.requiredMutations {
		if r.Method != required.policy.method || !required.policy.matches(normPath) || !required.mutation.hasEnforceRules(normPath) {
			continue
		}
		rc := http.NewResponseController(w)
		if err := rc.SetReadDeadline(time.Now().Add(bodyReadTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			logger.Debug("filter: slowloris read deadline not applied", "error", err)
		}
		denyReason, err := required.policy.inspect(logger, r, normPath)
		if clearErr := rc.SetReadDeadline(time.Time{}); clearErr != nil && !errors.Is(clearErr, http.ErrNotSupported) {
			logger.Error("filter: failed to clear slowloris read deadline", "error", clearErr)
		}
		if err != nil {
			if rejection, ok := requestRejectionFromError(err); ok {
				code := rejection.reasonCode
				if code == "" {
					code = requestRejectionReasonCode(rejection.status)
				}
				return rejection.reason, code, rejection.status, true
			}
			logRequestError(logger, r, slog.LevelError, required.policy.errorLogMessage, err)
			return required.policy.denyReasonOnError, reasonCodeRequestBodyInspectionFailed, http.StatusForbidden, true
		}
		if denyReason != "" {
			return denyReason, reasonCodeRequestBodyPolicyDenied, http.StatusForbidden, true
		}
	}
	return "", "", 0, false
}

func matchesContainerCreateInspection(normalizedPath string) bool {
	return normalizedPath == "/containers/create"
}

func matchesLibpodContainerCreateInspection(normalizedPath string) bool {
	return isLibpodContainerCreatePath(normalizedPath)
}

func matchesExecInspection(normalizedPath string) bool {
	// Covers both the Docker-compat and libpod exec families — see the
	// shared execPolicy/ExecOptions doc comments (#148 design doc C3).
	return isExecCreatePath(normalizedPath) || isExecStartPath(normalizedPath) ||
		isLibpodExecCreatePath(normalizedPath) || isLibpodExecStartPath(normalizedPath) ||
		isExecResizePath(normalizedPath)
}

func matchesImagePullInspection(normalizedPath string) bool {
	return normalizedPath == "/images/create"
}

func matchesDistributionInspection(normalizedPath string) bool {
	return isDistributionInspectPath(normalizedPath)
}

func matchesBuildInspection(normalizedPath string) bool {
	// isLibpodBuildPath covers POST /libpod/local/build alongside
	// POST /libpod/build. The local spelling cannot actually be inspected —
	// its context is a daemon-host path, not a body — so buildPolicy denies
	// it outright unless the blind-write acknowledgment is set. It is routed
	// here anyway so that denial happens in the one place that already owns
	// the build surface, instead of the endpoint sitting outside every
	// matcher and being forwarded unexamined.
	return normalizedPath == "/build" || isLibpodBuildPath(normalizedPath)
}

func matchesContainerUpdateInspection(normalizedPath string) bool {
	return isContainerUpdatePath(normalizedPath)
}

// matchesContainerRemoveInspection covers the Docker-compat and the libpod
// container remove spelling, which Podman serves from one
// compat.RemoveContainer, plus Podman's pod remove and kube down, which
// remove containers and their volumes too. containerRemovePolicy picks what
// each route needs by path.
func matchesContainerRemoveInspection(normalizedPath string) bool {
	_, ok := containerRemoveRouteFor(normalizedPath)
	return ok
}

func matchesLibpodPodPruneInspection(normalizedPath string) bool {
	return normalizedPath == LibpodPodPrunePath
}

func matchesContainerArchiveInspection(normalizedPath string) bool {
	return isContainerArchivePath(normalizedPath)
}

func matchesImageLoadInspection(normalizedPath string) bool {
	// POST /libpod/images/load takes the identical archive body with no
	// query parameters, so the same policy reads the same manifest.json off
	// it. POST /libpod/local/images/load is here for the same reason
	// /libpod/local/build is in matchesBuildInspection: it has no body to
	// read, so it is denied rather than inspected.
	return normalizedPath == "/images/load" || isLibpodImageLoadPath(normalizedPath) || isLibpodLocalImageLoadPath(normalizedPath)
}

func matchesVolumeInspection(normalizedPath string) bool {
	return normalizedPath == "/volumes/create"
}

func matchesVolumeUpdateInspection(normalizedPath string) bool {
	return isVolumeUpdatePath(normalizedPath)
}

func matchesNetworkInspection(normalizedPath string) bool {
	return isNetworkWritePath(normalizedPath)
}

func matchesSecretInspection(normalizedPath string) bool {
	return normalizedPath == "/secrets/create"
}

func matchesConfigInspection(normalizedPath string) bool {
	return normalizedPath == "/configs/create"
}

func matchesServiceInspection(normalizedPath string) bool {
	return isServiceWritePath(normalizedPath)
}

func matchesSwarmInspection(normalizedPath string) bool {
	switch normalizedPath {
	case "/swarm/init", "/swarm/join", "/swarm/update", "/swarm/unlock":
		return true
	default:
		return false
	}
}

func matchesNodeInspection(normalizedPath string) bool {
	return isNodeUpdatePath(normalizedPath)
}

func matchesPluginInspection(normalizedPath string) bool {
	return normalizedPath == "/plugins/pull" || normalizedPath == "/plugins/create" || isPluginUpgradePath(normalizedPath) || isPluginSetPath(normalizedPath)
}

func matchesLibpodPodCreateInspection(normalizedPath string) bool {
	return isLibpodPodCreatePath(normalizedPath)
}

func matchesLibpodPlayKubeInspection(normalizedPath string) bool {
	return isLibpodPlayKubeCreatePath(normalizedPath)
}

func matchesLibpodVolumeInspection(normalizedPath string) bool {
	return normalizedPath == libpodPathPrefix+"volumes/create"
}

// matchesLibpodNetworkInspection covers the whole libpod network write
// surface from the same predicate networkPolicy.inspectLibpod dispatches on,
// so the middleware table cannot admit a narrower set of paths than the
// inspector handles.
func matchesLibpodNetworkInspection(normalizedPath string) bool {
	return isLibpodNetworkWritePath(normalizedPath)
}

func matchesLibpodSecretInspection(normalizedPath string) bool {
	return normalizedPath == libpodPathPrefix+"secrets/create"
}

func matchesLibpodImagePullInspection(normalizedPath string) bool {
	return isLibpodImagePullPath(normalizedPath)
}

func matchesLibpodImageImportInspection(normalizedPath string) bool {
	return isLibpodImageImportPath(normalizedPath)
}

func matchesLibpodContainerUpdateInspection(normalizedPath string) bool {
	return isLibpodContainerUpdatePath(normalizedPath)
}

// inspectBucketCapacity bounds how many policies of a single severity may
// match the same method in inspectAllowedRequest. Sized to comfortably hold
// the current static policy list with headroom; if a future contributor adds
// inspectors past this cap, compileRuntimePolicy panics at startup so the
// overflow is loud rather than silent.
const inspectBucketCapacity = 16

// groupInspectPoliciesByMethod buckets the static policy list by HTTP method
// and panics if any (method, severity) group would overflow inspectBuckets at
// request time. The bucket walk in inspectAllowedRequest silently drops
// overflow entries, which would disable enforcement for the dropped
// inspectors — a future contributor adding a 17th POST/critical policy must
// bump inspectBucketCapacity rather than let that happen quietly.
//
// Extracted from compileRuntimePolicy so the per-(method, severity) counting
// + overflow check are testable in isolation; calling compileRuntimePolicy
// directly only exercises the hardcoded 15-inspector list, which never
// stresses the >cap branch.
func groupInspectPoliciesByMethod(all []requestInspectPolicy) map[string][]requestInspectPolicy {
	byMethod := make(map[string][]requestInspectPolicy, 2)
	for _, p := range all {
		byMethod[p.method] = append(byMethod[p.method], p)
	}
	for method, ps := range byMethod {
		var sevCounts [3]int
		for _, p := range ps {
			sevCounts[int(p.severity)]++
		}
		for sev, n := range sevCounts {
			if n > inspectBucketCapacity {
				panic(fmt.Sprintf("filter: inspectBuckets capacity %d exceeded for method %s severity %d: %d policies", inspectBucketCapacity, method, sev, n))
			}
		}
	}
	return byMethod
}

// inspectBuckets holds matched policies grouped by severity for zero-alloc
// single-pass triage in inspectAllowedRequest. The array is stack-allocated
// because [3][16] fits on the frame and the slice backing p.inspectPolicies
// caps out at ~15 entries.
type inspectBuckets [3][inspectBucketCapacity]*requestInspectPolicy

func (p runtimePolicy) inspectAllowedRequest(logger *slog.Logger, r *http.Request, normalizedPath string) (string, string, int) {
	reason, code, status, _ := p.inspectAllowedRequestDetail(logger, r, normalizedPath)
	return reason, code, status
}

// inspectAllowedRequestDetail is inspectAllowedRequest plus whether the
// refusal is hard, one warn and audit rollout must not pass through.
func (p runtimePolicy) inspectAllowedRequestDetail(logger *slog.Logger, r *http.Request, normalizedPath string) (string, string, int, bool) {
	var buckets inspectBuckets
	var counts [3]int

	for i := range p.inspectPoliciesByMethod[r.Method] {
		policy := &p.inspectPoliciesByMethod[r.Method][i]
		if policy.matches != nil && !policy.matches(normalizedPath) {
			continue
		}
		sev := int(policy.severity)
		if counts[sev] < len(buckets[sev]) {
			buckets[sev][counts[sev]] = policy
			counts[sev]++
		}
	}

	// Walk severity buckets from highest to lowest; run inspect on the first
	// non-empty bucket only.
	for sev := len(buckets) - 1; sev >= 0; sev-- {
		if counts[sev] == 0 {
			continue
		}
		for _, policy := range buckets[sev][:counts[sev]] {
			denyReason, err := policy.inspect(logger, r, normalizedPath)
			if err != nil {
				if rejection, ok := requestRejectionFromError(err); ok {
					code := rejection.reasonCode
					if code == "" {
						code = requestRejectionReasonCode(rejection.status)
					}
					return rejection.reason, code, rejection.status, rejection.hard
				}
				logRequestError(logger, r, slog.LevelError, policy.errorLogMessage, err)
				return policy.denyReasonOnError, reasonCodeRequestBodyInspectionFailed, http.StatusForbidden, isHardInspectionError(err)
			}
			if denyReason != "" {
				return denyReason, reasonCodeRequestBodyPolicyDenied, http.StatusForbidden, false
			}
		}
		return "", "", 0, false
	}
	return "", "", 0, false
}

func denyWithReasonCode(w http.ResponseWriter, r *http.Request, logger *slog.Logger, reasonCode, reason string, verbosity DenyResponseVerbosity) {
	if meta := logging.MetaForRequest(w, r); meta != nil {
		meta.Decision = string(ActionDeny)
		meta.ReasonCode = reasonCode
		meta.Reason = reason
		if meta.NormPath == "" {
			meta.SetNormPath(r.Method, NormalizePath(r.URL.Path))
		}
	}
	if err := httpjson.Write(w, http.StatusForbidden, denyResponse(r, reasonCode, reason, verbosity)); err != nil {
		logRequestError(logger, r, slog.LevelError, "failed to encode denial response", err)
	}
}

func ruleDecisionReasonCode(action Action, reason string) string {
	switch action {
	case ActionAllow:
		return reasonCodeMatchedAllowRule
	case ActionDeny:
		if reason == ReasonNoMatchingAllowRule {
			return reasonCodeNoMatchingAllowRule
		}
		return reasonCodeMatchedDenyRule
	default:
		return ""
	}
}

func requestRejectionReasonCode(status int) string {
	if status == http.StatusRequestEntityTooLarge {
		return reasonCodeRequestBodyTooLarge
	}
	return reasonCodeRequestBodyPolicyDenied
}

func denyResponse(r *http.Request, reasonCode, reason string, verbosity DenyResponseVerbosity) DenialResponse {
	resp := DenialResponse{
		Message: "request denied by sockguard policy",
	}
	if verbosity == DenyResponseVerbosityMinimal {
		return resp
	}

	resp.ReasonCode = reasonCode
	resp.Method = r.Method
	resp.Path = redactDeniedPath(r.URL.Path)
	resp.Reason = reason
	return resp
}

func redactDeniedPath(requestPath string) string {
	if requestPath == "" {
		return ""
	}

	cleanedPath := apipath.CanonicalizePath(requestPath)
	normalizedPath := apipath.StripVersionPrefix(cleanedPath)

	var versionPrefix string
	if normalizedPath != cleanedPath && strings.HasSuffix(cleanedPath, normalizedPath) {
		versionPrefix = strings.TrimSuffix(cleanedPath, normalizedPath)
	}

	switch {
	case strings.HasPrefix(normalizedPath, "/secrets/"):
		return versionPrefix + "/secrets/<redacted>"
	case normalizedPath == "/swarm/unlockkey":
		return versionPrefix + "/swarm/<redacted>"
	default:
		return requestPath
	}
}

// libpodPodCreateOptionsWithContainer hands the pod create inspector the
// libpod container create options, so a pod's inherited mounts, devices,
// security options, sysctls and joined namespaces are held to the same lists
// a container is.
func libpodPodCreateOptionsWithContainer(cfg PolicyConfig) LibpodPodCreateOptions {
	opts := cfg.LibpodPodCreate
	opts.Container = cfg.LibpodContainerCreate
	return opts
}
