package visibility

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/bodycodec"
	"github.com/codeswhat/sockguard/v3/app/internal/dockerclient"
	"github.com/codeswhat/sockguard/v3/app/internal/dockerfilters"
	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/inspectcache"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/lookupbudget"
	"github.com/codeswhat/sockguard/v3/app/internal/responsefilter"
	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

// patternBufferPool pools bytes.Buffer instances so the pattern-filter writer
// avoids fresh allocations + grow-copies for every list-endpoint response.
// One buffer per writer collects the upstream body; flushFiltered acquires a
// second buffer for the filtered output. Both are returned to the pool after
// the response bytes are copied into the underlying writer.
var patternBufferPool = sync.Pool{
	New: func() any { return new(bytes.Buffer) },
}

func acquirePatternBuffer() *bytes.Buffer {
	buf, _ := patternBufferPool.Get().(*bytes.Buffer)
	if buf == nil {
		buf = &bytes.Buffer{}
	}
	buf.Reset()
	return buf
}

func releasePatternBuffer(buf *bytes.Buffer) {
	if buf == nil {
		return
	}
	patternBufferPool.Put(buf)
}

const (
	reasonCodeVisibilityPolicyMisconfigured = "visibility_policy_misconfigured"
	reasonCodeVisibilityProfileUnresolved   = "visibility_profile_unresolved"
	reasonCodeVisibilityFilterInvalid       = "visibility_filter_invalid"
	reasonCodeVisibilityFilterKeyInvalid    = "visibility_filter_key_invalid"
	reasonCodeVisibilityPodmanVolumeFilter  = "visibility_podman_volume_filter_unscopeable"
	reasonCodeVisibilitySwarmLabelScope     = "visibility_swarm_labels_unscopeable"
	reasonCodeVisibilityPolicyLookupFailed  = "visibility_policy_lookup_failed"
	reasonCodeVisibilityPolicyHidResource   = "visibility_policy_hid_resource"
	reasonCodeVisibilityResourceNotFound    = "visibility_resource_not_found"
	reasonCodeVisibilityResponseTooLarge    = "visibility_response_too_large"
	// The two events reason codes now mean a label selector on a key Podman
	// overwrites in event attributes, which cannot be verified on the stream.
	reasonCodeVisibilityPodmanEvents     = "visibility_podman_events_unscopeable"
	reasonCodeVisibilityPodmanSecretList = "visibility_podman_secret_list_unscopeable" // #nosec G101 -- reason code, not a credential
	reasonCodeVisibilityLibpodDataUsage  = "visibility_libpod_data_usage_unscopeable"
	reasonCodeVisibilityLibpodEvents     = "visibility_libpod_events_unscopeable"
	reasonCodeVisibilityNotModified      = "visibility_not_modified_unfilterable"

	reasonCodeVisibilityMembershipBudget = "visibility_membership_lookup_budget_exceeded"
)

// membershipBudgetRefusalMessage is the client-facing reason for refusing a
// network or pod response that names more members than the per-request lookup
// budget covers.
const membershipBudgetRefusalMessage = "response names more members than the membership lookup budget allows"

// notModifiedRefusalMessage is the client-facing reason for the 304 refusal.
// It names the upstream rather than the policy: no axis of the policy is
// involved in the decision, and an operator reading it should be looking at
// what answered the request.
const notModifiedRefusalMessage = "upstream returned 304 Not Modified for a filtered read"

// filter.ResponseTooLargeMessage is the client-facing reason for both size
// refusals: a raw body that overran the buffer, and a compressed one whose
// decoded form overran the same cap. They are one verdict reached at two
// points, so they read the same to a client and carry the same reason code.

// errNotModifiedUnfilterable marks the 304 refusal so
// filterResponseThroughWriter can give it its own reason code instead of the
// generic flush-failure one. See commitIfUnfilterable.
var errNotModifiedUnfilterable = errors.New(notModifiedRefusalMessage)

// Options configures label-based visibility control on Docker read endpoints.
type Options struct {
	VisibleResourceLabels []string
	// NamePatterns is a list of glob patterns matched against container Names[0]
	// (leading "/" stripped) and image RepoTags short names. When non-empty,
	// a resource must match at least one pattern to be visible.
	NamePatterns []string
	// ImagePatterns is a list of glob patterns matched against the container
	// Image field and image RepoTags full references. When non-empty, a
	// resource must match at least one pattern to be visible.
	ImagePatterns []string
	// Networks is a list of exact network names. When non-empty, a container
	// must be attached to at least one of them to be visible, and GET /networks
	// and GET /networks/{id} show only those networks, with each Containers map
	// narrowed to the containers the policy lets through. Images, volumes and
	// the rest are untouched.
	Networks       []string
	Profiles       map[string]Policy
	ResolveProfile func(*http.Request) (string, bool)
	// UpstreamFlavor is the engine behind the upstream socket, resolved at
	// startup from upstream.flavor (see internal/upstreamflavor). It changes
	// exactly one thing: how GET /events is handled, because Podman evaluates
	// several values under one event filter key disjunctively where dockerd
	// ANDs them, so the append-style injection every other list endpoint uses
	// widens that stream on Podman instead of narrowing it.
	//
	// The zero value means Docker — the semantics every construction site had
	// before this field existed. `auto` never resolves to the zero value:
	// resolveUpstreamFlavor fails startup rather than leaving it empty, so
	// production always sets it explicitly and
	// TestServeChainPassesResolvedFlavorToVisibility pins that wiring.
	UpstreamFlavor upstreamflavor.Flavor
	// PodmanConjunctiveVolumeFilters is true only when all upstream endpoints
	// positively report a released Podman version with AND across volume filter keys.
	PodmanConjunctiveVolumeFilters bool
	// BodyReadTimeout bounds how long this layer waits on the client for a
	// request body it has to read before forwarding. Zero uses
	// defaultBodyReadTimeout, which mirrors the filter's inspection deadline.
	BodyReadTimeout time.Duration
}

// Policy defines per-profile visibility overrides.
type Policy struct {
	VisibleResourceLabels []string
	// NamePatterns is a per-profile glob pattern list. See Options.NamePatterns.
	NamePatterns []string
	// ImagePatterns is a per-profile glob pattern list. See Options.ImagePatterns.
	ImagePatterns []string
	// Networks is a per-profile network-name list. See Options.Networks.
	Networks []string
}

type compiledSelector struct {
	key      string
	value    string
	hasValue bool
}

// compiledPolicy holds the compiled visibility policy for a single scope
// (default or per-profile). All axes are ANDed: a resource must pass every
// configured axis to be considered visible.
type compiledPolicy struct {
	selectors     []compiledSelector
	namePatterns  []compiledPattern
	imagePatterns []compiledPattern
	// networks holds exact network names. Matching is case-sensitive and
	// applies to containers only.
	networks []string
}

// hasPatternAxes reports whether any response-derived axis (name, image or
// network) is set. Every one of them is read from a list item or an inspect
// body rather than pushed upstream as a label filter.
func (p *compiledPolicy) hasPatternAxes() bool {
	return p.hasNameOrImagePatterns() || len(p.networks) > 0
}

// hasNameOrImagePatterns reports whether the name or image glob axis is set.
func (p *compiledPolicy) hasNameOrImagePatterns() bool {
	return len(p.namePatterns) > 0 || len(p.imagePatterns) > 0
}

// hasMetaAxes reports whether any non-label axis applies to the given
// resource kind. Name and image globs cover containers and images; the
// network axis covers containers only.
func (p *compiledPolicy) hasMetaAxes(kind dockerresource.Kind) bool {
	switch kind {
	case dockerresource.KindContainer:
		return p.hasPatternAxes()
	case dockerresource.KindImage:
		return p.hasNameOrImagePatterns()
	}
	return false
}

// networkAxisMatches reports whether any attached network is listed. An empty
// networks axis means no restriction; a container attached to nothing (or whose
// body carries no network info) fails a non-empty axis.
func (p *compiledPolicy) networkAxisMatches(attached []string) bool {
	if len(p.networks) == 0 {
		return true
	}
	for _, name := range attached {
		if slices.Contains(p.networks, name) {
			return true
		}
	}
	return false
}

// resourceMeta holds name and image reference metadata fetched from Docker for
// pattern-axis visibility checks. Only populated when at least one pattern axis
// is configured on the active policy.
type resourceMeta struct {
	// names holds container names as returned by Docker (e.g. ["/traefik"]).
	names []string
	// image is the container's Image field (may be an image ID or ref).
	image string
	// repoTags is the image's RepoTags (e.g. ["traefik:latest"]).
	repoTags []string
	// networks holds the names of the networks a container is attached to.
	// Only populated for containers; nil means attached to none.
	networks []string
}

type resourceDetails struct {
	// id is the immutable ID the daemon resolved the requested name to, read
	// from the same inspect response as the labels and metadata. Empty when
	// the response carried none or an unusable one.
	id     string
	labels map[string]string
	meta   *resourceMeta
}

type visibilityDeps struct {
	inspectResource        func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error)
	inspectExec            func(context.Context, string) (string, bool, error)
	inspectResourceMeta    func(context.Context, dockerresource.Kind, string) (*resourceMeta, bool, error)
	inspectResourceDetails func(context.Context, dockerresource.Kind, string) (*resourceDetails, bool, error)
}

type upstreamInspector struct {
	client *http.Client
}

// Middleware enforces label-based visibility on list, events, and inspect
// reads. Requests to hidden resources fail closed with a 404 so callers do not
// gain an oracle for resource existence.
func Middleware(upstreamSocket string, logger *slog.Logger, opts Options) func(http.Handler) http.Handler {
	return middlewareWithDeps(logger, opts, newVisibilityDeps(upstreamSocket))
}

// MiddlewareWithRoundTripper is Middleware over the shared upstream RoundTripper
// (typically an *upstream.Resolver) so visibility inspects follow the same
// active endpoint as the proxied request under failover.
func MiddlewareWithRoundTripper(rt http.RoundTripper, logger *slog.Logger, opts Options) func(http.Handler) http.Handler {
	return middlewareWithDeps(logger, opts, newVisibilityDepsClient(dockerclient.NewWithRoundTripper(rt)))
}

func middlewareWithDeps(logger *slog.Logger, opts Options, deps visibilityDeps) func(http.Handler) http.Handler {
	defaultPolicy, mergedProfilePolicies, ok := compileVisibilityPolicies(logger, opts)
	if !ok {
		return misconfiguredVisibilityMiddleware()
	}

	if len(defaultPolicy.selectors) == 0 && !defaultPolicy.hasPatternAxes() && len(mergedProfilePolicies) == 0 {
		return func(next http.Handler) http.Handler { return next }
	}

	// Hoisted out of the request closure: the flavor is fixed for the life of
	// the process (upstream.flavor is reload-immutable and the chain is
	// rebuilt on reload anyway), so the request path compares a bool rather
	// than a string.
	podmanUpstream := opts.UpstreamFlavor == upstreamflavor.Podman

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			effectivePolicy, ok := resolveEffectivePolicy(opts, mergedProfilePolicies, defaultPolicy, w, r)
			if !ok {
				return
			}

			hasSelectors := len(effectivePolicy.selectors) > 0
			hasPatterns := effectivePolicy.hasPatternAxes()
			if !hasSelectors && !hasPatterns {
				next.ServeHTTP(w, r)
				return
			}
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				// A create that names an existing volume or native network is
				// answered with that resource, so it reads like an inspect and
				// gets the same label check first.
				if r.Method == http.MethodPost && hasSelectors {
					createPath := normalizedPathForRequest(w, r)
					if kind, ok := createPreflightKind(createPath); ok {
						handleVisibilityCreatePreflight(logger, next, w, r, deps, &effectivePolicy, createPath, kind, opts.BodyReadTimeout)
						return
					}
				}
				// Visibility is read-side, with two Podman POSTs the exception:
				// checkpoint ?export=1 streams the container's memory dump and
				// mount returns its rootfs path on the daemon host. Both
				// disclose a container's data, so they get the same hidden-
				// container 404 as the GET export they sit beside. Every other
				// write is scoped by ownership, not visibility.
				if r.Method == http.MethodPost && isLibpodContainerDataPostSuffix(r.URL.Path) {
					if normPath := normalizedPathForRequest(w, r); isLibpodContainerDataPost(normPath) {
						handleVisibilityInspectRequest(logger, next, deps, w, r, normPath, &effectivePolicy)
						return
					}
				}
				next.ServeHTTP(w, r)
				return
			}

			normPath := normalizedPathForRequest(w, r)
			// GET /system/df enumerates every container, volume and image on
			// the host and accepts no `filters` query parameter, so it can only
			// be constrained on the response. It is deliberately NOT in
			// needsVisibilityLabelFilter: injecting a `filters=` param the
			// endpoint does not define would be meaningless at best. HEAD is
			// claimed here too: it has no body to filter, but the daemon sizes
			// and validates one over the whole host inventory, and falling
			// through would forward that metadata to a caller the policy
			// scopes.
			if (r.Method == http.MethodGet || r.Method == http.MethodHead) && normPath == responsefilter.SystemDataUsagePath {
				handleVisibilitySystemDataUsageRequest(logger, next, w, r, &effectivePolicy)
				return
			}
			// On a Podman upstream the Docker-compat GET /events is the same
			// handler Podman serves /libpod/events from, and it evaluates
			// several values under one filter key disjunctively. The
			// append-style injection below would widen that stream rather
			// than narrow it, so it gets a single-selector replacement and
			// every selector is verified per event. Docker upstreams take the
			// ordinary list path here, unchanged. See servePodmanEvents.
			if podmanUpstream && normPath == compatEventsPath {
				handlePodmanCompatEventsRequest(logger, next, w, r, &effectivePolicy)
				return
			}
			// The Docker-compat GET /secrets is the second endpoint whose
			// behavior depends on which engine answers it. On dockerd the
			// injected label filter below is correct; on Podman the same path
			// is compat.ListSecrets, the handler that also serves
			// GET /libpod/secrets/json, and its filter grammar accepts only
			// name and id, answering 500 for the label key. There is no
			// narrowed request to send and no in-proxy filter for the shape
			// yet, so a policy carrying selectors gets a refusal. A
			// patterns-only policy injects nothing here — the pattern
			// response filter covers containers and images only — so it is
			// forwarded untouched, exactly as the no-selector branch of
			// handlePodmanCompatEventsRequest does. HEAD is refused with GET
			// for the reason filter.LookupLibpodUnscopeableRead gives: there
			// is no body-filtering step it could need, so forwarding it is
			// the same unscoped disclosure. See
			// filter.PodmanCompatSecretListDenyReason.
			if podmanUpstream && hasSelectors && normPath == filter.PodmanCompatSecretListPath &&
				(r.Method == http.MethodGet || r.Method == http.MethodHead) {
				denyPodmanCompatSecretList(w, r)
				return
			}
			// Podman's native GET /libpod/system/df has the same
			// no-`filters`-parameter problem and no response the policy can be
			// applied to either: its image, container and volume entries carry
			// no labels, so neither the selector axes nor the name/image
			// pattern axes have a field to read. It is refused rather than
			// filtered — see
			// responsefilter.LibpodSystemDataUsageDenyReason. The refusal
			// covers HEAD too: falling through to needsVisibilityLabelFilter
			// or the inspect path below would forward it to the daemon
			// instead of refusing it.
			if (r.Method == http.MethodGet || r.Method == http.MethodHead) && normPath == responsefilter.LibpodSystemDataUsagePath {
				denyLibpodSystemDataUsage(w, r)
				return
			}
			// Three more libpod reads have that same shape — showmounted,
			// container stats and pod stats — each enumerating the host with
			// no labels for the selector axes, no name or image field for the
			// pattern axes, and no `filters` parameter to attach anything to.
			// They are refused rather than filtered. The set is
			// filter.LibpodUnscopeableReads(), shared with the ownership
			// middleware so the two layers cannot disagree about which
			// endpoints are refusable; each entry's doc comment carries its
			// shape evidence. HEAD is refused alongside GET: there is no
			// body-filtering step it could legitimately need, so gating on GET
			// alone would forward it to the daemon.
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				if read, ok := filter.LookupLibpodUnscopeableRead(normPath); ok {
					denyUnscopeableLibpodRead(w, r, read)
					return
				}
			}
			// Podman's native GET /libpod/events accepts the same `filters`
			// query parameter the Docker-compat /events does — it is literally
			// the same handler — but evaluates several values under one filter
			// key disjunctively, so the append-style injection every other list
			// endpoint uses would widen the stream instead of narrowing it. It
			// gets its own single-selector injection, with every selector
			// verified per event. See servePodmanEvents.
			if r.Method == http.MethodGet && normPath == LibpodEventsPath {
				handleLibpodVisibilityEventsRequest(logger, next, w, r, &effectivePolicy)
				return
			}
			if handleVisibilityImageExportRequest(logger, next, deps, w, r, normPath, &effectivePolicy) {
				return
			}
			if podmanUpstream && !opts.PodmanConjunctiveVolumeFilters && hasSelectors && (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
				filter.IsPodmanVolumeListPath(normPath) && refuseUnsupportedPodmanVolumeFilters(w, r) {
				return
			}
			if needsVisibilityLabelFilter(normPath) {
				handleVisibilityListRequest(logger, next, deps, w, r, normPath, &effectivePolicy, hasSelectors, hasPatterns)
				return
			}

			handleVisibilityInspectRequest(logger, next, deps, w, r, normPath, &effectivePolicy)
		})
	}
}

// compileVisibilityPolicies compiles the default and per-profile visibility
// policies once at construction. Profiles are reload-immutable, so cloning
// selectors/patterns on every request to compute the same merged
// compiledPolicy would be wasted work — each map entry holds the final
// merged compiledPolicy that requests reference by pointer. Returns ok=false
// after logging when any compilation fails so the caller can install the
// misconfigured-middleware fallback.
func compileVisibilityPolicies(logger *slog.Logger, opts Options) (compiledPolicy, map[string]compiledPolicy, bool) {
	defaultPolicy, err := compilePolicy(opts.VisibleResourceLabels, opts.NamePatterns, opts.ImagePatterns, opts.Networks)
	if err != nil {
		logger.Error("invalid visibility config", "error", err)
		return compiledPolicy{}, nil, false
	}
	warnPatternsWithoutSelectors(logger, "default", defaultPolicy)
	warnNetworksWithoutSelectors(logger, "default", defaultPolicy)
	defaultWarned := defaultPolicy.hasNameOrImagePatterns() && len(defaultPolicy.selectors) == 0
	defaultNetworksWarned := len(defaultPolicy.networks) > 0 && len(defaultPolicy.selectors) == 0
	merged := make(map[string]compiledPolicy, len(opts.Profiles))
	for name, policy := range opts.Profiles {
		compiled, err := compilePolicy(policy.VisibleResourceLabels, policy.NamePatterns, policy.ImagePatterns, policy.Networks)
		if err != nil {
			logger.Error("invalid visibility profile config", "profile", name, "error", err)
			return compiledPolicy{}, nil, false
		}
		mergedPolicy := compiledPolicy{
			selectors:     appendUniqueSelectors(slices.Clone(defaultPolicy.selectors), compiled.selectors...),
			namePatterns:  append(slices.Clone(defaultPolicy.namePatterns), compiled.namePatterns...),
			imagePatterns: append(slices.Clone(defaultPolicy.imagePatterns), compiled.imagePatterns...),
			networks:      appendUniqueStrings(slices.Clone(defaultPolicy.networks), compiled.networks...),
		}
		// Skip the per-profile warning when the default already warned — every
		// profile inherits the default's pattern axes, so it would just repeat
		// the same root cause N times.
		if !defaultWarned {
			warnPatternsWithoutSelectors(logger, "profile "+name, mergedPolicy)
		}
		if !defaultNetworksWarned {
			warnNetworksWithoutSelectors(logger, "profile "+name, mergedPolicy)
		}
		merged[name] = mergedPolicy
	}
	return defaultPolicy, merged, true
}

// warnPatternsWithoutSelectors logs once at construction when a visibility
// policy carries name/image patterns but no label selector. Pattern response
// filtering only covers /containers/json, /libpod/containers/json,
// /images/json and /libpod/images/json (see needsPatternResponseFilter); every
// other visibility-aware list endpoint is constrained solely by the label
// selectors injected into the upstream filter. So a patterns-only policy
// silently leaves /volumes, /services and the rest unrestricted. GET /events is
// the exception: its records are filtered by the name and image axes as they
// stream (see events_stream.go).
func warnPatternsWithoutSelectors(logger *slog.Logger, scope string, policy compiledPolicy) {
	if logger == nil || !policy.hasNameOrImagePatterns() || len(policy.selectors) > 0 {
		return
	}
	logger.Warn("visibility name/image patterns are set without any visible_resource_labels selector; "+
		"pattern filtering only applies to containers and images (/containers/json, /libpod/containers/json, /images/json, /libpod/images/json, and the "+
		"matching sections of /system/df) and the per-event filter on /events, so the other list endpoints stay unrestricted. "+
		"Add a label selector to constrain them",
		"scope", scope)
}

// warnNetworksWithoutSelectors is the visible_networks sibling of
// warnPatternsWithoutSelectors. The network axis is read from container list
// items, inspect bodies and the event stream, so every other non-container list
// stays unrestricted unless a label selector constrains it.
func warnNetworksWithoutSelectors(logger *slog.Logger, scope string, policy compiledPolicy) {
	if logger == nil || len(policy.networks) == 0 || len(policy.selectors) > 0 {
		return
	}
	logger.Warn("visibility visible_networks is set without any visible_resource_labels selector; "+
		"the network axis only applies to containers (/containers/json, /libpod/containers/json, per-container reads, and the "+
		"containers section of /system/df) and the per-event filter on /events, so the other list endpoints stay unrestricted. "+
		"Add a label selector to constrain them",
		"scope", scope)
}

func misconfiguredVisibilityMiddleware() func(http.Handler) http.Handler {
	return func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			logging.SetDeniedWithCode(w, r, reasonCodeVisibilityPolicyMisconfigured, "visibility policy misconfigured", filter.NormalizePath)
			_ = httpjson.Write(w, http.StatusInternalServerError, httpjson.ErrorResponse{Message: "visibility policy misconfigured"})
		})
	}
}

// resolveEffectivePolicy picks the per-request policy based on the optional
// profile resolver. Returns ok=false after writing a denial response when a
// profile was named but not registered.
func resolveEffectivePolicy(opts Options, profiles map[string]compiledPolicy, defaultPolicy compiledPolicy, w http.ResponseWriter, r *http.Request) (compiledPolicy, bool) {
	if opts.ResolveProfile == nil {
		return defaultPolicy, true
	}
	profileName, ok := opts.ResolveProfile(r)
	if !ok || profileName == "" {
		return defaultPolicy, true
	}
	profile, found := profiles[profileName]
	if !found {
		logging.SetDeniedWithCode(w, r, reasonCodeVisibilityProfileUnresolved, "visibility profile could not be resolved", filter.NormalizePath)
		_ = httpjson.Write(w, http.StatusInternalServerError, httpjson.ErrorResponse{Message: "visibility profile could not be resolved"})
		return compiledPolicy{}, false
	}
	return profile, true
}

// handleVisibilityListRequest applies selector-based label filter injection
// and (where supported) pattern-based response filtering for list endpoints.
func handleVisibilityListRequest(logger *slog.Logger, next http.Handler, deps visibilityDeps, w http.ResponseWriter, r *http.Request, normPath string, policy *compiledPolicy, hasSelectors, hasPatterns bool) {
	if hasSelectors {
		forwarded, err := addVisibilityLabelFilters(r, normPath, policy.selectors)
		if errors.Is(err, errSwarmLabelScope) {
			// An impossible conjunction cannot be sent to the Swarm label map
			// in any rollout mode without widening the policy.
			logging.SetDeniedWithCode(w, r, reasonCodeVisibilitySwarmLabelScope, err.Error(), nil)
			_ = httpjson.Write(w, http.StatusForbidden, httpjson.ErrorResponse{Message: err.Error()})
			return
		}
		if err != nil {
			logging.SetDeniedWithCode(w, r, filterErrorReasonCode(err), err.Error(), nil)
			_ = httpjson.Write(w, http.StatusBadRequest, httpjson.ErrorResponse{Message: err.Error()})
			return
		}
		// Forward the returned request: it carries the record of which label
		// values this layer injected, which ownership reads downstream.
		r = forwarded
	}
	// flushFiltered stays GET-only: a HEAD carries no body, and handing it an
	// empty buffer would fail the JSON-array check and turn a legitimate HEAD
	// into a 502. The HEAD is not forwarded untouched either. The daemon
	// computes its Content-Length and ETag over the list the pattern axes
	// exist to narrow, so the length counts the containers or images this
	// policy hides and the ETag fingerprints them. See
	// forwardHeadWithoutUpstreamRepresentation.
	if normPath == networkListPath {
		if r.Method == http.MethodHead {
			forwardHeadWithoutUpstreamRepresentation(logger, next, w, r)
			return
		}
		r = lookupbudget.Attach(r)
		filterResponseThroughWriter(logger, next, w, r, "visibility network list filter failed", func(fw *patternFilterWriter) error {
			return fw.flushNetworkList(r.Context(), deps, policy)
		})
		return
	}
	if normPath == libpodPodListPath && handlePodRead(logger, next, deps, w, r, normPath, policy) {
		return
	}
	// Every image list is rewritten, whatever axes the policy has: the
	// container count on each item covers containers the policy may hide. See
	// image_metadata.go.
	if responsefilter.IsImageListPath(normPath) || (hasPatterns && needsPatternResponseFilter(normPath) && policy.patternFilterApplies(normPath)) {
		if r.Method == http.MethodHead {
			forwardHeadWithoutUpstreamRepresentation(logger, next, w, r)
			return
		}
		filterResponseThroughWriter(logger, next, w, r, "visibility pattern list filter failed", func(fw *patternFilterWriter) error {
			return fw.flushFiltered(normPath, policy)
		})
		return
	}
	if normPath == compatEventsPath {
		// A long-lived stream cannot be buffered, so the name, image and network
		// axes are applied to each event as it arrives. See events_stream.go.
		// dockerd ANDs the injected selectors, so they are not re-checked in-stream.
		serveFilteredEvents(logger, next, w, r, policy, nil)
		return
	}
	next.ServeHTTP(w, r)
}

// filterResponseThroughWriter runs next with a response-buffering writer,
// applies flush to the buffered body, and converts an oversized upstream
// response or a flush failure into a fail-closed 502. Both the pattern-filtered
// list endpoints and GET /system/df share this plumbing; only the flush step
// differs.
func filterResponseThroughWriter(logger *slog.Logger, next http.Handler, w http.ResponseWriter, r *http.Request, failureReason string, flush func(*patternFilterWriter) error) {
	interceptingW := newPatternFilterWriter(w)
	defer interceptingW.release()
	next.ServeHTTP(interceptingW, r)
	if interceptingW.overflow {
		logger.ErrorContext(r.Context(), "visibility response filter: upstream response exceeds size limit",
			"limit_bytes", filter.ResponseBodyLimit(), "method", logging.SafeString(r.Method), "path", logging.SafeString(r.URL.Path))
		logging.SetDeniedWithCode(w, r, reasonCodeVisibilityResponseTooLarge, filter.ResponseTooLargeMessage(), nil)
		clearUpstreamRepresentationHeaders(w.Header())
		_ = httpjson.Write(w, http.StatusBadGateway, httpjson.ErrorResponse{Message: filter.ResponseTooLargeMessage()})
		return
	}
	if err := flush(interceptingW); err != nil {
		logger.ErrorContext(r.Context(), failureReason, "error", logging.SafeString(err.Error()))
		if !interceptingW.headerWritten {
			// failureReason names which flush step failed, so the 502 body and
			// the log record agree. Hard-coding the pattern-filter wording here
			// told an operator debugging a /system/df 502 to go and look at the
			// pattern axes, which are not what ran.
			reasonCode, message := reasonCodeVisibilityPolicyLookupFailed, failureReason
			switch {
			// A 304 is not a flush that failed, it is a response shape the
			// filter cannot act on, and the fix is on the upstream rather than
			// in the policy. It gets its own code so an operator is not sent
			// to read pattern axes that never ran.
			case errors.Is(err, errNotModifiedUnfilterable):
				reasonCode, message = reasonCodeVisibilityNotModified, notModifiedRefusalMessage
			// A compressed body that expands past the cap is the same verdict
			// the overflow branch above returns, reached one step later
			// because the raw bytes fit and the decoded ones do not.
			case errors.Is(err, bodycodec.ErrTooLarge):
				reasonCode, message = reasonCodeVisibilityResponseTooLarge, filter.ResponseTooLargeMessage()
			// A network or pod response that names more members than one
			// request may look up is refused whole, never narrowed in part.
			case errors.Is(err, lookupbudget.ErrExceeded):
				reasonCode, message = reasonCodeVisibilityMembershipBudget, membershipBudgetRefusalMessage
			}
			logging.SetDeniedWithCode(w, r, reasonCode, message, nil)
			clearUpstreamRepresentationHeaders(w.Header())
			_ = httpjson.Write(w, http.StatusBadGateway, httpjson.ErrorResponse{Message: message})
		}
	}
}

// forwardHeadWithoutUpstreamRepresentation forwards a HEAD whose GET twin this
// middleware filters on the response, with the daemon's representation
// metadata removed.
//
// A HEAD comes back as headers only, so there is no body for the policy to
// walk and nothing this layer can compute a truthful Content-Length or ETag
// from. Both describe the list the daemon holds, which on a pattern-filtered
// route or on /system/df is precisely the list the policy narrows: the length
// counts the items the client may not see, and the ETag is a validator for
// that unfiltered body, so it fingerprints them and, forwarded, hands the
// client a key to revalidate against later.
//
// It is answered rather than refused, which is the opposite of what the
// unscopeable libpod reads get, and the difference is which methods can be
// scoped at all. Those endpoints carry neither labels nor names, so no policy
// axis applies to any method and GET is refused too; HEAD is refused there
// only so a method-scoped gate cannot forward what GET could not. Here GET is
// fully scoped and only the HEAD's metadata is not, so a refusal would be a
// per-method status this package has nowhere else, and neither candidate says
// anything true: 405 claims the route rejects the method, which it does not,
// and 502 blames the upstream for a decision this proxy made. What the
// middleware does have is a rule that covers this exactly — the client never
// receives a representation header describing bytes it did not get, which is
// what clearUpstreamRepresentationHeaders enforces for commitFilteredBody and
// for both 502 paths. A HEAD is that rule's limit case at zero bytes.
//
// Go omits Content-Length on a HEAD when the handler declares none and writes
// no bytes, so the response goes out carrying no length rather than a
// synthesized 0.
//
// A recorded 304 is the one status this still refuses rather than answers.
// commitIfUnfilterable's reasoning is not about the body a GET would have
// filtered, it is about what a 304 means: the daemon is confirming a
// previously fetched representation is still current, and this proxy cannot
// vouch for what policy that representation was fetched under. A HEAD asking
// the same question gets the same answer, not the metadata-stripped 200 the
// rest of this function exists to produce. Conditional request headers are
// stripped before they reach the daemon (see
// responsefilter.StripConditionalRequestHeaders), so a real daemon has
// nothing to revalidate against and cannot produce this status on this path;
// the check stays unconditional anyway because the fail-closed claim in
// docs/content/docs/security.mdx does not carve out a method.
func forwardHeadWithoutUpstreamRepresentation(logger *slog.Logger, next http.Handler, w http.ResponseWriter, r *http.Request) {
	interceptingW := newPatternFilterWriter(w)
	defer interceptingW.release()
	next.ServeHTTP(interceptingW, r)
	if interceptingW.statusCode == http.StatusNotModified {
		logger.ErrorContext(r.Context(), notModifiedRefusalMessage,
			"method", logging.SafeString(r.Method), "path", logging.SafeString(r.URL.Path))
		logging.SetDeniedWithCode(w, r, reasonCodeVisibilityNotModified, notModifiedRefusalMessage, nil)
		clearUpstreamRepresentationHeaders(w.Header())
		_ = httpjson.Write(w, http.StatusBadGateway, httpjson.ErrorResponse{Message: notModifiedRefusalMessage})
		return
	}
	// Anything buffered is dropped rather than relayed. A daemon sends no body
	// on a HEAD, and one that does is not answering the request that was made.
	clearUpstreamRepresentationHeaders(w.Header())
	w.WriteHeader(interceptingW.statusCode)
}

// clearUpstreamRepresentationHeaders delegates to responsefilter so the header
// list has exactly one definition; the ownership middleware's /system/df
// interceptor needs the same one.
func clearUpstreamRepresentationHeaders(header http.Header) {
	responsefilter.ClearUpstreamRepresentationHeaders(header)
}

// handleVisibilityInspectRequest applies the inspect / single-resource
// visibility check and either forwards the request or returns 404 when the
// resource fails the policy.
func handleVisibilityInspectRequest(logger *slog.Logger, next http.Handler, deps visibilityDeps, w http.ResponseWriter, r *http.Request, normPath string, policy *compiledPolicy) {
	visible, missing, err := requestVisibilityWithPolicy(r.Context(), normPath, policy, deps)
	if err != nil {
		logger.ErrorContext(r.Context(), "visibility policy lookup failed", "error", logging.SafeString(err.Error()), "method", logging.SafeString(r.Method), "path", logging.SafeString(r.URL.Path))
		logging.SetDeniedWithCode(w, r, reasonCodeVisibilityPolicyLookupFailed, "visibility policy lookup failed", nil)
		_ = httpjson.Write(w, http.StatusBadGateway, httpjson.ErrorResponse{Message: "visibility policy lookup failed"})
		return
	}
	if missing {
		// The daemon's own 404 differs from the local one a hidden resource
		// gets (message text, headers), so forwarding it would let a client
		// tell a hidden name from an absent one. Answer both locally. Warn and
		// audit rollouts have no verdict to record here, since the policy hid
		// nothing, and forward so the daemon answers as it always did.
		if logging.MetaForRequest(w, r).AllowsPassThrough() {
			next.ServeHTTP(w, r)
			return
		}
		logging.SetDeniedWithCode(w, r, reasonCodeVisibilityResourceNotFound, "visibility policy resource not found", nil)
		_ = httpjson.Write(w, http.StatusNotFound, httpjson.ErrorResponse{Message: "resource not found"})
		return
	}
	if !visible {
		// #148 design doc item 5: prefix the human-readable reason for
		// libpod-family requests, matching internal/filter's libpod_*.go
		// inspectors' "libpod ... denied" convention.
		reason := "visibility policy hid resource"
		if isLibpodVisibilityPath(normPath) {
			reason = "libpod " + reason
		}
		// In warn / audit rollout mode, surface a would_deny verdict and let
		// the request reach the upstream so operators can measure visibility
		// impact before enforcing — consistent with every other deny gate.
		if meta := logging.MetaForRequest(w, r); meta.AllowsPassThrough() {
			logging.SetWouldDenyWithCode(w, r, reasonCodeVisibilityPolicyHidResource, reason, nil)
			next.ServeHTTP(w, r)
			return
		}
		logging.SetDeniedWithCode(w, r, reasonCodeVisibilityPolicyHidResource, reason, nil)
		_ = httpjson.Write(w, http.StatusNotFound, httpjson.ErrorResponse{Message: "resource not found"})
		return
	}
	if !pinVisibleRead(logger, w, r, normPath) {
		return
	}
	if handlePodRead(logger, next, deps, w, r, normPath, policy) {
		return
	}
	if isNetworkInspectPath(normPath) {
		if r.Method == http.MethodHead {
			forwardHeadWithoutUpstreamRepresentation(logger, next, w, r)
			return
		}
		r = lookupbudget.Attach(r)
		filterResponseThroughWriter(logger, next, w, r, "visibility network inspect filter failed", func(fw *patternFilterWriter) error {
			return fw.flushNetworkInspect(r.Context(), deps, policy, w, r)
		})
		return
	}
	if _, native := libpodNetworkInspectIdentifier(normPath); native && !strings.HasSuffix(normPath, "/exists") {
		if r.Method == http.MethodHead {
			forwardHeadWithoutUpstreamRepresentation(logger, next, w, r)
			return
		}
		r = lookupbudget.Attach(r)
		filterResponseThroughWriter(logger, next, w, r, "visibility network inspect filter failed", func(fw *patternFilterWriter) error {
			return fw.flushLibpodNetworkInspect(r.Context(), deps, policy)
		})
		return
	}
	if responsefilter.IsImageInspectPath(normPath) {
		if r.Method == http.MethodHead {
			forwardHeadWithoutUpstreamRepresentation(logger, next, w, r)
			return
		}
		filterResponseThroughWriter(logger, next, w, r, "visibility image inspect filter failed", func(fw *patternFilterWriter) error {
			return fw.flushImageInspect()
		})
		return
	}
	next.ServeHTTP(w, r)
}

// needsPatternResponseFilter reports whether the given normalized path is a
// list endpoint for which we support response-body pattern filtering.
func needsPatternResponseFilter(normPath string) bool {
	return normPath == "/containers/json" || normPath == libpodPrefix+"containers/json" ||
		normPath == "/images/json" || normPath == libpodPrefix+"images/json"
}

// patternFilterApplies reports whether the policy has an axis that the list
// response filter can act on for normPath. A networks-only policy has nothing
// to say about image lists, so they are forwarded without being buffered.
func (p *compiledPolicy) patternFilterApplies(normPath string) bool {
	switch normPath {
	case "/containers/json", libpodPrefix + "containers/json":
		return p.hasPatternAxes()
	case "/images/json", libpodPrefix + "images/json":
		return p.hasNameOrImagePatterns()
	}
	return false
}

// patternFilterWriter is a response-intercepting http.ResponseWriter that
// buffers the body so we can filter the JSON array before forwarding it.
// body is drawn from patternBufferPool and must be released via release()
// once flushFiltered has copied any retained bytes into the underlying writer.
type patternFilterWriter struct {
	underlying    http.ResponseWriter
	header        http.Header
	statusCode    int
	body          *bytes.Buffer
	headerWritten bool
	// overflow is set once the buffered body would exceed
	// filter.MaxResponseBodyBytes. Further bytes are discarded so the buffer
	// stays bounded; the caller turns the flag into a 502 once the upstream
	// copy completes.
	overflow bool
}

func newPatternFilterWriter(w http.ResponseWriter) *patternFilterWriter {
	return &patternFilterWriter{
		underlying: w,
		header:     w.Header(),
		statusCode: http.StatusOK,
		body:       acquirePatternBuffer(),
	}
}

func (p *patternFilterWriter) release() {
	releasePatternBuffer(p.body)
	p.body = nil
}

func (p *patternFilterWriter) Header() http.Header  { return p.header }
func (p *patternFilterWriter) WriteHeader(code int) { p.statusCode = code }

// Write buffers the upstream body until it reaches filter.MaxResponseBodyBytes.
// Past that cap it discards further bytes but still reports them as written so
// httputil.ReverseProxy completes its copy normally (returning an error here
// would make ReverseProxy panic with http.ErrAbortHandler, skipping the clean
// 502 path). The overflow flag bounds memory; flushFiltered / the caller turn
// it into a 502 once the copy finishes.
func (p *patternFilterWriter) Write(b []byte) (int, error) {
	if !p.overflow {
		if int64(p.body.Len())+int64(len(b)) > filter.ResponseBodyLimit() {
			p.overflow = true
		} else {
			return p.body.Write(b)
		}
	}
	return len(b), nil
}

// mustHaveEmptyBody reports whether the given HTTP status code requires an
// empty body per RFC 9110. Writing any bytes for these codes causes Go's
// http.ResponseWriter to downgrade the response to 502.
func mustHaveEmptyBody(code int) bool {
	switch code {
	case http.StatusNoContent, http.StatusNotModified:
		return true
	default:
		return false
	}
}

// commitIfUnfilterable forwards the buffered response untouched for the status
// codes no body filter applies to, reporting committed=true when it already
// wrote the response. Shared by flushFiltered and flushSystemDataUsage so both
// treat 204/304 and non-2xx identically.
func (p *patternFilterWriter) commitIfUnfilterable() (bool, error) {
	// A 304 is refused rather than forwarded, the same way a 2xx body that is
	// not the shape this filter walks is. There is nothing here to apply the
	// policy to and the response's whole meaning is "the copy you already have
	// is current" — a copy fetched under whatever policy was in force then,
	// which the client would go on using in place of a list this policy would
	// narrow. Nothing is written and headerWritten stays false on purpose, so
	// filterResponseThroughWriter can substitute the 502.
	//
	// Requests leave this proxy with their conditional headers stripped (see
	// responsefilter.StripConditionalRequestHeaders), so a daemon has nothing
	// to revalidate against and cannot reach this branch.
	if p.statusCode == http.StatusNotModified {
		return true, errNotModifiedUnfilterable
	}
	// RFC 9110 §15.4.5 / §15.3.5: 204 and 304 must have an empty body.
	// Writing any bytes triggers an http.ResponseWriter downgrade to 502. A
	// 204 is not a revalidation, so it still passes through: there is no
	// stale representation behind it for the client to fall back on.
	if mustHaveEmptyBody(p.statusCode) {
		p.underlying.WriteHeader(p.statusCode)
		p.headerWritten = true
		return true, nil
	}

	// Only filter 2xx responses with a JSON body; pass through everything else.
	if p.statusCode < http.StatusOK || p.statusCode >= http.StatusMultipleChoices {
		p.underlying.WriteHeader(p.statusCode)
		p.headerWritten = true
		_, err := p.underlying.Write(p.body.Bytes())
		return true, err
	}
	return false, nil
}

// commitFilteredBody writes body as the final response, setting Content-Length
// so the rewritten length replaces the upstream's.
//
// Every other representation header the daemon set describes the body this one
// replaces, so they are cleared first, exactly as the 502 paths in
// filterResponseThroughWriter already do. Leaving them meant the client got an
// ETag and a Content-Encoding for bytes it never received: a caching client
// keyed on that validator can serve the unfiltered list back later, and the
// ETag alone is a fingerprint of the resources the policy hid. Content-Length
// is set after the clear, because the clear removes it.
func (p *patternFilterWriter) commitFilteredBody(body []byte) error {
	clearUpstreamRepresentationHeaders(p.underlying.Header())
	p.underlying.Header().Set("Content-Length", strconv.Itoa(len(body)))
	p.underlying.WriteHeader(p.statusCode)
	p.headerWritten = true
	_, err := p.underlying.Write(body)
	return err
}

// decodedBody returns the buffered upstream body as the identity-encoded bytes
// the policy walks.
//
// The proxy pins Accept-Encoding: identity on every upstream-bound request
// (see responsefilter.PinIdentityAcceptEncoding) and neither dockerd nor
// Podman compresses the JSON API, so this is the unlikely path. An
// intermediary between sockguard and the daemon can ignore the pin, though,
// and before this the compressed bytes went straight into the list decoder and
// turned every filtered read into a 502 on the gzip magic bytes. It is shared
// with the response filter through internal/bodycodec so the two layers cannot
// disagree about the cap or about which codings they accept; anything but gzip
// or identity is still refused rather than forwarded unread.
//
// It runs after commitIfUnfilterable, so a 304, a 204 and every non-2xx are
// already committed and keep the coding they arrived with — those bodies are
// forwarded rather than rewritten, so their Content-Encoding still describes
// what the client receives. On the rewrite path commitFilteredBody clears the
// header along with the rest of the upstream's representation metadata.
func (p *patternFilterWriter) decodedBody() ([]byte, error) {
	return bodycodec.Bytes(p.header, p.body.Bytes(), filter.ResponseBodyLimit())
}

// flushFiltered filters the buffered JSON array response by pattern axes and
// writes the result to the underlying ResponseWriter.
//
// The body is streamed through a json.Decoder rather than fully Unmarshalled
// into []json.RawMessage; that avoids the outer slice allocation on
// large list responses (hundreds of containers/images) while preserving the
// per-item visibility check. Filtered items are encoded into a pooled output
// buffer so Content-Length can be set before WriteHeader.
//
// A 2xx body that is not a JSON array is refused, not forwarded, the same way
// flushSystemDataUsage refuses a /system/df body it cannot decode. This used
// to be a pass-through branch, which failed open in the one direction that
// matters: a body the pattern filter cannot walk is one whose items were never
// checked against the policy, and a JSON object, string or null is exactly
// what an upstream that is not the daemon this build expects would answer
// with. The caller turns the error into a 502. Only GET reaches here (see
// handleVisibilityListRequest), so an empty buffer means a truncated or absent
// upstream body rather than a legitimate bodiless HEAD.
//
// The array has to close, and nothing but whitespace may follow it. Neither
// was checked: the element loop ends on dec.More() and that is false both when
// the array closed and when the input simply ran out, so a body ending
// mid-array or carrying a second value after the array was rewritten into a
// well-formed 200 the client read as the complete list. Most truncations
// already surfaced through the element decode, but that was a property of how
// More() and Decode() interact rather than of this parser, and trailing bytes
// were not caught at all. Both are now refused outright, on the same reasoning
// as the non-array case: a body this build cannot account for in full is one
// whose contents it cannot claim to have checked.
func (p *patternFilterWriter) flushFiltered(normPath string, policy *compiledPolicy) error {
	if committed, err := p.commitIfUnfilterable(); committed {
		return err
	}

	body, err := p.decodedBody()
	if err != nil {
		return err
	}

	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("decode %s list response: %w", normPath, err)
	}
	if tok != json.Delim('[') {
		return fmt.Errorf("decode %s list response: expected a JSON array, got %T", normPath, tok)
	}

	out := acquirePatternBuffer()
	defer releasePatternBuffer(out)
	out.WriteByte('[')
	first := true
	for dec.More() {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return err
		}
		visible, err := itemVisibleByPatterns(raw, normPath, policy)
		if err != nil {
			return err
		}
		if !visible {
			continue
		}
		if !first {
			out.WriteByte(',')
		}
		first = false
		if responsefilter.IsImageListPath(normPath) {
			if raw, err = responsefilter.ScopeImageSummary(raw); err != nil {
				return err
			}
		}
		out.Write(raw)
	}
	out.WriteByte(']')

	// dec.More() went false either because the array closed or because the
	// input ran out, so read the delimiter and require it: a truncated body
	// fails here instead of being closed on the client's behalf.
	closing, err := dec.Token()
	if err != nil {
		return fmt.Errorf("decode %s list response: array never closed: %w", normPath, err)
	}
	if closing != json.Delim(']') {
		return fmt.Errorf("decode %s list response: expected the array to close, got %v", normPath, closing)
	}
	// Only whitespace may follow. A second value or any other trailing bytes
	// mean the body is not the one JSON array this endpoint returns, so
	// whatever produced it is not the daemon shape the per-item checks above
	// were written against.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("decode %s list response: trailing bytes after the JSON array", normPath)
	}

	return p.commitFilteredBody(out.Bytes())
}

// itemVisibleByPatterns checks a single JSON list item against the pattern
// axes. Returns true if the item passes all configured axes.
func itemVisibleByPatterns(raw json.RawMessage, normPath string, policy *compiledPolicy) (bool, error) {
	switch normPath {
	case "/containers/json", libpodPrefix + "containers/json":
		return containerItemVisibleByPatterns(raw, policy)
	case "/images/json", libpodPrefix + "images/json":
		return imageItemVisibleByPatterns(raw, policy)
	default:
		return true, nil
	}
}

func containerItemVisibleByPatterns(raw json.RawMessage, policy *compiledPolicy) (bool, error) {
	var item struct {
		Names []string `json:"Names"`
		Image string   `json:"Image"`
	}
	if err := json.Unmarshal(raw, &item); err != nil {
		return false, fmt.Errorf("decode container list item: %w", err)
	}
	if len(policy.networks) > 0 {
		attached, err := containerListItemNetworks(raw)
		if err != nil {
			return false, err
		}
		if !policy.networkAxisMatches(attached) {
			return false, nil
		}
	}
	if len(policy.namePatterns) > 0 {
		name := containerNameFromNames(item.Names)
		if !matchesAnyPattern(name, policy.namePatterns) {
			return false, nil
		}
	}
	if len(policy.imagePatterns) > 0 {
		if !matchesAnyPattern(item.Image, policy.imagePatterns) {
			return false, nil
		}
	}
	return true, nil
}

// containerListItemNetworks reads the networks a container list item is
// attached to. Docker's ContainerSummary carries NetworkSettings.Networks as
// an object keyed by network name; Podman's libpod ListContainer carries a
// top-level Networks array of names. Both spellings are read and unioned so
// the same decoder serves /containers/json, /libpod/containers/json and the
// /system/df containers section. Missing or null fields read as no networks.
func containerListItemNetworks(raw json.RawMessage) ([]string, error) {
	var item struct {
		NetworkSettings *struct {
			Networks map[string]json.RawMessage `json:"Networks"`
		} `json:"NetworkSettings"`
		Networks []string `json:"Networks"`
	}
	if err := json.Unmarshal(raw, &item); err != nil {
		return nil, fmt.Errorf("decode container list item networks: %w", err)
	}
	out := item.Networks
	if item.NetworkSettings != nil {
		for name := range item.NetworkSettings.Networks {
			out = append(out, name)
		}
	}
	return out, nil
}

// networkNames returns the keys of a NetworkSettings.Networks object.
func networkNames(networks map[string]json.RawMessage) []string {
	if len(networks) == 0 {
		return nil
	}
	out := make([]string, 0, len(networks))
	for name := range networks {
		out = append(out, name)
	}
	return out
}

func imageItemVisibleByPatterns(raw json.RawMessage, policy *compiledPolicy) (bool, error) {
	var item struct {
		RepoTags []string `json:"RepoTags"`
	}
	if err := json.Unmarshal(raw, &item); err != nil {
		return false, fmt.Errorf("decode image list item: %w", err)
	}
	if len(policy.namePatterns) > 0 {
		matched := false
		for _, ref := range item.RepoTags {
			if matchesAnyPattern(imageShortName(ref), policy.namePatterns) {
				matched = true
				break
			}
		}
		if !matched {
			return false, nil
		}
	}
	if len(policy.imagePatterns) > 0 {
		matched := false
		for _, ref := range item.RepoTags {
			if matchesAnyPattern(ref, policy.imagePatterns) {
				matched = true
				break
			}
		}
		if !matched {
			return false, nil
		}
	}
	return true, nil
}

func newVisibilityDeps(upstreamSocket string) visibilityDeps {
	return newVisibilityDepsClient(dockerclient.New(upstreamSocket))
}

func newVisibilityDepsClient(client *http.Client) visibilityDeps {
	inspector := upstreamInspector{
		client: client,
	}
	// noMemoizeTTL disables cross-request memoization on both caches below
	// (only genuinely concurrent callers still share a result, via each
	// cache's in-flight coalescing). Docker container/network/image names and
	// tags are mutable and get freed the instant the underlying resource is
	// deleted, so memoizing a positive verdict by name — the way inspectcache
	// otherwise would for a positive TTL — could apply a since-deleted
	// resource's labels (or name/image metadata) to a same-named resource a
	// different owner creates within the TTL window, defeating the visibility
	// check it's meant to feed. Every single-resource inspect here already
	// costs the same one upstream call whether or not it's cached, so
	// disabling memoization has no throughput cost to offset against that
	// risk. Ownership's equivalent inspect path makes the identical choice —
	// see its middleware.go — for the same reason.
	const noMemoizeTTL = 0
	labelCache := inspectcache.New(
		noMemoizeTTL,
		inspectcache.DefaultMaxSize,
		time.Now,
		func(ctx context.Context, kind, identifier string) (map[string]string, bool, error) {
			return inspector.inspectResource(ctx, dockerresource.Kind(kind), identifier)
		},
	)
	// Container/image labels and pattern metadata live in the same inspect
	// response. Decode them together so a combined policy pays for one upstream
	// request, while the non-positive TTL still prevents cross-request reuse.
	detailsCache := inspectcache.New(
		noMemoizeTTL,
		inspectcache.DefaultMaxSize,
		time.Now,
		func(ctx context.Context, kind, identifier string) (*resourceDetails, bool, error) {
			return inspector.inspectResourceDetails(ctx, dockerresource.Kind(kind), identifier)
		},
	)
	lookupDetails := func(ctx context.Context, kind dockerresource.Kind, identifier string) (*resourceDetails, bool, error) {
		details, found, err := detailsCache.Lookup(ctx, string(kind), identifier)
		if err == nil {
			// Leave the identity this inspect resolved on the request, so the
			// request that policy approves is forwarded to that resource and
			// not to whatever the daemon resolves the same name to later.
			id := ""
			if found && details != nil && dockerresource.ValidID(details.id) {
				id = details.id
			}
			logging.Meta(ctx).RecordInspectedIdentity(string(kind), identifier, id, found)
		}
		return details, found, err
	}
	pinnedKind := func(kind dockerresource.Kind) bool {
		return kind == dockerresource.KindContainer || kind == dockerresource.KindImage || kind == dockerresource.KindSecret
	}
	return visibilityDeps{
		inspectResource: func(ctx context.Context, kind dockerresource.Kind, identifier string) (map[string]string, bool, error) {
			labels, found, err := func() (map[string]string, bool, error) {
				if pinnedKind(kind) {
					details, found, err := lookupDetails(ctx, kind, identifier)
					if err != nil || !found {
						return nil, found, err
					}
					// The request's later layers see it by its ID once the
					// path is pinned, so give them the same labels under it.
					if dockerresource.ValidID(details.id) && details.id != identifier {
						logging.Meta(ctx).RecordInspectedLabels(string(kind), details.id, details.labels, true)
					}
					return details.labels, true, nil
				}
				return labelCache.Lookup(ctx, string(kind), identifier)
			}()
			if err == nil {
				// Leave the successful result on the request for owner
				// isolation, which runs next and reads the same labels from
				// the same inspect. Errors are never recorded.
				logging.Meta(ctx).RecordInspectedLabels(string(kind), identifier, labels, found)
			}
			return labels, found, err
		},
		inspectExec: inspector.inspectExec,
		inspectResourceMeta: func(ctx context.Context, kind dockerresource.Kind, identifier string) (*resourceMeta, bool, error) {
			details, found, err := lookupDetails(ctx, kind, identifier)
			if err != nil || !found {
				return nil, found, err
			}
			return details.meta, true, nil
		},
		inspectResourceDetails: lookupDetails,
	}
}

func compilePolicy(labels []string, nameGlobs []string, imageGlobs []string, networks []string) (compiledPolicy, error) {
	compiled := compiledPolicy{
		selectors: make([]compiledSelector, 0, len(labels)),
	}
	for _, raw := range labels {
		selector, err := parseSelector(raw)
		if err != nil {
			return compiled, err
		}
		compiled.selectors = appendUniqueSelectors(compiled.selectors, selector)
	}
	var err error
	compiled.namePatterns, err = compilePatterns(nameGlobs)
	if err != nil {
		return compiledPolicy{}, fmt.Errorf("name_patterns: %w", err)
	}
	compiled.imagePatterns, err = compilePatterns(imageGlobs)
	if err != nil {
		return compiledPolicy{}, fmt.Errorf("image_patterns: %w", err)
	}
	for _, network := range networks {
		if network == "" {
			return compiledPolicy{}, fmt.Errorf("visible_networks: entries must not be empty")
		}
		if network != strings.TrimSpace(network) {
			return compiledPolicy{}, fmt.Errorf("visible_networks: entries must not be padded with whitespace")
		}
	}
	compiled.networks = appendUniqueStrings(nil, networks...)
	return compiled, nil
}

func appendUniqueStrings(dst []string, values ...string) []string {
	for _, value := range values {
		if !slices.Contains(dst, value) {
			dst = append(dst, value)
		}
	}
	return dst
}

func appendUniqueSelectors(dst []compiledSelector, selectors ...compiledSelector) []compiledSelector {
	for _, selector := range selectors {
		if !slices.Contains(dst, selector) {
			dst = append(dst, selector)
		}
	}
	return dst
}

func parseSelector(raw string) (compiledSelector, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return compiledSelector{}, fmt.Errorf("visibility label selector must not be empty")
	}
	if strings.Contains(value, ",") {
		return compiledSelector{}, fmt.Errorf("visibility label selector %q must not contain commas", value)
	}
	key, selected, hasValue := strings.Cut(value, "=")
	key = strings.TrimSpace(key)
	selected = strings.TrimSpace(selected)
	if key == "" {
		return compiledSelector{}, fmt.Errorf("visibility label selector %q is missing a label key", value)
	}
	if hasValue && selected == "" {
		return compiledSelector{}, fmt.Errorf("visibility label selector %q is missing a label value", value)
	}
	return compiledSelector{key: key, value: selected, hasValue: hasValue}, nil
}

func normalizedPathForRequest(w http.ResponseWriter, r *http.Request) string {
	if meta := logging.MetaForRequest(w, r); meta != nil && meta.NormPath != "" {
		return meta.NormPath
	}
	return filter.NormalizePath(r.URL.Path)
}

func needsVisibilityLabelFilter(normPath string) bool {
	switch normPath {
	case "/events", "/containers/json", "/images/json", "/networks", "/volumes", "/services", "/tasks", "/secrets", "/configs", "/nodes":
		return true
	default:
		return needsLibpodVisibilityLabelFilter(normPath)
	}
}

// addVisibilityLabelFilters merges the policy's selectors into the request's
// label filter and returns the request to forward. The returned request may be
// a context-derived copy: the selectors are recorded on it as proxy-injected
// (dockerfilters.RecordInjectedSelectors) so the ownership middleware, which
// runs after this one and drops client-supplied values from the same filter
// key, keeps them. Callers must forward the returned request, not the argument.
func addVisibilityLabelFilters(r *http.Request, normPath string, selectors []compiledSelector) (*http.Request, error) {
	rawQuery := r.URL.RawQuery
	// The common list request carries no filters of its own, and often no
	// query at all. Parsing it into a url.Values only to re-encode every
	// parameter is per-request garbage on a read endpoint clients poll, so
	// that case appends the one parameter this function adds instead.
	appendOnly := rawQueryAcceptsAppendedFilters(rawQuery)
	var query url.Values
	var encodedFilters string
	if !appendOnly {
		query = r.URL.Query()
		encodedFilters = query.Get("filters")
	}
	swarmList := isSwarmLabelCollection(normPath)
	var filters map[string][]string
	var err error
	if swarmList {
		filters, err = dockerfilters.DecodeSwarm(encodedFilters)
	} else {
		filters, err = dockerfilters.Decode(encodedFilters)
	}
	if err != nil {
		return r, err
	}
	if err := dockerfilters.CheckKeys(filters); err != nil {
		return r, err
	}
	filterKey := visibilityLabelFilterKey(normPath)
	var injected []string
	changed := false
	if swarmList {
		filters[filterKey], injected, err = swarmLabelFilters(filters[filterKey], selectors)
		if err != nil {
			return r, err
		}
		changed = true
	} else {
		injected = make([]string, 0, len(selectors))
		for _, selector := range selectors {
			value := selector.key
			if selector.hasValue {
				value += "=" + selector.value
			}
			injected = append(injected, value)
			if !slices.Contains(filters[filterKey], value) {
				filters[filterKey] = append(filters[filterKey], value)
				changed = true
			}
		}
	}
	// Record the effective required selectors, including Swarm selectors
	// narrowed by the client. Ownership preserves these while removing
	// client values on managed keys.
	r = dockerfilters.RecordInjectedSelectors(r, filterKey, injected)
	if !changed {
		return r, nil
	}
	encoded, err := json.Marshal(filters)
	if err != nil {
		return r, fmt.Errorf("encode filters: %w", err)
	}
	if appendOnly {
		r.URL.RawQuery = appendFiltersParameter(rawQuery, string(encoded))
		return r, nil
	}
	query.Set("filters", string(encoded))
	r.URL.RawQuery = query.Encode()
	return r, nil
}

// rawQueryAcceptsAppendedFilters reports whether an encoded filters parameter
// can be appended to rawQuery as it stands, which needs two things. There must
// be no filters parameter already, because one that exists has to be decoded
// and merged rather than duplicated. And every parameter that is there must
// mean the same thing before and after url.Values would have parsed it: a
// percent escape decodes (so "filter%73" is the filters key spelled around
// this check), a semicolon makes net/url drop the whole parameter, and an
// empty parameter is dropped as well. Any of those, and the request takes the
// parse-and-re-encode path that has always handled it.
func rawQueryAcceptsAppendedFilters(rawQuery string) bool {
	if rawQuery == "" {
		return true
	}
	if strings.ContainsAny(rawQuery, "%;") {
		return false
	}
	for rest := rawQuery; ; {
		pair, tail, more := strings.Cut(rest, "&")
		if pair == "" {
			return false
		}
		if key, _, _ := strings.Cut(pair, "="); key == "filters" {
			return false
		}
		if !more {
			return true
		}
		rest = tail
	}
}

// appendFiltersParameter adds one encoded filters parameter to rawQuery,
// escaped exactly as url.Values.Encode would escape it.
func appendFiltersParameter(rawQuery, encoded string) string {
	if rawQuery == "" {
		return "filters=" + url.QueryEscape(encoded)
	}
	return rawQuery + "&filters=" + url.QueryEscape(encoded)
}

func visibilityLabelFilterKey(normPath string) string {
	if normPath == "/nodes" {
		return "node.label"
	}
	return "label"
}

// requestVisibleWithPolicy is requestVisibilityWithPolicy folded to a bool in
// which a resource the daemon cannot find counts as visible.
func requestVisibleWithPolicy(ctx context.Context, normPath string, policy *compiledPolicy, deps visibilityDeps) (bool, error) {
	visible, missing, err := requestVisibilityWithPolicy(ctx, normPath, policy, deps)
	return visible || missing, err
}

// requestVisibilityWithPolicy checks the full policy (label selectors AND
// name/image patterns) for a single-resource inspect or log path. visible is
// true if the resource should be shown. missing is true when the daemon has no
// such resource: the caller answers that exactly as it answers a hidden one,
// because a daemon's own not-found tells a client which names exist.
func requestVisibilityWithPolicy(ctx context.Context, normPath string, policy *compiledPolicy, deps visibilityDeps) (visible, missing bool, err error) {
	hasSelectors := len(policy.selectors) > 0
	hasPatterns := policy.hasPatternAxes()

	if !hasSelectors && !hasPatterns {
		return true, false, nil
	}
	if identifier, ok := containerReadIdentifier(normPath); ok {
		return resourceVisibilityWithPolicy(ctx, deps, dockerresource.KindContainer, identifier, policy)
	}
	if identifier, ok := libpodContainerReadIdentifier(normPath); ok {
		return resourceVisibilityWithPolicy(ctx, deps, dockerresource.KindContainer, identifier, policy)
	}
	if identifier, ok := libpodContainerDataPostIdentifier(normPath); ok {
		return resourceVisibilityWithPolicy(ctx, deps, dockerresource.KindContainer, identifier, policy)
	}
	if identifier, ok := imageReadIdentifier(normPath); ok {
		return resourceVisibilityWithPolicy(ctx, deps, dockerresource.KindImage, identifier, policy)
	}
	if identifier, ok := libpodImageReadIdentifier(normPath); ok {
		return resourceVisibilityWithPolicy(ctx, deps, dockerresource.KindImage, identifier, policy)
	}
	// Both exec-inspect spellings resolve through the same upstream inspector:
	// Podman serves GET /exec/{id}/json and GET /libpod/exec/{id}/json from one
	// handler over one exec-session store, so the Docker-compat inspect answers
	// for a session created either way.
	execID, isExecInspect := execInspectIdentifier(normPath)
	if !isExecInspect {
		execID, isExecInspect = libpodExecInspectIdentifier(normPath)
	}
	if isExecInspect {
		containerID, found, err := deps.inspectExec(ctx, execID)
		if err != nil {
			return false, false, err
		}
		if !found {
			return false, true, nil
		}
		return resourceVisibilityWithPolicy(ctx, deps, dockerresource.KindContainer, containerID, policy)
	}
	// Pattern axes only apply to containers and images. All other resource
	// kinds use label-selector checks only.
	if !hasSelectors {
		// No label selectors and no applicable pattern axes → visible.
		return true, false, nil
	}
	if identifier, ok := networkInspectIdentifier(normPath); ok {
		return resourceVisibility(ctx, deps, dockerresource.KindNetwork, identifier, policy.selectors)
	}
	if identifier, ok := volumeInspectIdentifier(normPath); ok {
		return resourceVisibility(ctx, deps, dockerresource.KindVolume, identifier, policy.selectors)
	}
	if identifier, ok := serviceInspectIdentifier(normPath); ok {
		return resourceVisibility(ctx, deps, dockerresource.KindService, identifier, policy.selectors)
	}
	if identifier, ok := serviceLogsIdentifier(normPath); ok {
		return resourceVisibility(ctx, deps, dockerresource.KindService, identifier, policy.selectors)
	}
	if identifier, ok := taskInspectIdentifier(normPath); ok {
		return resourceVisibility(ctx, deps, dockerresource.KindTask, identifier, policy.selectors)
	}
	if identifier, ok := taskLogsIdentifier(normPath); ok {
		return resourceVisibility(ctx, deps, dockerresource.KindTask, identifier, policy.selectors)
	}
	if identifier, ok := secretInspectIdentifier(normPath); ok {
		return resourceVisibility(ctx, deps, dockerresource.KindSecret, identifier, policy.selectors)
	}
	if identifier, ok := configInspectIdentifier(normPath); ok {
		return resourceVisibility(ctx, deps, dockerresource.KindConfig, identifier, policy.selectors)
	}
	if identifier, ok := nodeInspectIdentifier(normPath); ok {
		return resourceVisibility(ctx, deps, dockerresource.KindNode, identifier, policy.selectors)
	}
	if isSwarmInspectPath(normPath) {
		return resourceVisibility(ctx, deps, dockerresource.KindSwarm, "", policy.selectors)
	}
	// libpod route family (#148 PR5): containers, images, volumes and secrets
	// are checked against their Docker-compat inspect path (Podman's compat
	// API is a translation layer over the same underlying resource store for
	// those kinds); networks and pods use their libpod-native inspect path via
	// dockerresource.KindLibpodNetwork/KindLibpodPod — networks because
	// GET /libpod/networks/{id}/json differs in label-key casing and (per
	// design doc C6) may return a single-element array-wrapped response,
	// pods because they have no Docker-compat equivalent at all.
	if identifier, ok := libpodPodReadIdentifier(normPath); ok {
		return resourceVisibility(ctx, deps, dockerresource.KindLibpodPod, identifier, policy.selectors)
	}
	if identifier, ok := libpodNetworkInspectIdentifier(normPath); ok {
		return resourceVisibility(ctx, deps, dockerresource.KindLibpodNetwork, identifier, policy.selectors)
	}
	if identifier, ok := libpodVolumeInspectIdentifier(normPath); ok {
		return resourceVisibility(ctx, deps, dockerresource.KindVolume, identifier, policy.selectors)
	}
	if identifier, ok := libpodSecretInspectIdentifier(normPath); ok {
		return resourceVisibility(ctx, deps, dockerresource.KindSecret, identifier, policy.selectors)
	}
	return true, false, nil
}

// resourceVisibleWithPolicy checks both label selectors and name/image pattern
// axes for a single container or image resource. A missing resource counts as
// visible; see resourceVisibilityWithPolicy for the distinction.
func resourceVisibleWithPolicy(ctx context.Context, deps visibilityDeps, kind dockerresource.Kind, identifier string, policy *compiledPolicy) (bool, error) {
	visible, missing, err := resourceVisibilityWithPolicy(ctx, deps, kind, identifier, policy)
	return visible || missing, err
}

// resourceVisibilityWithPolicy is resourceVisibleWithPolicy with the missing
// case reported apart from the visible one.
func resourceVisibilityWithPolicy(ctx context.Context, deps visibilityDeps, kind dockerresource.Kind, identifier string, policy *compiledPolicy) (visible, missing bool, err error) {
	visible, found, err := lookupResourceVisibilityWithPolicy(ctx, deps, kind, identifier, policy)
	if err != nil {
		return false, false, err
	}
	if !found {
		return false, true, nil
	}
	return visible, false, nil
}

// lookupResourceVisibilityWithPolicy reports visibility and existence
// separately so callers can choose whether a missing resource is safe to pass
// through or must fail closed.
func lookupResourceVisibilityWithPolicy(ctx context.Context, deps visibilityDeps, kind dockerresource.Kind, identifier string, policy *compiledPolicy) (visible, found bool, err error) {
	hasMeta := policy.hasMetaAxes(kind)
	if len(policy.selectors) > 0 && hasMeta && deps.inspectResourceDetails != nil {
		details, found, err := deps.inspectResourceDetails(ctx, kind, identifier)
		if err != nil {
			return false, false, err
		}
		if !found {
			return false, false, nil
		}
		if !matchesSelectors(details.labels, policy.selectors) {
			return false, true, nil
		}
		return resourceMetaMatchesPatterns(details.meta, kind, policy), true, nil
	}
	// Check label selectors first (uses the cached inspect path).
	if len(policy.selectors) > 0 {
		labels, found, err := deps.inspectResource(ctx, kind, identifier)
		if err != nil {
			return false, false, err
		}
		if !found {
			return false, false, nil
		}
		if !matchesSelectors(labels, policy.selectors) {
			return false, true, nil
		}
	}
	// Check pattern axes if configured.
	if hasMeta {
		if deps.inspectResourceMeta == nil {
			// No meta inspector configured (e.g. in tests without pattern deps).
			return true, true, nil
		}
		meta, found, err := deps.inspectResourceMeta(ctx, kind, identifier)
		if err != nil {
			return false, false, err
		}
		if !found {
			return false, false, nil
		}
		if !resourceMetaMatchesPatterns(meta, kind, policy) {
			return false, true, nil
		}
	}
	return true, true, nil
}

// resourceMetaMatchesPatterns checks a resource's name/image metadata against
// the pattern axes in the policy. Containers compare a single name/image
// against the pattern lists; images iterate every RepoTag since one image may
// expose several user-visible names.
func resourceMetaMatchesPatterns(meta *resourceMeta, kind dockerresource.Kind, policy *compiledPolicy) bool {
	switch kind {
	case dockerresource.KindContainer:
		return containerMetaMatchesPatterns(meta, policy)
	case dockerresource.KindImage:
		return imageMetaMatchesPatterns(meta, policy)
	}
	return true
}

func containerMetaMatchesPatterns(meta *resourceMeta, policy *compiledPolicy) bool {
	if len(policy.networks) > 0 && !policy.networkAxisMatches(meta.networks) {
		return false
	}
	if len(policy.namePatterns) > 0 {
		if !matchesAnyPattern(containerNameFromNames(meta.names), policy.namePatterns) {
			return false
		}
	}
	if len(policy.imagePatterns) > 0 {
		if !matchesAnyPattern(meta.image, policy.imagePatterns) {
			return false
		}
	}
	return true
}

func imageMetaMatchesPatterns(meta *resourceMeta, policy *compiledPolicy) bool {
	if len(policy.namePatterns) > 0 && !anyRepoTagMatches(meta.repoTags, policy.namePatterns, imageShortName) {
		return false
	}
	if len(policy.imagePatterns) > 0 && !anyRepoTagMatches(meta.repoTags, policy.imagePatterns, nil) {
		return false
	}
	return true
}

// anyRepoTagMatches returns true when at least one RepoTag matches any
// pattern in patterns. When transform is non-nil it's applied to each
// RepoTag before pattern matching (e.g. imageShortName strips the
// registry/repo prefix when matching against name patterns).
func anyRepoTagMatches(repoTags []string, patterns []compiledPattern, transform func(string) string) bool {
	for _, ref := range repoTags {
		candidate := ref
		if transform != nil {
			candidate = transform(ref)
		}
		if matchesAnyPattern(candidate, patterns) {
			return true
		}
	}
	return false
}

func resourceVisible(ctx context.Context, deps visibilityDeps, kind dockerresource.Kind, identifier string, selectors []compiledSelector) (bool, error) {
	visible, missing, err := resourceVisibility(ctx, deps, kind, identifier, selectors)
	return visible || missing, err
}

// resourceVisibility checks one resource against the label selectors alone and
// reports a resource the daemon cannot find as missing rather than visible.
func resourceVisibility(ctx context.Context, deps visibilityDeps, kind dockerresource.Kind, identifier string, selectors []compiledSelector) (visible, missing bool, err error) {
	labels, found, err := deps.inspectResource(ctx, kind, identifier)
	if err != nil {
		return false, false, err
	}
	if !found {
		return false, true, nil
	}
	return matchesSelectors(labels, selectors), false, nil
}

func matchesSelectors(labels map[string]string, selectors []compiledSelector) bool {
	if len(selectors) == 0 {
		return true
	}
	if len(labels) == 0 {
		return false
	}
	for _, selector := range selectors {
		value, ok := labels[selector.key]
		if !ok {
			return false
		}
		if selector.hasValue && value != selector.value {
			return false
		}
	}
	return true
}

// singleSegmentIdentifier strips prefix from normPath and returns the
// remaining single segment as an identifier. It returns ok=false when the
// remainder is empty or contains "/". This matcher is reached only for
// GET/HEAD requests, so write-only collection keywords remain valid resource
// names here.
func singleSegmentIdentifier(normPath, prefix string) (string, bool) {
	if !strings.HasPrefix(normPath, prefix) {
		return "", false
	}
	rest := strings.TrimPrefix(normPath, prefix)
	if rest == "" || strings.Contains(rest, "/") {
		return "", false
	}
	return rest, true
}

// suffixedIdentifier strips prefix and splits the remainder once on "/",
// returning the leading segment when the trailing segment matches suffix.
// Used for endpoints shaped `/<kind>/<id>/<suffix>` like `.../json` or
// `.../logs`.
func suffixedIdentifier(normPath, prefix, suffix string) (string, bool) {
	if !strings.HasPrefix(normPath, prefix) {
		return "", false
	}
	rest := strings.TrimPrefix(normPath, prefix)
	identifier, tail, ok := strings.Cut(rest, "/")
	return identifier, ok && identifier != "" && tail == suffix
}

// readSubresourceIdentifier matches `/<prefix>/<id>/<suffix>` for any of the
// given read-operation suffixes, trimming the suffix from the END so that
// identifiers which themselves contain "/" (namespaced image refs such as
// "registry.io/team/app") are preserved. The bare collection endpoints
// (e.g. "/containers/json", "/images/get") never match because their remainder
// lacks the leading "/<id>" segment.
func readSubresourceIdentifier(normPath, prefix string, suffixes ...string) (string, bool) {
	if !strings.HasPrefix(normPath, prefix) {
		return "", false
	}
	rest := strings.TrimPrefix(normPath, prefix)
	for _, suffix := range suffixes {
		trimmed := strings.TrimSuffix(rest, "/"+suffix)
		if trimmed != rest && trimmed != "" {
			return trimmed, true
		}
	}
	return "", false
}

// containerReadIdentifier matches every GET/HEAD container read endpoint that
// discloses or exfiltrates container data — inspect (/json), logs, stats, top,
// filesystem changes, export, archive (read), websocket attach, and the
// experimental checkpoint listing — so the visibility gate hides all of them
// for a hidden container, not just /json.
// The visibility middleware only runs on GET/HEAD, so the write variants of
// attach/archive never reach this matcher.
func containerReadIdentifier(normPath string) (string, bool) {
	return readSubresourceIdentifier(normPath, "/containers/",
		"json", "logs", "stats", "top", "changes", "export", "archive", "attach/ws", "checkpoints")
}

// imageReadIdentifier matches every GET image read endpoint that discloses or
// exfiltrates image data — inspect (/json), history, single-image export
// (/get), and attestation listing (/attestations, Engine API 1.55+) — so a
// hidden image is hidden across all of them.
func imageReadIdentifier(normPath string) (string, bool) {
	return readSubresourceIdentifier(normPath, "/images/", "json", "history", "get", "attestations")
}

// networkInspectIdentifier matches GET/HEAD /networks/{id}. dockerd registers
// it as /networks/{id:.*}, so a network named "a/b" is addressable and the
// identifier is the whole remainder. Taking only a single segment left such a
// name outside the label check and the next handler treated it as visible.
// Podman's native /libpod/networks routes keep a single-segment {name} and use
// libpodNetworkInspectIdentifier.
func networkInspectIdentifier(normPath string) (string, bool) {
	rest, ok := strings.CutPrefix(normPath, "/networks/")
	if !ok || rest == "" {
		return "", false
	}
	return rest, true
}

func volumeInspectIdentifier(normPath string) (string, bool) {
	return singleSegmentIdentifier(normPath, "/volumes/")
}

func execInspectIdentifier(normPath string) (string, bool) {
	return suffixedIdentifier(normPath, "/exec/", "json")
}

func serviceInspectIdentifier(normPath string) (string, bool) {
	return singleSegmentIdentifier(normPath, "/services/")
}

func serviceLogsIdentifier(normPath string) (string, bool) {
	return suffixedIdentifier(normPath, "/services/", "logs")
}

func taskInspectIdentifier(normPath string) (string, bool) {
	return singleSegmentIdentifier(normPath, "/tasks/")
}

func taskLogsIdentifier(normPath string) (string, bool) {
	return suffixedIdentifier(normPath, "/tasks/", "logs")
}

func secretInspectIdentifier(normPath string) (string, bool) {
	return singleSegmentIdentifier(normPath, "/secrets/")
}

func configInspectIdentifier(normPath string) (string, bool) {
	return singleSegmentIdentifier(normPath, "/configs/")
}

func nodeInspectIdentifier(normPath string) (string, bool) {
	return singleSegmentIdentifier(normPath, "/nodes/")
}

// isSwarmInspectPath matches the reads of Swarm-wide state. The unlock key is
// the cluster's autolock credential, so it follows the same label scope as the
// Swarm inspect it belongs to rather than depending on response redaction.
func isSwarmInspectPath(normPath string) bool {
	return normPath == "/swarm" || normPath == "/swarm/unlockkey"
}

func (i upstreamInspector) inspectResource(ctx context.Context, kind dockerresource.Kind, identifier string) (map[string]string, bool, error) {
	requestPath, ok := dockerresource.InspectPath(kind, identifier)
	if !ok {
		return nil, false, fmt.Errorf("unsupported resource kind %q", kind)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+requestPath, nil)
	if err != nil {
		return nil, false, err
	}
	resp, err := i.client.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("inspect %s %q returned status %d", kind, identifier, resp.StatusCode)
	}

	body, err := httpjson.ReadResponseBody(resp, filter.ResponseBodyLimit())
	if err != nil {
		return nil, false, fmt.Errorf("inspect %s %q: %w", kind, identifier, err)
	}
	labels, err := dockerresource.DecodeLabels(bytes.NewReader(body), kind)
	if err != nil {
		return nil, false, err
	}
	return labels, true, nil
}

func (i upstreamInspector) inspectExec(ctx context.Context, identifier string) (string, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/exec/"+url.PathEscape(identifier)+"/json", nil) // #nosec G704 -- the fixed local-engine URL contains only a path-escaped identifier.
	if err != nil {
		return "", false, err
	}
	resp, err := i.client.Do(req) // #nosec G704 -- the inspector client targets the local container-engine socket, not the URL host.
	if err != nil {
		return "", false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return "", false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", false, fmt.Errorf("inspect exec %q returned status %d", identifier, resp.StatusCode)
	}

	body, err := httpjson.ReadResponseBody(resp, filter.ResponseBodyLimit())
	if err != nil {
		return "", false, fmt.Errorf("inspect exec %q: %w", identifier, err)
	}
	var payload struct {
		ContainerID string `json:"ContainerID"`
	}
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&payload); err != nil {
		return "", false, err
	}
	if payload.ContainerID == "" {
		return "", false, nil
	}
	return payload.ContainerID, true, nil
}

func (i upstreamInspector) inspectResourceMeta(ctx context.Context, kind dockerresource.Kind, identifier string) (*resourceMeta, bool, error) {
	var requestPath string
	switch kind {
	case dockerresource.KindContainer:
		requestPath = "/containers/" + url.PathEscape(identifier) + "/json"
	case dockerresource.KindImage:
		requestPath = "/images/" + url.PathEscape(identifier) + "/json"
	default:
		return nil, false, fmt.Errorf("unsupported resource kind %q for meta inspect", kind)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+requestPath, nil)
	if err != nil {
		return nil, false, err
	}
	resp, err := i.client.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("inspect meta %s %q returned status %d", kind, identifier, resp.StatusCode)
	}
	body, err := httpjson.ReadResponseBody(resp, filter.ResponseBodyLimit())
	if err != nil {
		return nil, false, fmt.Errorf("inspect meta %s %q: %w", kind, identifier, err)
	}
	meta, err := decodeResourceMeta(bytes.NewReader(body), kind)
	if err != nil {
		return nil, false, err
	}
	return meta, true, nil
}

func (i upstreamInspector) inspectResourceDetails(ctx context.Context, kind dockerresource.Kind, identifier string) (*resourceDetails, bool, error) {
	requestPath, ok := dockerresource.InspectPath(kind, identifier)
	if !ok || kind != dockerresource.KindContainer && kind != dockerresource.KindImage && kind != dockerresource.KindSecret {
		return nil, false, fmt.Errorf("unsupported resource kind %q for combined inspect", kind)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+requestPath, nil)
	if err != nil {
		return nil, false, err
	}
	resp, err := i.client.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("inspect %s %q returned status %d", kind, identifier, resp.StatusCode)
	}
	body, err := httpjson.ReadResponseBody(resp, filter.ResponseBodyLimit())
	if err != nil {
		return nil, false, fmt.Errorf("inspect %s %q: %w", kind, identifier, err)
	}
	details, err := decodeResourceDetails(bytes.NewReader(body), kind)
	if err != nil {
		return nil, false, err
	}
	return details, true, nil
}

func decodeResourceDetails(body io.Reader, kind dockerresource.Kind) (*resourceDetails, error) {
	switch kind {
	case dockerresource.KindContainer:
		var payload struct {
			ID        string   `json:"Id"`
			Name      string   `json:"Name"`
			Names     []string `json:"Names"`
			Image     string   `json:"Image"`
			ImageName string   `json:"ImageName"`
			Config    struct {
				Image  string            `json:"Image"`
				Labels map[string]string `json:"Labels"`
			} `json:"Config"`
			NetworkSettings *struct {
				Networks map[string]json.RawMessage `json:"Networks"`
			} `json:"NetworkSettings"`
		}
		if err := json.NewDecoder(body).Decode(&payload); err != nil {
			return nil, err
		}
		names := payload.Names
		if len(names) == 0 && payload.Name != "" {
			names = []string{payload.Name}
		}
		return &resourceDetails{
			id:     payload.ID,
			labels: payload.Config.Labels,
			meta:   &resourceMeta{names: names, image: inspectContainerImageRef(payload.Config.Image, payload.ImageName, payload.Image), networks: inspectNetworkNames(payload.NetworkSettings)},
		}, nil
	case dockerresource.KindImage:
		var payload struct {
			ID       string   `json:"Id"`
			RepoTags []string `json:"RepoTags"`
			Config   struct {
				Labels map[string]string `json:"Labels"`
			} `json:"Config"`
			ContainerConfig struct {
				Labels map[string]string `json:"Labels"`
			} `json:"ContainerConfig"`
		}
		if err := json.NewDecoder(body).Decode(&payload); err != nil {
			return nil, err
		}
		labels := payload.Config.Labels
		if len(labels) == 0 {
			labels = payload.ContainerConfig.Labels
		}
		return &resourceDetails{
			id:     payload.ID,
			labels: labels,
			meta:   &resourceMeta{repoTags: payload.RepoTags},
		}, nil
	case dockerresource.KindSecret:
		var payload struct {
			ID   string `json:"ID"`
			Spec struct {
				Labels map[string]string `json:"Labels"`
			} `json:"Spec"`
		}
		if err := json.NewDecoder(body).Decode(&payload); err != nil {
			return nil, err
		}
		return &resourceDetails{id: payload.ID, labels: payload.Spec.Labels}, nil
	default:
		return nil, fmt.Errorf("unsupported resource kind %q for combined inspect", kind)
	}
}

// inspectContainerImageRef picks the image reference image_patterns match on
// an inspect-shaped container body. Docker and Podman compat inspect set the
// top-level Image to the image ID (sha256:...) while the container list
// reports the name, so the name comes from Config.Image (the reference given
// at create, the same source the list uses) or, for libpod, ImageName. The
// top-level Image is only a fallback when neither is present. An empty result
// matches no pattern, so a body with no usable reference stays hidden.
func inspectContainerImageRef(configImage, imageName, image string) string {
	if configImage != "" {
		return configImage
	}
	if imageName != "" {
		return imageName
	}
	return image
}

// inspectNetworkNames reads the network names off an inspect body's
// NetworkSettings. Docker and Podman (compat and libpod) all key
// NetworkSettings.Networks by network name; a missing NetworkSettings or a null
// Networks reads as attached to nothing.
func inspectNetworkNames(settings *struct {
	Networks map[string]json.RawMessage `json:"Networks"`
}) []string {
	if settings == nil {
		return nil
	}
	return networkNames(settings.Networks)
}

func decodeResourceMeta(body io.Reader, kind dockerresource.Kind) (*resourceMeta, error) {
	switch kind {
	case dockerresource.KindContainer:
		var payload struct {
			Name      string   `json:"Name"`
			Names     []string `json:"Names"`
			Image     string   `json:"Image"`
			ImageName string   `json:"ImageName"`
			Config    struct {
				Image string `json:"Image"`
			} `json:"Config"`
			NetworkSettings *struct {
				Networks map[string]json.RawMessage `json:"Networks"`
			} `json:"NetworkSettings"`
		}
		if err := json.NewDecoder(body).Decode(&payload); err != nil {
			return nil, err
		}
		names := payload.Names
		if len(names) == 0 && payload.Name != "" {
			names = []string{payload.Name}
		}
		return &resourceMeta{names: names, image: inspectContainerImageRef(payload.Config.Image, payload.ImageName, payload.Image), networks: inspectNetworkNames(payload.NetworkSettings)}, nil
	case dockerresource.KindImage:
		var payload struct {
			RepoTags []string `json:"RepoTags"`
		}
		if err := json.NewDecoder(body).Decode(&payload); err != nil {
			return nil, err
		}
		return &resourceMeta{repoTags: payload.RepoTags}, nil
	default:
		return nil, fmt.Errorf("unsupported resource kind %q for meta decode", kind)
	}
}

// filterErrorReasonCode picks the structured reason code for a filter decode
// or validation failure: a filter key containing "=" has its own code so an
// operator can tell it from a malformed filters parameter.
func filterErrorReasonCode(err error) string {
	var invalidKey *dockerfilters.InvalidKeyError
	if errors.As(err, &invalidKey) {
		return reasonCodeVisibilityFilterKeyInvalid
	}
	return reasonCodeVisibilityFilterInvalid
}
