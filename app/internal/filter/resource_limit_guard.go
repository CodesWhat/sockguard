package filter

// resource_limit_guard.go implements #152: revalidating configured
// require_memory_limit / require_cpu_limit / require_cpu_limit_hard /
// require_pids_limit guarantees across Docker-compatible and libpod-native
// container update plus service create/update/rollback, closing the gap where
// allow_resource_updates (container) and swarm's replace-the-whole-spec update
// model let a later write silently clear a limit enforced at create time.
//
// ResourceLimitGuard is a SEPARATE middleware layer from the request-body
// inspectors in middleware.go/container_update.go/service.go, and it runs
// POST-ownership (see internal/cmd/serve.go's buildServeHandlerLayersWithRuntime,
// which inserts it between withHijack and withOwnership in append order — later
// appends wrap earlier ones, so the runtime order is
// ...filter -> visibility -> ownership -> ResourceLimitGuard -> hijack -> proxy).
// Two reasons this cannot live inside containerUpdatePolicy.inspect /
// servicePolicy.inspect, which run BEFORE ownership:
//
//  1. Resolving "what does an omitted container-update field mean" requires a
//     daemon GET of the target's current state. Doing that GET before ownership
//     has decided whether the caller may even see this resource turns
//     resource-deny-vs-ownership-deny into a compliance oracle for containers
//     the caller doesn't own, and wastes a daemon round-trip on every request
//     ownership was always going to deny anyway.
//  2. Swarm rollback (manual ?rollback=previous, or an automatic
//     UpdateConfig.FailureAction: rollback) needs to inspect the target
//     service's current Version/Spec/PreviousSpec — again, only safe to fetch
//     once ownership has cleared the caller for this specific service.
//
// Everything the guard enforces is a PRESENCE predicate over the effective
// state Docker's own merge semantics will produce, never a numeric floor —
// see resourceLimitDenyReason in container_create.go, shared verbatim by the
// container-update path here so update can never drift from create's
// semantics. The guard forwards the original request body byte-for-byte; it
// never rewrites it, so there is no TOCTOU between "what we validated" and
// "what Docker applies" — Docker's own merge (for update) or the request body
// itself (for service, which has no partial-merge concept) determines the
// applied state, and it is exactly what was validated.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

const (
	reasonCodeResourceLimitRequestInvalid     = "resource_limit_request_invalid"
	reasonCodeResourceLimitPolicyDenied       = "resource_limit_policy_denied"
	reasonCodeResourceLimitPolicyLookupFailed = "resource_limit_policy_lookup_failed"
	reasonCodeResourceLimitPolicyStateChanged = "resource_limit_policy_state_changed"
	reasonCodeResourceLimitTargetNotFound     = "resource_limit_target_not_found"
)

const (
	resourcePolicyKindContainer = "container"
	resourcePolicyKindService   = "service"
)

// ResourceLimitGuardOptions configures ResourceLimitGuardWithOptions. It
// mirrors filter.Options' shape (PolicyConfig + Profiles + ResolveProfile) so
// the guard selects the same per-client policy the request-body inspectors
// and rule evaluator already resolved, plus the runtime daemon inspectors
// only this layer needs.
type ResourceLimitGuardOptions struct {
	PolicyConfig
	// Profiles mirrors filter.Options.Profiles — the same compiled per-client
	// policy map the filter/ownership/visibility layers use, so a profile's
	// require_* flags apply identically here.
	Profiles map[string]Policy
	// ResolveProfile mirrors filter.Options.ResolveProfile (typically
	// clientacl.RequestProfile).
	ResolveProfile func(*http.Request) (string, bool)
	// InspectContainer resolves a container's current compatibility-inspect
	// resource fields for the endpoint-specific update merge. Required for
	// require_{memory,cpu,cpu_hard,pids}_limit on container update; a nil
	// value with an active requirement fails closed (does not panic).
	InspectContainer ContainerUpdateInspectFunc
	// PodmanUpstream enables native cgroup inspection for compatibility
	// container updates on a Podman upstream.
	PodmanUpstream bool
	// InspectLibpodCgroupConf reads the persisted cgroup v2 `unified` map of a
	// Podman container through the libpod-native inspect, which the
	// compatibility inspect behind InspectContainer drops. Podman reapplies
	// that map on every native update, so the libpod update guard merges it
	// with the request. A nil value fails native Podman updates closed.
	InspectLibpodCgroupConf LibpodCgroupConfFunc
	// InspectService resolves a service's current Version/Spec/PreviousSpec
	// for rollback validation. Required for require_cpu_limit(_hard) on
	// ?rollback=previous or an automatic-rollback-capable update; a nil value
	// with an active requirement fails closed (does not panic).
	InspectService ServiceInspectFunc
	// CheckStoredServiceMounts enables the exact host grant policy on the
	// daemon-owned spec reactivated by either service rollback path. It
	// requires an inspector that returns the stored container mount data.
	CheckStoredServiceMounts bool
	// InspectNetwork resolves a service's network targets (ID, ID prefix or
	// name) so allow_host_network: false also holds for the host network
	// named by ID. A nil value fails closed (502) for any service that
	// names a network.
	InspectNetwork NetworkInspectFunc
}

// ResourceLimitGuardWithOptions returns the #152 resource-limit guard
// middleware. See the package-level doc comment above for placement and
// rationale.
func ResourceLimitGuardWithOptions(logger *slog.Logger, opts ResourceLimitGuardOptions) func(http.Handler) http.Handler {
	g := &resourceLimitGuard{
		defaultPolicy:             opts.normalized(),
		profiles:                  opts.Profiles,
		resolveProfile:            opts.ResolveProfile,
		inspectContainer:          opts.InspectContainer,
		serializeContainerUpdates: opts.serializesContainerUpdates(),
		podmanUpstream:            opts.PodmanUpstream,
		inspectLibpodCgroupConf:   opts.InspectLibpodCgroupConf,
		inspectService:            opts.InspectService,
		checkStoredServiceMounts:  opts.CheckStoredServiceMounts,
		inspectNetwork:            opts.InspectNetwork,
		logger:                    logger,
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			g.serve(w, r, next)
		})
	}
}

type resourceLimitGuard struct {
	defaultPolicy             PolicyConfig
	profiles                  map[string]Policy
	resolveProfile            func(*http.Request) (string, bool)
	inspectContainer          ContainerUpdateInspectFunc
	serializeContainerUpdates bool
	podmanUpstream            bool
	inspectLibpodCgroupConf   LibpodCgroupConfFunc
	inspectService            ServiceInspectFunc
	checkStoredServiceMounts  bool
	inspectNetwork            NetworkInspectFunc
	logger                    *slog.Logger
}

func (g *resourceLimitGuard) serve(w http.ResponseWriter, r *http.Request, next http.Handler) {
	if r.Method != http.MethodPost {
		next.ServeHTTP(w, r)
		return
	}

	normPath := resolveNormalizedPath(logging.MetaForRequest(w, r), r)

	policy, ok := g.policyForRequest(w, r)
	if !ok {
		// Mirrors filter's unresolved-profile denial (already written to w by
		// policyForRequest). In the production chain filter's own resolution
		// runs first and would have denied this request long before it
		// reached the guard; this branch only matters if the guard is ever
		// wired without filter ahead of it (e.g. isolated tests).
		return
	}

	if !g.refuseUncoveredInternalRoute(w, r, normPath, policy) {
		return
	}

	if !g.guardContainerNames(w, r, normPath, policy) {
		return
	}

	switch {
	case hookOf(http.MethodPost, normPath) == route.HookContainerCreate:
		if g.guardContainerCreateExposure(w, r, policy, false) {
			next.ServeHTTP(w, r)
		}
	case isLibpodContainerCreatePath(normPath):
		if g.guardContainerCreateExposure(w, r, policy, true) {
			next.ServeHTTP(w, r)
		}
	case isLibpodPodCreatePath(normPath):
		if g.guardPodCreateExposure(w, r, policy) {
			next.ServeHTTP(w, r)
		}
	case isLibpodContainerRestorePath(normPath):
		if g.guardRestoreExposure(w, r, policy) {
			next.ServeHTTP(w, r)
		}
	case isLibpodQuadletInstallPath(normPath):
		if g.guardQuadletExposure(w, r, policy) {
			next.ServeHTTP(w, r)
		}
	case isLibpodPlayKubeCreatePath(normPath):
		if g.guardPlayKubeExposure(w, r, policy) {
			next.ServeHTTP(w, r)
		}
	case isNetworkActionPath(normPath, "connect"), isLibpodNetworkConnectPath(normPath):
		if g.guardNetworkConnectExposure(w, r, normPath, policy) {
			next.ServeHTTP(w, r)
		}
	case isCompatBuildPath(normPath):
		if g.guardBuildNetworkMode(w, r, policy) && g.guardBuildInternalNetworks(w, r, policy) {
			next.ServeHTTP(w, r)
		}
	case isContainerUpdatePath(normPath):
		g.guardContainerUpdate(w, r, normPath, policy, false, next)
	case isLibpodContainerUpdatePath(normPath):
		g.guardContainerUpdate(w, r, normPath, policy, true, next)
	case isServiceWritePath(normPath):
		if g.checkStoredServiceMounts {
			g = g.guardStoredServiceMounts(w, r, normPath, policy)
			if g == nil {
				return
			}
		}
		if !g.guardServiceNetworks(w, r, normPath, policy) {
			return
		}
		if !g.guardServiceExposure(w, r, normPath, policy) {
			return
		}
		g.guardServiceWrite(w, r, normPath, policy, next)
	default:
		next.ServeHTTP(w, r)
	}
}

// policyForRequest resolves the PolicyConfig for this request using the same
// profile-selection contract filter.MiddlewareWithOptions uses. ok=false
// means a response was already written (unresolved named profile).
func (g *resourceLimitGuard) policyForRequest(w http.ResponseWriter, r *http.Request) (PolicyConfig, bool) {
	if g.resolveProfile == nil {
		return g.defaultPolicy, true
	}
	name, ok := g.resolveProfile(r)
	if !ok {
		return g.defaultPolicy, true
	}
	profile, found := g.profiles[name]
	if !found {
		denyWithReasonCode(w, r, g.logger, reasonCodeClientPolicyProfileUnresolved, "client policy profile could not be resolved", g.defaultPolicy.DenyResponseVerbosity)
		return PolicyConfig{}, false
	}
	return profile.normalized(), true
}

// ---------------------------------------------------------------------------
// Container update
// ---------------------------------------------------------------------------

// containerUpdateResourcePatch decodes ONLY the root-level Docker
// update-resource fields. Nested "HostConfig"/"Resources" wrappers are
// deliberately NOT part of this type: Docker's real
// POST /containers/{id}/update schema is flat at the request root, so a value
// nested under a decoy wrapper is never applied by the daemon. Reading it here
// would let a request satisfy the floor check using a number Docker will
// never actually use — a hole, not a false positive — so this type silently
// ignores anything outside the root object, exactly matching what the daemon
// itself honors.
//
// Scalars are plain int64 (not pointers): Docker's own merge treats an
// explicit 0 identically to an omitted field ("unchanged" — see the overlay in
// guardContainerUpdateResources), so sockguard does not need to distinguish
// "absent" from "present and zero" for these five fields. PidsLimit is the
// one exception — Docker uses a pointer there specifically so 0/-1 CAN be an
// explicit clear — so it stays a pointer here too.
type containerUpdateResourcePatch struct {
	Memory     int64  `json:"Memory"`
	MemorySwap int64  `json:"MemorySwap"`
	NanoCpus   int64  `json:"NanoCpus"`
	CpuQuota   int64  `json:"CpuQuota"`
	CpuPeriod  int64  `json:"CpuPeriod"`
	CpuShares  int64  `json:"CpuShares"`
	PidsLimit  *int64 `json:"PidsLimit"`
}

// libpodContainerUpdateResourcePatch mirrors the flattened, lowercase OCI
// LinuxResources shape accepted by POST /libpod/containers/{name}/update.
// Pointer fields preserve the native endpoint's distinction between an
// omitted value and an explicit zero, which clears the corresponding limit.
type libpodContainerUpdateResourcePatch struct {
	Memory *struct {
		Limit *int64 `json:"limit"`
		Swap  *int64 `json:"swap"`
	} `json:"memory"`
	CPU *struct {
		Shares *uint64 `json:"shares"`
		Quota  *int64  `json:"quota"`
		Period *uint64 `json:"period"`
	} `json:"cpu"`
	Pids *struct {
		Limit int64 `json:"limit"`
	} `json:"pids"`
	// Unified is the cgroup v2 file map. The OCI runtime writes it after the
	// typed resources above, key by key, so memory.max, cpu.max and pids.max
	// here have the last word on the limit.
	Unified map[string]string `json:"unified"`
}

// containerUpdateIdentifier extracts the {id} or {name} path segment from a
// normalized Docker-compatible or libpod-native container update path.
func containerUpdateIdentifier(normalizedPath string) (string, bool) {
	if !strings.HasPrefix(normalizedPath, libpodPathPrefix+"containers/") {
		// Docker's {name:.*} is slash-permissive, so the name is everything
		// before the suffix. Podman's single-segment grammar stays below.
		id, ok := apipath.DockerContainerAction(normalizedPath, "update")
		return id, ok && id != ""
	}
	id, tail, ok := strings.Cut(strings.TrimPrefix(normalizedPath, libpodPathPrefix+"containers/"), "/")
	if !ok || id == "" || tail != "update" {
		return "", false
	}
	return id, true
}

func (g *resourceLimitGuard) guardContainerUpdate(w http.ResponseWriter, r *http.Request, normPath string, policy PolicyConfig, libpod bool, next http.Handler) {
	cu := policy.ContainerUpdate
	// The body inspector handles profiles that disallow resource updates.
	// When this guard has any ceiling, serialize all updates that reach it
	// so a different profile's write cannot change the state under a check.
	var requirements string
	if cu.AllowResourceUpdates {
		requirements = containerUpdateRequirementsList(cu)
	}
	if requirements == "" && !g.serializeContainerUpdates {
		next.ServeHTTP(w, r)
		return
	}

	id, ok := containerUpdateIdentifier(normPath)
	if !ok {
		next.ServeHTTP(w, r)
		return
	}

	rp := logging.GetResourcePolicyMeta()
	rp.Evaluated = true
	rp.Kind = resourcePolicyKindContainer
	rp.Operation = "update"
	rp.StateSource = "effective_state"
	rp.Requirements = requirements

	var patch containerUpdateResourcePatch
	var libpodPatch libpodContainerUpdateResourcePatch
	if requirements != "" {
		body, err := readBoundedBodyUnchecked(r, maxContainerUpdateBodyBytes)
		if err != nil {
			if isBodyTooLargeError(err) {
				g.respondHardDeny(w, r, http.StatusRequestEntityTooLarge, reasonCodeRequestBodyTooLarge,
					fmt.Sprintf("container update denied: request body exceeds %d byte limit", maxContainerUpdateBodyBytes),
					policy.DenyResponseVerbosity, rp)
				return
			}
			g.respondHardDeny(w, r, http.StatusBadRequest, reasonCodeResourceLimitRequestInvalid,
				"container update denied: request body could not be read", policy.DenyResponseVerbosity, rp)
			return
		}
		trimmed := bytes.TrimSpace(body)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			g.respondHardDeny(w, r, http.StatusBadRequest, reasonCodeResourceLimitRequestInvalid,
				"container update denied: a request body is required to verify resource requirements", policy.DenyResponseVerbosity, rp)
			return
		}
		// A repeated key has been a hard denial here since the guard shipped, in
		// every rollout mode, and stays one. A key holding a decoder-divergent
		// character is a newer refusal and follows the mode; see
		// forwardsAmbiguousBody.
		repeated, divergent := scanBodyKeys(body)
		if repeated != nil {
			g.respondHardDeny(w, r, http.StatusBadRequest, reasonCodeResourceLimitRequestInvalid,
				"container update denied: request body contains ambiguous duplicate keys", policy.DenyResponseVerbosity, rp)
			return
		}
		if divergent != nil && !g.forwardsAmbiguousBody(w, r, "container update", policy.DenyResponseVerbosity, rp) {
			return
		}

		patchTarget := any(&patch)
		if libpod {
			patchTarget = &libpodPatch
		}
		if err := json.Unmarshal(body, patchTarget); err != nil {
			g.respondHardDeny(w, r, http.StatusBadRequest, reasonCodeResourceLimitRequestInvalid,
				"container update denied: request body could not be inspected", policy.DenyResponseVerbosity, rp)
			return
		}
	}

	current, ok := g.inspectContainerUpdateState(w, r, id, policy.DenyResponseVerbosity, rp)
	if !ok {
		return
	}
	if !pinContainerUpdateTarget(r, normPath, id, current.ID) {
		g.respondHardDeny(w, r, http.StatusBadGateway, reasonCodeResourceLimitPolicyLookupFailed,
			"container update denied: target container identity could not be inspected", policy.DenyResponseVerbosity, rp)
		return
	}

	if g.serializeContainerUpdates {
		pinnedID := current.ID
		release, acquired := containerUpdateLocks.acquire(r.Context(), pinnedID)
		if !acquired {
			g.respondHardDeny(w, r, http.StatusServiceUnavailable, reasonCodeResourceLimitPolicyLookupFailed,
				"container update denied: could not serialize resource state verification", policy.DenyResponseVerbosity, rp)
			return
		}
		defer release()
		if requirements != "" {
			// The first lookup resolved the alias. Read the state again by
			// immutable ID now that other guarded updates cannot change it.
			current, ok = g.inspectContainerUpdateState(w, r, pinnedID, policy.DenyResponseVerbosity, rp)
			if !ok {
				return
			}
			if current.ID != pinnedID {
				g.respondHardDeny(w, r, http.StatusBadGateway, reasonCodeResourceLimitPolicyLookupFailed,
					"container update denied: target container identity could not be inspected", policy.DenyResponseVerbosity, rp)
				return
			}
		}
	}
	if requirements == "" {
		next.ServeHTTP(w, r)
		return
	}

	// Podman merges an update into the persisted resources and reapplies the
	// whole `unified` map, so the map already stored on the container counts
	// as part of the post-update state. Compat inspect doesn't carry it.
	var persistedUnified map[string]string
	if libpod || (g.podmanUpstream && hasUpdateCeilings(cu)) {
		if g.inspectLibpodCgroupConf == nil {
			g.respondHardDeny(w, r, http.StatusBadGateway, reasonCodeResourceLimitPolicyLookupFailed,
				"container update denied: resource requirement verification unavailable", policy.DenyResponseVerbosity, rp)
			return
		}
		var err error
		persistedUnified, err = g.inspectLibpodCgroupConf(r.Context(), current.ID)
		if err != nil {
			logRequestError(g.logger, r, slog.LevelError, "failed to read persisted cgroup config for resource-limit guard", err)
			g.respondHardDeny(w, r, http.StatusBadGateway, reasonCodeResourceLimitPolicyLookupFailed,
				"container update denied: resource requirement verification unavailable", policy.DenyResponseVerbosity, rp)
			return
		}
	}

	effective := containerCreateHostConfig{
		Memory:     current.Memory,
		MemorySwap: current.MemorySwap,
		NanoCpus:   current.NanoCpus,
		CpuQuota:   current.CpuQuota,
		CpuPeriod:  current.CpuPeriod,
		CpuShares:  current.CpuShares,
		PidsLimit:  current.PidsLimit,
	}
	if libpod {
		overlayLibpodContainerUpdateResources(&effective, libpodPatch, persistedUnified, cu)
	} else {
		// Moby-faithful overlay (daemon/container_unix.go Container.UpdateContainer):
		// scalar fields apply ONLY when explicitly nonzero — an explicit 0 is the
		// same "unchanged" the daemon reports for an omitted field, never a clear.
		// PidsLimit is a pointer at the daemon too, so ANY non-nil value applies,
		// including 0/-1, which ARE explicit clears there.
		if patch.Memory != 0 {
			effective.Memory = patch.Memory
		}
		if patch.MemorySwap != 0 {
			effective.MemorySwap = patch.MemorySwap
		}
		if patch.NanoCpus != 0 {
			effective.NanoCpus = patch.NanoCpus
		}
		if patch.CpuQuota != 0 {
			effective.CpuQuota = patch.CpuQuota
		}
		if patch.CpuPeriod != 0 {
			effective.CpuPeriod = patch.CpuPeriod
		}
		if patch.CpuShares != 0 {
			effective.CpuShares = patch.CpuShares
		}
		if patch.PidsLimit != nil {
			effective.PidsLimit = patch.PidsLimit
		}
		if g.podmanUpstream && hasUpdateCeilings(cu) {
			applyPodmanUpdateCeilings(&effective, persistedUnified, cu)
		}
	}

	reason, violation := resourceLimitDenyReason(effective, cu.RequireMemoryLimit, cu.RequireMemorySwapLimit, cu.RequireCPULimit, cu.RequireCPULimitHard, cu.RequirePidsLimit, "container update")
	if reason == "" {
		ceilings := resourceCeilings{memoryBytes: cu.MaxMemoryBytes, memorySwapBytes: cu.MaxMemorySwapBytes, nanoCPUs: cu.MaxNanoCPUs, pids: cu.MaxPids}
		reason, violation = ceilings.denyResources(effective, "container update")
	}
	if reason != "" {
		rp.Violation = violation
		g.respondPolicyDenied(w, r, next, reason, policy.DenyResponseVerbosity, rp)
		return
	}
	g.respondAllow(w, r, next, rp)
}

func (g *resourceLimitGuard) inspectContainerUpdateState(w http.ResponseWriter, r *http.Request, id string, verbosity DenyResponseVerbosity, rp *logging.ResourcePolicyMeta) (ContainerUpdateInspectResult, bool) {
	if g.inspectContainer == nil {
		g.respondHardDeny(w, r, http.StatusBadGateway, reasonCodeResourceLimitPolicyLookupFailed,
			"container update denied: resource requirement verification unavailable", verbosity, rp)
		return ContainerUpdateInspectResult{}, false
	}
	rp.StateLookup = true
	current, found, err := g.inspectContainer(r.Context(), id)
	if err != nil {
		logRequestError(g.logger, r, slog.LevelError, "failed to inspect container for resource-limit guard", err)
		g.respondHardDeny(w, r, http.StatusBadGateway, reasonCodeResourceLimitPolicyLookupFailed,
			"container update denied: resource requirement verification unavailable", verbosity, rp)
		return ContainerUpdateInspectResult{}, false
	}
	if !found {
		// Forwarding the name would let the daemon resolve it to a container
		// that appeared after this lookup, one whose limits were never read,
		// so the miss is answered here.
		g.respondHardDeny(w, r, http.StatusNotFound, reasonCodeResourceLimitTargetNotFound,
			"container update denied: target container was not found", verbosity, rp)
		return ContainerUpdateInspectResult{}, false
	}
	return current, true
}

// pinContainerUpdateTarget points the update at the container whose limits the
// guard just read. The daemon resolves a name or ID prefix again when it applies
// the update, so a name that moved in between would send the patch to a
// container nothing was checked against. It reports false when the daemon gave
// no usable ID or the path has an unexpected shape.
func pinContainerUpdateTarget(r *http.Request, normPath, identifier, id string) bool {
	if !dockerresource.ValidID(id) {
		return false
	}
	if id == identifier {
		return true
	}
	prefix := "/containers/"
	if strings.HasPrefix(normPath, libpodPathPrefix+"containers/") {
		prefix = libpodPathPrefix + "containers/"
	}
	pinned, ok := apipath.PinIdentifier(r.URL.Path, prefix, identifier, id)
	if !ok {
		return false
	}
	r.URL.Path = pinned
	r.URL.RawPath = ""
	if meta := logging.Meta(r.Context()); meta != nil {
		meta.SetNormPath(r.Method, NormalizePath(pinned))
	}
	return true
}

// overlayLibpodContainerUpdateResources applies a native update to the
// container's current state. Podman unmarshals the request into the persisted
// resources, so the `unified` map ends up as the stored map with the request's
// keys written over it, and the runtime writes that map after the typed values.
// An omitted, null or empty request `unified` leaves the stored map alone (the
// re-marshaled request drops it, runtime-spec specs-go/config.go:473 and
// libpod/container_internal.go:2845-2849 at Podman v5.8.11), which is the same
// as merging an empty patch here.
func overlayLibpodContainerUpdateResources(effective *containerCreateHostConfig, patch libpodContainerUpdateResourcePatch, persistedUnified map[string]string, cu ContainerUpdateOptions) {
	if patch.Memory != nil && patch.Memory.Limit != nil {
		effective.Memory = *patch.Memory.Limit
	}
	if patch.Memory != nil && patch.Memory.Swap != nil {
		effective.MemorySwap = *patch.Memory.Swap
	}
	if patch.CPU != nil {
		if patch.CPU.Shares != nil {
			effective.CpuShares = boundedUint64AsInt64(*patch.CPU.Shares)
		}
		if patch.CPU.Quota != nil {
			effective.CpuQuota = *patch.CPU.Quota
			// Podman's compatibility inspect response derives NanoCpus from
			// CpuQuota/CpuPeriod. It is not an independent native resource, so
			// discard the stale derived value whenever either source changes.
			effective.NanoCpus = 0
		}
		if patch.CPU.Period != nil {
			effective.CpuPeriod = boundedUint64AsInt64(*patch.CPU.Period)
			effective.NanoCpus = 0
		}
	}
	if patch.Pids != nil {
		limit := patch.Pids.Limit
		effective.PidsLimit = &limit
	}
	unified := make(map[string]string, len(persistedUnified)+len(patch.Unified))
	for key, value := range persistedUnified {
		unified[key] = value
	}
	for key, value := range patch.Unified {
		unified[key] = value
	}
	applyPodmanUpdateCeilings(effective, unified, cu)
}

// Podman reapplies the stored cgroup overrides on both update routes. A
// quota-only cpu.max write can retain a runtime period absent from inspect.
func applyPodmanUpdateCeilings(effective *containerCreateHostConfig, unified map[string]string, cu ContainerUpdateOptions) {
	typed := libpodMemoryResourceLimit{Limit: effective.Memory, Swap: effective.MemorySwap}
	overlayLibpodUnifiedResources(effective, unified)
	if cu.MaxMemorySwapBytes > 0 {
		effective.MemorySwap = nativeCombinedLimit(typed, effective.Memory, unified)
	}
	if cu.MaxNanoCPUs > 0 {
		// Podman reports NanoCpus as a derived value and updates quota/period.
		effective.NanoCpus = 0
		if value, ok := unified["cpu.max"]; ok {
			effective.CpuQuota, effective.CpuPeriod = nativeCPUCeiling(value, -1)
		}
	}
}

// overlayLibpodUnifiedResources applies the cgroup v2 files of an update's
// `unified` map the way the runtime does, after the typed resources. "max"
// clears a limit. A value the runtime would reject is treated as clearing it,
// so the guard never credits a limit that was not set.
func overlayLibpodUnifiedResources(effective *containerCreateHostConfig, unified map[string]string) {
	if value, ok := unified["memory.max"]; ok {
		effective.Memory = parseCgroupLimit(value)
	}
	if value, ok := unified["memory.swap.max"]; ok {
		// memory.swap.max bounds swap alone: 0 disables swap, "max" removes
		// the bound, and a negative or unparsable value is read as unlimited.
		if limit, ok := parseCgroupSwapMax(value); ok {
			effective.MemorySwap = effective.Memory + limit
		} else {
			effective.MemorySwap = -1
		}
	}
	if value, ok := unified["pids.max"]; ok {
		limit := parseCgroupLimit(value)
		if limit == 0 {
			limit = -1
		}
		effective.PidsLimit = &limit
	}
	if value, ok := unified["cpu.max"]; ok {
		quota, period, _ := strings.Cut(strings.TrimSpace(value), " ")
		effective.CpuQuota = parseCgroupLimit(quota)
		if period = strings.TrimSpace(period); period != "" {
			effective.CpuPeriod = parseCgroupLimit(period)
		}
		// NanoCpus is derived from CpuQuota/CpuPeriod, as above.
		effective.NanoCpus = 0
	}
}

// parseCgroupLimit reads a cgroup v2 limit file value: a positive decimal, or
// "max" for none. Anything else reads as none (0).
func parseCgroupLimit(value string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// parseCgroupSwapMax reads a memory.swap.max value. Unlike parseCgroupLimit it
// keeps 0 (swap disabled, which is bounded) apart from "max", negative and
// unparsable values, which report ok=false.
func parseCgroupSwapMax(value string) (int64, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func boundedUint64AsInt64(value uint64) int64 {
	if value > 1<<63-1 {
		return 1<<63 - 1
	}
	return int64(value)
}

func containerUpdateRequirementsList(cu ContainerUpdateOptions) string {
	var parts []string
	if cu.RequireMemoryLimit {
		parts = append(parts, "memory")
	}
	if cu.RequireMemorySwapLimit {
		parts = append(parts, "memory_swap")
	}
	if cu.RequireCPULimit {
		parts = append(parts, "cpu")
	}
	if cu.RequireCPULimitHard {
		parts = append(parts, "hard_cpu")
	}
	if cu.RequirePidsLimit {
		parts = append(parts, "pids")
	}
	if cu.MaxMemoryBytes > 0 {
		parts = append(parts, "max_memory_bytes")
	}
	if cu.MaxMemorySwapBytes > 0 {
		parts = append(parts, "max_memory_swap_bytes")
	}
	if cu.MaxPids > 0 {
		parts = append(parts, "max_pids")
	}
	if cu.MaxNanoCPUs > 0 {
		parts = append(parts, "max_nano_cpus")
	}
	return strings.Join(parts, ",")
}

// ContainerUpdateInspectResult carries the container-update-relevant subset of
// GET /containers/{id}/json's HostConfig.
type ContainerUpdateInspectResult struct {
	// ID is the immutable container ID the daemon resolved the requested name
	// to. The guard forwards the update to this ID, so the limits it judged are
	// those of the container that receives the write. Empty when the daemon
	// sent none, which the guard treats as an unusable lookup.
	ID         string
	Memory     int64
	MemorySwap int64
	NanoCpus   int64
	CpuQuota   int64
	CpuPeriod  int64
	CpuShares  int64
	PidsLimit  *int64
}

// ContainerUpdateInspectFunc looks up a container's current resource state by
// ID. found=false with err=nil means the container does not exist (404).
type ContainerUpdateInspectFunc func(ctx context.Context, id string) (ContainerUpdateInspectResult, bool, error)

// NewDockerContainerUpdateInspectorWithRoundTripper returns a container
// resource-state inspector that issues its GET through the shared upstream
// RoundTripper (typically an *upstream.Resolver), so it follows the same
// active endpoint as the update request it guards under failover. Mirrors
// NewDockerExecInspectorWithRoundTripper's shape (exec.go).
func NewDockerContainerUpdateInspectorWithRoundTripper(rt http.RoundTripper) ContainerUpdateInspectFunc {
	client := &http.Client{Transport: rt}
	return func(ctx context.Context, id string) (ContainerUpdateInspectResult, bool, error) {
		requestPath, ok := dockerresource.InspectPath(dockerresource.KindContainer, id)
		if !ok {
			return ContainerUpdateInspectResult{}, false, fmt.Errorf("no inspect path for container %q", id)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+requestPath, nil) // #nosec G704 -- InspectPath accepts only a validated engine resource identifier.
		if err != nil {
			return ContainerUpdateInspectResult{}, false, err
		}
		resp, err := client.Do(req) // #nosec G704 -- the injected transport targets the local container-engine socket, not the URL host.
		if err != nil {
			return ContainerUpdateInspectResult{}, false, err
		}
		defer func() { _, _ = io.Copy(io.Discard, resp.Body); _ = resp.Body.Close() }()

		if resp.StatusCode == http.StatusNotFound {
			return ContainerUpdateInspectResult{}, false, nil
		}
		if resp.StatusCode != http.StatusOK {
			return ContainerUpdateInspectResult{}, false, fmt.Errorf("inspect container %q returned status %d", id, resp.StatusCode)
		}

		body, err := readBoundedResponseBody(resp)
		if err != nil {
			return ContainerUpdateInspectResult{}, false, err
		}

		var decoded struct {
			ID         string `json:"Id"`
			HostConfig struct {
				Memory     int64  `json:"Memory"`
				MemorySwap int64  `json:"MemorySwap"`
				NanoCpus   int64  `json:"NanoCpus"`
				CpuQuota   int64  `json:"CpuQuota"`
				CpuPeriod  int64  `json:"CpuPeriod"`
				CpuShares  int64  `json:"CpuShares"`
				PidsLimit  *int64 `json:"PidsLimit"`
			} `json:"HostConfig"`
		}
		if err := json.Unmarshal(body, &decoded); err != nil {
			return ContainerUpdateInspectResult{}, false, err
		}
		return ContainerUpdateInspectResult{
			ID:         decoded.ID,
			Memory:     decoded.HostConfig.Memory,
			MemorySwap: decoded.HostConfig.MemorySwap,
			NanoCpus:   decoded.HostConfig.NanoCpus,
			CpuQuota:   decoded.HostConfig.CpuQuota,
			CpuPeriod:  decoded.HostConfig.CpuPeriod,
			CpuShares:  decoded.HostConfig.CpuShares,
			PidsLimit:  decoded.HostConfig.PidsLimit,
		}, true, nil
	}
}

// LibpodCgroupConfFunc returns the cgroup v2 `unified` map stored on a Podman
// container, by full container ID. A container with no overrides yields a nil
// map and a nil error; a missing container or an unusable response is an error.
type LibpodCgroupConfFunc func(ctx context.Context, id string) (map[string]string, error)

// NewLibpodCgroupConfInspectorWithRoundTripper reads the persisted `unified`
// map from GET /libpod/containers/{id}/json (HostConfig.CgroupConf, which
// Podman fills from the OCI spec's Linux.Resources.Unified). The
// Docker-compatible inspect drops it. Like the container-state inspector it
// issues the GET through the shared upstream RoundTripper.
func NewLibpodCgroupConfInspectorWithRoundTripper(rt http.RoundTripper) LibpodCgroupConfFunc {
	client := &http.Client{Transport: rt}
	return func(ctx context.Context, id string) (map[string]string, error) {
		if !dockerresource.ValidID(id) {
			return nil, fmt.Errorf("no libpod inspect path for container %q", id)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+libpodPathPrefix+"containers/"+url.PathEscape(id)+"/json", nil) // #nosec G704 -- id is a validated engine resource identifier.
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req) // #nosec G704 -- the injected transport targets the local container-engine socket, not the URL host.
		if err != nil {
			return nil, err
		}
		defer func() { _, _ = io.Copy(io.Discard, resp.Body); _ = resp.Body.Close() }()

		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("libpod inspect container %q returned status %d", id, resp.StatusCode)
		}
		body, err := readBoundedResponseBody(resp)
		if err != nil {
			return nil, err
		}

		var decoded struct {
			ID         string                     `json:"Id"`
			HostConfig map[string]json.RawMessage `json:"HostConfig"`
		}
		if err := json.Unmarshal(body, &decoded); err != nil {
			return nil, err
		}
		if decoded.ID != id {
			return nil, fmt.Errorf("libpod inspect returned container %q, want %q", decoded.ID, id)
		}
		// Podman writes CgroupConf without omitempty, so a missing key means
		// this isn't a native Podman inspect and the stored state is unknown.
		// null is a container with no overrides.
		raw, present := decoded.HostConfig["CgroupConf"]
		if !present {
			return nil, fmt.Errorf("libpod inspect of container %q has no HostConfig.CgroupConf", id)
		}
		var unified map[string]string
		if err := json.Unmarshal(raw, &unified); err != nil {
			return nil, fmt.Errorf("libpod inspect of container %q has malformed HostConfig.CgroupConf: %w", id, err)
		}
		return unified, nil
	}
}

// ---------------------------------------------------------------------------
// Service create / update / rollback
// ---------------------------------------------------------------------------

type serviceTaskLimits struct {
	NanoCPUs    int64 `json:"NanoCPUs"`
	MemoryBytes int64 `json:"MemoryBytes"`
	Pids        int64 `json:"Pids"`
}

type serviceTaskResourceSpec struct {
	Resources struct {
		Limits serviceTaskLimits `json:"Limits"`
	} `json:"Resources"`
	LogDriver *serviceLogDriver `json:"LogDriver"`
}

type serviceResourceGuardRequest struct {
	TaskTemplate serviceTaskResourceSpec `json:"TaskTemplate"`
	serviceUpdateIntent
}

func (svc ServiceOptions) denyResourceCeilings(limits serviceTaskLimits, driver *serviceLogDriver, subject string) (reason, violation string) {
	ceilings := resourceCeilings{
		memoryBytes: svc.MaxMemoryBytes, pids: svc.MaxPids,
		nanoCPUs: svc.MaxNanoCPUs, logBufferBytes: svc.MaxLogBufferBytes,
	}
	reason, violation = ceilings.denyResources(containerCreateHostConfig{
		Memory: limits.MemoryBytes, NanoCpus: limits.NanoCPUs, PidsLimit: &limits.Pids,
	}, subject)
	if reason != "" || svc.MaxLogBufferBytes <= 0 {
		return reason, violation
	}
	var options map[string]string
	if driver != nil {
		options = driver.Options
	}
	return ceilings.denyLogBuffer(options, subject)
}

func serviceAPISupportsPids(rawPath string) bool {
	major, minor, present, ok := apipath.VersionPrefixMajorMinor(rawPath)
	// An unversioned path uses the daemon's current API version.
	return !present || (ok && (major > 1 || (major == 1 && minor >= 41)))
}

// serviceUpdateIdentifier extracts the {id} path segment from a normalized
// POST /services/{id}/update path.
func serviceUpdateIdentifier(normalizedPath string) (string, bool) {
	m, e, ok := postRoute(normalizedPath)
	if !ok || e.Hook != route.HookService || e.Effect != route.EffectMutate {
		return "", false
	}
	return m.Name(normalizedPath), true
}

// serviceVersionQuery parses the exactly-one-value, strictly-numeric
// ?version= query parameter Docker requires on every service update. Multiple
// values or a non-numeric value is treated as invalid rather than guessed at.
func serviceVersionQuery(r *http.Request) (uint64, bool) {
	values := logging.RequestQuery(r)["version"]
	if len(values) != 1 {
		return 0, false
	}
	v, err := strconv.ParseUint(values[0], 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// serviceManualRollbackQuery distinguishes an ordinary service update from a
// manual rollback request while rejecting ambiguous duplicate query values.
// Docker's request parser may choose one of multiple values, but the guard
// must never guess which daemon behavior it is validating.
func serviceManualRollbackQuery(r *http.Request) (manualRollback, valid bool) {
	values, present := logging.RequestQuery(r)["rollback"]
	if !present {
		return false, true
	}
	if len(values) != 1 {
		return false, false
	}
	return strings.EqualFold(values[0], "previous"), true
}

func serviceRequirementsList(svc ServiceOptions) string {
	var parts []string
	if svc.RequireCPULimit {
		parts = append(parts, "cpu")
	}
	if svc.RequireCPULimitHard {
		parts = append(parts, "hard_cpu")
	}
	if svc.MaxMemoryBytes > 0 {
		parts = append(parts, "max_memory_bytes")
	}
	if svc.MaxPids > 0 {
		parts = append(parts, "max_pids")
	}
	if svc.MaxNanoCPUs > 0 {
		parts = append(parts, "max_nano_cpus")
	}
	if svc.MaxLogBufferBytes > 0 {
		parts = append(parts, "max_log_buffer_bytes")
	}
	return strings.Join(parts, ",")
}

// denyServiceCPULimitReason applies the single presence predicate shared by
// RequireCPULimit and RequireCPULimitHard (see ServiceOptions doc comment:
// Swarm's TaskTemplate.Resources.Limits has no soft/hard split the way
// container CpuShares vs NanoCpus/CpuQuota does, so both flags reduce to the
// same NanoCPUs>0 check). subject prefixes the message.
func denyServiceCPULimitReason(nanoCPUs int64, requireCPU, requireCPUHard bool, subject string) (reason, violation string) {
	if (requireCPU || requireCPUHard) && nanoCPUs <= 0 {
		return fmt.Sprintf("%s denied: a CPU limit is required (set TaskTemplate.Resources.Limits.NanoCPUs)", subject), "cpu"
	}
	return "", ""
}

func (g *resourceLimitGuard) guardServiceWrite(w http.ResponseWriter, r *http.Request, normPath string, policy PolicyConfig, next http.Handler) {
	svc := policy.Service
	requirements := serviceRequirementsList(svc)
	if requirements == "" {
		next.ServeHTTP(w, r)
		return
	}

	isCreate := isServiceCreatePath(normPath)
	updateID, isUpdate := serviceUpdateIdentifier(normPath)

	rp := logging.GetResourcePolicyMeta()
	rp.Evaluated = true
	rp.Kind = resourcePolicyKindService
	rp.Requirements = requirements
	switch {
	case isCreate:
		rp.Operation = "create"
	default:
		rp.Operation = "update"
	}
	rp.StateSource = "request"
	manualRollback := false
	if isUpdate {
		var rollbackQueryValid bool
		manualRollback, rollbackQueryValid = serviceManualRollbackQuery(r)
		if !rollbackQueryValid {
			rp.Operation = "manual_rollback"
			g.respondHardDeny(w, r, http.StatusBadRequest, reasonCodeResourceLimitRequestInvalid,
				"service update denied: rollback query parameter must have exactly one value", policy.DenyResponseVerbosity, rp)
			return
		}
	}

	body, err := readBoundedBodyUnchecked(r, maxServiceBodyBytes)
	if err != nil {
		if isBodyTooLargeError(err) {
			g.respondHardDeny(w, r, http.StatusRequestEntityTooLarge, reasonCodeRequestBodyTooLarge,
				fmt.Sprintf("service denied: request body exceeds %d byte limit", maxServiceBodyBytes),
				policy.DenyResponseVerbosity, rp)
			return
		}
		g.respondHardDeny(w, r, http.StatusBadRequest, reasonCodeResourceLimitRequestInvalid,
			"service denied: request body could not be read", policy.DenyResponseVerbosity, rp)
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		g.respondHardDeny(w, r, http.StatusBadRequest, reasonCodeResourceLimitRequestInvalid,
			"service denied: a request body is required to verify resource requirements", policy.DenyResponseVerbosity, rp)
		return
	}
	// Neither a repeated key nor a decoder-divergent one was refused on a
	// service write before the inspectors refused both, so both follow the
	// rollout mode here.
	if rejectAmbiguousBodyKeys(body) != nil && !g.forwardsAmbiguousBody(w, r, "service", policy.DenyResponseVerbosity, rp) {
		return
	}
	var req serviceResourceGuardRequest
	if err := json.Unmarshal(body, &req); err != nil {
		g.respondHardDeny(w, r, http.StatusBadRequest, reasonCodeResourceLimitRequestInvalid,
			"service denied: request body could not be inspected", policy.DenyResponseVerbosity, rp)
		return
	}

	// REAL BYPASS this closes: ?rollback=previous makes the daemon ignore the
	// request body entirely and apply the target's stored PreviousSpec — so
	// validating the submitted body (which is what the switch below would
	// otherwise do) proves nothing about what actually becomes active.
	if manualRollback {
		g.guardServiceManualRollback(w, r, updateID, svc, policy.DenyResponseVerbosity, rp, next)
		return
	}

	if svc.MaxPids > 0 && !serviceAPISupportsPids(r.URL.Path) {
		rp.Violation = "pids"
		g.respondPolicyDenied(w, r, next, "service denied: max_pids requires Docker API version 1.41 or newer", policy.DenyResponseVerbosity, rp)
		return
	}
	limits := req.TaskTemplate.Resources.Limits
	reason, violation := denyServiceCPULimitReason(limits.NanoCPUs, svc.RequireCPULimit, svc.RequireCPULimitHard, "service")
	if reason == "" {
		reason, violation = svc.denyResourceCeilings(limits, req.TaskTemplate.LogDriver, "service")
	}
	if reason != "" {
		rp.Violation = violation
		g.respondPolicyDenied(w, r, next, reason, policy.DenyResponseVerbosity, rp)
		return
	}

	if isUpdate && req.failureActionIsRollback() {
		// The proposed spec passed above; it may ALSO become the rollback
		// target's predecessor if remediation-in-place is not what happens —
		// what matters here is the daemon's own automatic rollback, which
		// reactivates the CURRENT (pre-update) Spec on failure. That spec was
		// never re-validated at the time it was originally admitted under a
		// weaker (or no) policy, so it must be checked now, before an
		// enabled requirement can be silently defeated by a failed update
		// rolling back to a non-compliant predecessor.
		rp.Operation = "automatic_rollback"
		if !g.guardServiceRollbackTarget(w, r, updateID, svc, policy.DenyResponseVerbosity, rp, next, false) {
			return
		}
	}

	g.respondAllow(w, r, next, rp)
}

func (g *resourceLimitGuard) guardServiceManualRollback(w http.ResponseWriter, r *http.Request, id string, svc ServiceOptions, verbosity DenyResponseVerbosity, rp *logging.ResourcePolicyMeta, next http.Handler) {
	rp.Operation = "manual_rollback"
	if g.guardServiceRollbackTarget(w, r, id, svc, verbosity, rp, next, true) {
		g.respondAllow(w, r, next, rp)
	}
}

// guardServiceRollbackTarget checks a version-matched rollback target.
// A manual rollback uses PreviousSpec. An automatic rollback uses the
// service's current Spec. A false result means the guard has already
// answered or forwarded the request.
func (g *resourceLimitGuard) guardServiceRollbackTarget(w http.ResponseWriter, r *http.Request, id string, svc ServiceOptions, verbosity DenyResponseVerbosity, rp *logging.ResourcePolicyMeta, next http.Handler, manual bool) bool {
	rp.StateSource = "current_spec"
	if manual {
		rp.StateSource = "previous_spec"
	}
	version, ok := serviceVersionQuery(r)
	if !ok {
		g.respondHardDeny(w, r, http.StatusBadRequest, reasonCodeResourceLimitRequestInvalid,
			"service update denied: a single numeric version query parameter is required", verbosity, rp)
		return false
	}
	if g.inspectService == nil {
		g.respondHardDeny(w, r, http.StatusBadGateway, reasonCodeResourceLimitPolicyLookupFailed,
			"service update denied: resource requirement verification unavailable", verbosity, rp)
		return false
	}
	rp.StateLookup = true
	current, found, err := g.inspectService(r.Context(), id)
	if err != nil {
		logRequestError(g.logger, r, slog.LevelError, "failed to inspect service for resource-limit guard", err)
		g.respondHardDeny(w, r, http.StatusBadGateway, reasonCodeResourceLimitPolicyLookupFailed,
			"service update denied: resource requirement verification unavailable", verbosity, rp)
		return false
	}
	if !found {
		// Target does not exist; the forwarded request will itself 404.
		g.respondAllow(w, r, next, rp)
		return false
	}
	if version != current.Version {
		// The daemon's own version CAS will reject a stale version anyway,
		// but we must not forward a request we validated against a
		// since-superseded document — what we checked would no longer be
		// what applies.
		g.respondHardDeny(w, r, http.StatusConflict, reasonCodeResourceLimitPolicyStateChanged,
			"service update denied: the service state changed since it was inspected; retry with the current version", verbosity, rp)
		return false
	}

	if !svc.AllowHostNetwork {
		// The daemon re-applies the stored PreviousSpec whole on a manual
		// rollback, and the current Spec whole on an automatic one, so that
		// spec's networks get the same host resolution a submitted body would.
		targets := current.SpecNetworkTargets
		if manual {
			targets = current.PreviousSpecNetworkTargets
		}
		host, err := g.resolvesToHostNetwork(r, targets)
		if err != nil {
			g.respondHardDeny(w, r, http.StatusBadGateway, reasonCodeResourceLimitPolicyLookupFailed,
				"service update denied: resource requirement verification unavailable", verbosity, rp)
			return false
		}
		if host {
			rp.Violation = "host_network"
			g.respondPolicyDenied(w, r, next, "service denied: host network is not allowed", verbosity, rp)
			return false
		}
	}

	limits, logDriver := current.rollbackTaskLimits(manual)
	reason, violation := "", ""
	if (svc.RequireCPULimit || svc.RequireCPULimitHard) && limits.NanoCPUs <= 0 {
		reason = "service update denied: rollback target does not satisfy the required CPU limit"
		violation = "cpu"
	} else {
		reason, violation = svc.denyResourceCeilings(limits, logDriver, "service update rollback target")
	}
	if reason != "" {
		rp.Violation = violation
		g.respondPolicyDenied(w, r, next, reason, verbosity, rp)
		return false
	}
	return true
}

// ServiceInspectResult carries the resource-limit-relevant subset of
// GET /services/{id}: the optimistic-concurrency version plus the current and
// (if any) previous task's limits, logging options, and workload policy fields.
type ServiceInspectResult struct {
	Version                   uint64
	SpecNanoCPUs              int64
	HasPreviousSpec           bool
	PreviousSpecNanoCPUs      int64
	specTaskResources         serviceTaskResourceSpec
	previousSpecTaskResources serviceTaskResourceSpec

	// PreviousSpecNetworkTargets lists PreviousSpec.TaskTemplate.Networks and
	// PreviousSpec.Networks targets, which a manual rollback re-applies.
	PreviousSpecNetworkTargets []string
	// SpecNetworkTargets lists the current Spec.TaskTemplate.Networks and
	// Spec.Networks targets, which an automatic rollback re-applies when an
	// update fails.
	SpecNetworkTargets []string
	// SpecPublishedPorts and PreviousSpecPublishedPorts count the entries of
	// Spec.EndpointSpec.Ports and PreviousSpec.EndpointSpec.Ports, which the
	// same two rollbacks re-apply.
	SpecPublishedPorts         int
	PreviousSpecPublishedPorts int
	specStored                 *storedServiceSpec
	previousSpecStored         *storedServiceSpec
	// specNames and previousSpecNames are the DNS names the same two rollbacks
	// re-apply, held to container_names.allowed.
	specNames         []requestedName
	previousSpecNames []requestedName
}

func (result ServiceInspectResult) rollbackTaskLimits(manual bool) (serviceTaskLimits, *serviceLogDriver) {
	if !manual {
		limits := result.specTaskResources.Resources.Limits
		limits.NanoCPUs = result.SpecNanoCPUs
		return limits, result.specTaskResources.LogDriver
	}
	if !result.HasPreviousSpec {
		return serviceTaskLimits{}, nil
	}
	limits := result.previousSpecTaskResources.Resources.Limits
	limits.NanoCPUs = result.PreviousSpecNanoCPUs
	return limits, result.previousSpecTaskResources.LogDriver
}

// storedServiceSpec is the container-runtime workload of a stored Spec or
// PreviousSpec, narrowed to what servicePolicy.denyContainerSpecReason reads.
type storedServiceSpec struct {
	Container serviceContainerSpec
	LogDriver *serviceLogDriver
}

// ServiceInspectFunc looks up a service's current version/spec/previous-spec
// resource state by ID. found=false with err=nil means the service does not
// exist (404).
type ServiceInspectFunc func(ctx context.Context, id string) (ServiceInspectResult, bool, error)

// NewDockerServiceInspectorWithRoundTripper returns a service resource-state
// inspector that issues its GET through the shared upstream RoundTripper.
func NewDockerServiceInspectorWithRoundTripper(rt http.RoundTripper) ServiceInspectFunc {
	client := &http.Client{Transport: rt}
	return func(ctx context.Context, id string) (ServiceInspectResult, bool, error) {
		requestPath, ok := dockerresource.InspectPath(dockerresource.KindService, id)
		if !ok {
			return ServiceInspectResult{}, false, fmt.Errorf("no inspect path for service %q", id)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+requestPath, nil) // #nosec G704 -- InspectPath accepts only a validated engine resource identifier.
		if err != nil {
			return ServiceInspectResult{}, false, err
		}
		resp, err := client.Do(req) // #nosec G704 -- the injected transport targets the local container-engine socket, not the URL host.
		if err != nil {
			return ServiceInspectResult{}, false, err
		}
		defer resp.Body.Close() //nolint:errcheck // The bounded response is complete or rejected.

		if resp.StatusCode == http.StatusNotFound {
			return ServiceInspectResult{}, false, nil
		}
		if resp.StatusCode != http.StatusOK {
			return ServiceInspectResult{}, false, fmt.Errorf("inspect service %q returned status %d", id, resp.StatusCode)
		}

		body, err := readBoundedResponseBody(resp)
		if err != nil {
			return ServiceInspectResult{}, false, err
		}

		type resourceLimits struct {
			TaskTemplate struct {
				Runtime               string                `json:"Runtime"`
				ContainerSpec         *serviceContainerSpec `json:"ContainerSpec"`
				PluginSpec            *json.RawMessage      `json:"PluginSpec"`
				NetworkAttachmentSpec *json.RawMessage      `json:"NetworkAttachmentSpec"`
				serviceTaskResourceSpec
			} `json:"TaskTemplate"`
		}
		var decoded struct {
			Version struct {
				Index *uint64 `json:"Index"`
			} `json:"Version"`
			Spec         resourceLimits  `json:"Spec"`
			PreviousSpec *resourceLimits `json:"PreviousSpec"`
		}
		if err := json.Unmarshal(body, &decoded); err != nil {
			return ServiceInspectResult{}, false, err
		}
		if decoded.Version.Index == nil {
			return ServiceInspectResult{}, false, fmt.Errorf("service inspect has no version index")
		}
		stored := func(spec resourceLimits) *storedServiceSpec {
			task := spec.TaskTemplate
			if (task.Runtime != "" && task.Runtime != "container") ||
				task.PluginSpec != nil || task.NetworkAttachmentSpec != nil ||
				task.ContainerSpec == nil {
				return nil
			}
			return &storedServiceSpec{Container: *task.ContainerSpec, LogDriver: task.LogDriver}
		}

		result := ServiceInspectResult{
			Version:           *decoded.Version.Index,
			SpecNanoCPUs:      decoded.Spec.TaskTemplate.Resources.Limits.NanoCPUs,
			specStored:        stored(decoded.Spec),
			specTaskResources: decoded.Spec.TaskTemplate.serviceTaskResourceSpec,
		}
		var networks struct {
			Spec         exposureServiceSpec  `json:"Spec"`
			PreviousSpec *exposureServiceSpec `json:"PreviousSpec"`
		}
		if err := json.Unmarshal(body, &networks); err != nil {
			return ServiceInspectResult{}, false, err
		}
		var names struct {
			Spec         serviceSpecNames  `json:"Spec"`
			PreviousSpec *serviceSpecNames `json:"PreviousSpec"`
		}
		if err := json.Unmarshal(body, &names); err != nil {
			return ServiceInspectResult{}, false, err
		}
		result.specNames = names.Spec.names()
		if names.PreviousSpec != nil {
			result.previousSpecNames = names.PreviousSpec.names()
		}
		result.SpecNetworkTargets = networks.Spec.targets()
		result.SpecPublishedPorts = networks.Spec.published()
		if decoded.PreviousSpec != nil {
			result.HasPreviousSpec = true
			result.PreviousSpecNanoCPUs = decoded.PreviousSpec.TaskTemplate.Resources.Limits.NanoCPUs
			result.previousSpecStored = stored(*decoded.PreviousSpec)
			result.previousSpecTaskResources = decoded.PreviousSpec.TaskTemplate.serviceTaskResourceSpec
			if networks.PreviousSpec != nil {
				result.PreviousSpecNetworkTargets = networks.PreviousSpec.targets()
				result.PreviousSpecPublishedPorts = networks.PreviousSpec.published()
			}
		}
		return result, true, nil
	}
}

// ---------------------------------------------------------------------------
// Shared response helpers
// ---------------------------------------------------------------------------

// readBoundedResponseBody reads a daemon inspect response up to
// MaxResponseBodyBytes+1, rejecting oversized payloads rather than risking
// unbounded memory use on an inspect response.
func readBoundedResponseBody(resp *http.Response) ([]byte, error) {
	limit := ResponseBodyLimit()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("inspect response exceeds %d byte limit", limit)
	}
	return body, nil
}

// respondAllow records an evaluated-allow outcome and forwards the request.
func (g *resourceLimitGuard) respondAllow(w http.ResponseWriter, r *http.Request, next http.Handler, rp *logging.ResourcePolicyMeta) {
	rp.Result = "allow"
	if meta := logging.MetaForRequest(w, r); meta != nil {
		meta.ResourcePolicy = rp
	}
	next.ServeHTTP(w, r)
}

// respondPolicyDenied handles the one reason code (resource_limit_policy_denied)
// that honors the resolved profile's warn/audit rollout posture — a genuine
// policy violation on an otherwise well-formed, successfully-inspected
// request.
func (g *resourceLimitGuard) respondPolicyDenied(w http.ResponseWriter, r *http.Request, next http.Handler, reason string, verbosity DenyResponseVerbosity, rp *logging.ResourcePolicyMeta) {
	meta := logging.MetaForRequest(w, r)
	if meta.AllowsPassThrough() {
		rp.Result = "would_deny"
		if meta != nil {
			meta.ResourcePolicy = rp
		}
		logging.SetWouldDenyWithCode(w, r, reasonCodeResourceLimitPolicyDenied, reason, nil)
		next.ServeHTTP(w, r)
		return
	}
	rp.Result = "deny"
	if meta != nil {
		meta.ResourcePolicy = rp
	}
	logging.SetDeniedWithCode(w, r, reasonCodeResourceLimitPolicyDenied, reason, nil)
	if err := httpjson.Write(w, http.StatusForbidden, denyResponse(r, reasonCodeResourceLimitPolicyDenied, reason, verbosity)); err != nil {
		logRequestError(g.logger, r, slog.LevelError, "failed to encode resource-limit denial response", err)
	}
}

// forwardsAmbiguousBody decides what happens to a body an inspector would
// refuse as request_body_ambiguous, and reports whether the guard goes on to
// judge it.
//
// It follows the profile's rollout mode, which no other request-invalid
// denial here does, because the inspectors' own refusal of the same body
// does. The guard sits behind them, so the only such body it sees on a
// profile in warn or audit is one they recorded and forwarded, and a hard
// denial here would undo that: a write answered 201 under warn before the
// refusal existed would be answered 400. Under enforce the answer is the
// inspectors' 400. Under warn and audit the would-be denial is recorded and
// the guard judges the body as encoding/json reads it, which is what it did
// before, so its lookup and stale-version failures stay hard errors.
//
// The reason names no key. The guard's messages repeat nothing a client
// sent, and the body it reads may be one owner isolation has re-marshaled.
func (g *resourceLimitGuard) forwardsAmbiguousBody(w http.ResponseWriter, r *http.Request, subject string, verbosity DenyResponseVerbosity, rp *logging.ResourcePolicyMeta) bool {
	reason := ambiguousRequestBodyStaticReason(subject)
	if logging.MetaForRequest(w, r).AllowsPassThrough() {
		logging.SetWouldDenyWithCode(w, r, reasonCodeRequestBodyAmbiguous, reason, nil)
		return true
	}
	g.respondHardDeny(w, r, http.StatusBadRequest, reasonCodeRequestBodyAmbiguous, reason, verbosity, rp)
	return false
}

// respondHardDeny handles every OTHER reason code (invalid request, lookup
// failure, stale-state conflict) — these never honor warn/audit pass-through
// in any rollout mode: a corrupt request or an unreliable state lookup must
// not silently forward just because the profile is in warn/audit mode.
func (g *resourceLimitGuard) respondHardDeny(w http.ResponseWriter, r *http.Request, status int, reasonCode, reason string, verbosity DenyResponseVerbosity, rp *logging.ResourcePolicyMeta) {
	rp.Result = resourcePolicyResultForReasonCode(reasonCode)
	if meta := logging.MetaForRequest(w, r); meta != nil {
		meta.ResourcePolicy = rp
	}
	logging.SetDeniedWithCode(w, r, reasonCode, reason, nil)
	if err := httpjson.Write(w, status, denyResponse(r, reasonCode, reason, verbosity)); err != nil {
		logRequestError(g.logger, r, slog.LevelError, "failed to encode resource-limit denial response", err)
	}
}

// resourcePolicyResultForReasonCode maps a hard-deny reason code to its
// ResourcePolicyMeta.Result class. Everything that isn't a lookup failure or
// a stale-state conflict (request-invalid, body-too-large) is "invalid".
func resourcePolicyResultForReasonCode(reasonCode string) string {
	switch reasonCode {
	case reasonCodeResourceLimitPolicyLookupFailed:
		return "lookup_failed"
	case reasonCodeResourceLimitPolicyStateChanged:
		return "state_changed"
	default:
		return "invalid"
	}
}
