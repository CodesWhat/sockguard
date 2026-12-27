package filter

import (
	"maps"
	"math"
	"math/bits"
	"net/http"
	"slices"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
)

// OverLimit is the wider values a rule lets an operator approve for a
// container create the profile's own values refuse. A list adds to the
// profile's list and a number replaces its ceiling. A zero field leaves the
// profile's own value.
type OverLimit struct {
	AllowedCapabilities []string
	AllowedImages       []string
	MaxMemoryBytes      int64
	MaxMemorySwapBytes  int64
	MaxPids             int64
	MaxNanoCPUs         int64
}

// createLimits is what a create policy holds for the six over_limit keys.
type createLimits struct {
	images       createImageAllowlist
	capabilities []string
	ceilings     resourceCeilings
}

// widen returns base with o applied. It only loosens a limit base already sets:
// an empty image list allows any image and a zero ceiling is no ceiling, so
// neither is turned into a limit. base is not modified.
func (o OverLimit) widen(base createLimits, allowAllCapabilities bool) createLimits {
	if !allowAllCapabilities && len(o.AllowedCapabilities) > 0 {
		base.capabilities = slices.Concat(base.capabilities, normalizeCapabilityList(o.AllowedCapabilities))
	}
	if len(base.images) > 0 && len(o.AllowedImages) > 0 {
		base.images = maps.Clone(base.images)
		maps.Copy(base.images, newCreateImageAllowlist(o.AllowedImages))
	}
	base.ceilings.memoryBytes = raiseCeiling(base.ceilings.memoryBytes, o.MaxMemoryBytes)
	base.ceilings.memorySwapBytes = raiseCeiling(base.ceilings.memorySwapBytes, o.MaxMemorySwapBytes)
	base.ceilings.pids = raiseCeiling(base.ceilings.pids, o.MaxPids)
	base.ceilings.nanoCPUs = raiseCeiling(base.ceilings.nanoCPUs, o.MaxNanoCPUs)
	return base
}

func raiseCeiling(base, wider int64) int64 {
	if base <= 0 || wider <= base {
		return base
	}
	return wider
}

// createInspectors are the two create policies of one profile's compiled
// policy, which the over_limit passes are derived from.
type createInspectors struct {
	compat containerCreatePolicy
	libpod libpodContainerCreatePolicy
}

// widened returns p with o applied. Everything else is p's own, image trust
// verifier and initialization outcome included, so no trust root is loaded
// again and the two passes can't disagree about trust. Only the hosts signature
// discovery may reach follow the wider image list.
func (p containerCreatePolicy) widened(o OverLimit, opts ContainerCreateOptions) containerCreatePolicy {
	l := o.widen(createLimits{p.allowedImages, p.allowedCapabilities, p.ceilings}, p.allowAllCapabilities)
	if p.imageTrustVerifier != nil && len(opts.AllowedImages) > 0 && len(o.AllowedImages) > 0 {
		f := p.imageTrust()
		f.scope(opts.ImageTrust, slices.Concat(opts.AllowedImages, o.AllowedImages))
		p.imageTrustRegistry, p.imageFetcher = f.registry, f.fetcher
	}
	p.allowedImages, p.allowedCapabilities, p.ceilings = l.images, l.capabilities, l.ceilings
	return p
}

// widened is containerCreatePolicy.widened for the libpod create.
func (p libpodContainerCreatePolicy) widened(o OverLimit, opts LibpodContainerCreateOptions) libpodContainerCreatePolicy {
	l := o.widen(createLimits{p.allowedImages, p.allowedCapabilities, p.ceilings}, p.allowAllCapabilities)
	if p.imageTrustVerifier != nil && len(opts.AllowedImages) > 0 && len(o.AllowedImages) > 0 {
		f := p.imageTrust()
		f.scope(opts.ImageTrust, slices.Concat(opts.AllowedImages, o.AllowedImages))
		p.imageTrustRegistry, p.imageFetcher = f.registry, f.fetcher
	}
	p.allowedImages, p.allowedCapabilities, p.ceilings = l.images, l.capabilities, l.ceilings
	return p
}

// overLimitPolicy is the two passes of one rule with over_limit. Neither
// carries rules of its own that the middleware matches against.
type overLimitPolicy struct {
	// normal is the profile's policy, with create inspectors that also report
	// which of the six keys a refused request is past.
	normal runtimePolicy
	// wider inspects with the profile's limits widened by the rule.
	wider runtimePolicy
}

func newOverLimitPolicy(base runtimePolicy, creates createInspectors, cfg PolicyConfig, o OverLimit) *overLimitPolicy {
	compat := creates.compat.widened(o, cfg.ContainerCreate)
	libpod := creates.libpod.widened(o, cfg.LibpodContainerCreate)

	reportCompat, reportLibpod := creates.compat, creates.libpod
	reportCompat.wider = &createLimits{compat.allowedImages, compat.allowedCapabilities, compat.ceilings}
	reportLibpod.wider = &createLimits{libpod.allowedImages, libpod.allowedCapabilities, libpod.ceilings}

	return &overLimitPolicy{
		normal: base.withCreateInspectors(reportCompat.inspect, reportLibpod.inspect),
		wider:  base.withCreateInspectors(compat.inspect, libpod.inspect),
	}
}

// withCreateInspectors returns p with its two create inspectors replaced. The
// admission mutations and every other entry stay.
func (p runtimePolicy) withCreateInspectors(compat, libpod inspectorFunc) runtimePolicy {
	post := slices.Clone(p.inspectPoliciesByMethod[http.MethodPost])
	for i := range post {
		switch post[i].errorLogMessage {
		case compatCreateInspectError:
			post[i].inspect = compat
		case libpodCreateInspectError:
			post[i].inspect = libpod
		}
	}
	byMethod := maps.Clone(p.inspectPoliciesByMethod)
	byMethod[http.MethodPost] = post
	p.inspectPoliciesByMethod = byMethod
	return p
}

// compileOverLimitPolicies builds the passes of each rule with an over_limit
// block, keyed by rule index. An index two rules share is dropped, so a match
// that can't be attributed to one rule is never widened. It returns nil when no
// rule has the block.
func compileOverLimitPolicies(base runtimePolicy, creates createInspectors, cfg PolicyConfig) map[int]*overLimitPolicy {
	uses := make(map[int]int, len(base.rules))
	for _, rule := range base.rules {
		if rule != nil {
			uses[rule.Index]++
		}
	}
	var policies map[int]*overLimitPolicy
	for _, rule := range base.rules {
		if rule == nil || rule.OverLimit == nil || uses[rule.Index] != 1 {
			continue
		}
		if policies == nil {
			policies = make(map[int]*overLimitPolicy)
		}
		policies[rule.Index] = newOverLimitPolicy(base, creates, cfg, *rule.OverLimit)
	}
	return policies
}

// limitRefusal is the error a reporting create inspector returns beside the
// deny reason of a request that is past one of the six keys.
type limitRefusal struct{ exceeded []approvals.Limit }

func (*limitRefusal) Error() string { return "container create is past a limit" }

// overLimitRefusal returns a *limitRefusal when dim refused the request over
// one of the six keys, and nil otherwise. A require_* refusal is not one of
// them, and neither is a refusal that names no limit the request is past. wider
// is nil for every policy that doesn't report, which costs one comparison.
func overLimitRefusal(wider *createLimits, it *createIntent, p *createPolicy, dim createDim) error {
	if wider == nil {
		return nil
	}
	switch dim {
	case dimImageAllowlist, dimCapAdd:
	case dimResources:
		if evalRequiredResources(it, p) != "" {
			return nil
		}
	default:
		return nil
	}
	exceeded := exceededLimits(it, p, wider)
	if len(exceeded) == 0 {
		return nil
	}
	return &limitRefusal{exceeded: exceeded}
}

// exceededLimits lists every one of the six keys the request is past under p,
// whichever one refused it, in the order the config documents them.
func exceededLimits(it *createIntent, p *createPolicy, wider *createLimits) []approvals.Limit {
	var limits []approvals.Limit

	if !p.allowAllCaps {
		var added []string
		for _, raw := range it.CapAdd {
			capability := normalizeCapability(raw)
			if capability != "" && !slices.Contains(p.allowedCaps, capability) && !slices.Contains(added, capability) {
				added = append(added, capability)
			}
		}
		if len(added) > 0 {
			limits = append(limits, approvals.Limit{Key: "allowed_capabilities", Entries: added})
		}
	}
	if it.Image != "" && p.allowedImages.denyReason(it.Image, "") != "" {
		limits = append(limits, approvals.Limit{Key: "allowed_images", Entries: []string{it.Image}})
	}

	resources := it.ceilingResources
	if len(resources) == 0 {
		resources = []resIntent{it.Res}
	}
	c := p.ceilings
	memory := approvals.Limit{Key: "max_memory_bytes", Normal: c.memoryBytes, Allowed: wider.ceilings.memoryBytes}
	swap := approvals.Limit{Key: "max_memory_swap_bytes", Normal: c.memorySwapBytes, Allowed: wider.ceilings.memorySwapBytes}
	pids := approvals.Limit{Key: "max_pids", Normal: c.pids, Allowed: wider.ceilings.pids}
	cpus := approvals.Limit{Key: "max_nano_cpus", Normal: c.nanoCPUs, Allowed: wider.ceilings.nanoCPUs}
	for i := range resources {
		r := &resources[i]
		memory.Requested = max(memory.Requested, r.Mem)

		total, unset := r.Swap, false
		// The daemon reads no swap value as twice the memory limit.
		if total == 0 && r.Mem > 0 {
			total, unset = twice(r.Mem), true
		}
		if total > swap.Requested {
			swap.Requested, swap.DefaultSwap = total, unset
		}
		if r.Pids != nil {
			pids.Requested = max(pids.Requested, *r.Pids)
		}
		cpus.Requested = max(cpus.Requested, requestedNanoCPUs(r))
	}
	for _, limit := range []approvals.Limit{memory, swap, pids, cpus} {
		if limit.Normal > 0 && limit.Requested > limit.Normal {
			limits = append(limits, limit)
		}
	}
	return limits
}

func twice(n int64) int64 {
	if n > math.MaxInt64/2 {
		return math.MaxInt64
	}
	return 2 * n
}

// requestedNanoCPUs is the hard CPU cap a create asks for in billionths of a
// CPU, rounded up: the larger of NanoCpus and quota over period.
func requestedNanoCPUs(r *resIntent) int64 {
	nano := r.NanoCPUs
	if r.CPUQuota <= 0 || r.CPUPeriod < 0 {
		return nano
	}
	period := r.CPUPeriod
	if period == 0 {
		period = 100_000
	}
	hi, lo := bits.Mul64(uint64(r.CPUQuota), 1_000_000_000)
	if hi >= uint64(period) {
		return math.MaxInt64
	}
	quotient, remainder := bits.Div64(hi, lo, uint64(period))
	if remainder > 0 {
		quotient++
	}
	if quotient > math.MaxInt64 {
		return math.MaxInt64
	}
	return max(nano, int64(quotient))
}
