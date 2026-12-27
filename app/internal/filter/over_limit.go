package filter

import (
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

// Widen returns cfg with o applied to both create routes. cfg is not modified.
// It only loosens a limit cfg already sets: an empty image list allows any
// image and a zero ceiling is no ceiling, so neither is turned into a limit.
func (o OverLimit) Widen(cfg PolicyConfig) PolicyConfig {
	compat := &cfg.ContainerCreate
	compat.AllowedCapabilities = o.widenCapabilities(compat.AllowAllCapabilities, compat.AllowedCapabilities)
	compat.AllowedImages = widenImages(compat.AllowedImages, o.AllowedImages)
	compat.MaxMemoryBytes = raiseCeiling(compat.MaxMemoryBytes, o.MaxMemoryBytes)
	compat.MaxMemorySwapBytes = raiseCeiling(compat.MaxMemorySwapBytes, o.MaxMemorySwapBytes)
	compat.MaxPids = raiseCeiling(compat.MaxPids, o.MaxPids)
	compat.MaxNanoCPUs = raiseCeiling(compat.MaxNanoCPUs, o.MaxNanoCPUs)

	libpod := &cfg.LibpodContainerCreate
	libpod.AllowedCapabilities = o.widenCapabilities(libpod.AllowAllCapabilities, libpod.AllowedCapabilities)
	libpod.AllowedImages = widenImages(libpod.AllowedImages, o.AllowedImages)
	libpod.MaxMemoryBytes = raiseCeiling(libpod.MaxMemoryBytes, o.MaxMemoryBytes)
	libpod.MaxMemorySwapBytes = raiseCeiling(libpod.MaxMemorySwapBytes, o.MaxMemorySwapBytes)
	libpod.MaxPids = raiseCeiling(libpod.MaxPids, o.MaxPids)
	libpod.MaxNanoCPUs = raiseCeiling(libpod.MaxNanoCPUs, o.MaxNanoCPUs)
	return cfg
}

func (o OverLimit) widenCapabilities(allowAll bool, base []string) []string {
	if allowAll || len(o.AllowedCapabilities) == 0 {
		return base
	}
	return slices.Concat(base, o.AllowedCapabilities)
}

func widenImages(base, extra []string) []string {
	if len(base) == 0 || len(extra) == 0 {
		return base
	}
	return slices.Concat(base, extra)
}

func raiseCeiling(base, wider int64) int64 {
	if base <= 0 || wider <= base {
		return base
	}
	return wider
}

// declared lists what o names, in the order the config documents it, for the
// operator's rendering.
func (o OverLimit) declared() []approvals.Limit {
	var limits []approvals.Limit
	if len(o.AllowedCapabilities) > 0 {
		limits = append(limits, approvals.Limit{Key: "allowed_capabilities", Entries: o.AllowedCapabilities})
	}
	if len(o.AllowedImages) > 0 {
		limits = append(limits, approvals.Limit{Key: "allowed_images", Entries: o.AllowedImages})
	}
	for _, ceiling := range []approvals.Limit{
		{Key: "max_memory_bytes", Max: o.MaxMemoryBytes},
		{Key: "max_memory_swap_bytes", Max: o.MaxMemorySwapBytes},
		{Key: "max_pids", Max: o.MaxPids},
		{Key: "max_nano_cpus", Max: o.MaxNanoCPUs},
	} {
		if ceiling.Max > 0 {
			limits = append(limits, ceiling)
		}
	}
	return limits
}

// overLimitPolicy is the second pass of one rule with over_limit.
type overLimitPolicy struct {
	// policy inspects with the profile's limits widened by the rule. It carries
	// no rules of its own.
	policy   runtimePolicy
	declared []approvals.Limit
}

// compileOverLimitPolicies compiles the wider policy of each rule with an
// over_limit block, keyed by rule index. An index two rules share is dropped,
// so a match that can't be attributed to one rule is never widened. It returns
// nil when no rule has the block.
func compileOverLimitPolicies(rules []*CompiledRule, cfg PolicyConfig, mutationEng *mutationEngine) map[int]*overLimitPolicy {
	uses := make(map[int]int, len(rules))
	for _, rule := range rules {
		if rule != nil {
			uses[rule.Index]++
		}
	}
	var policies map[int]*overLimitPolicy
	for _, rule := range rules {
		if rule == nil || rule.OverLimit == nil || uses[rule.Index] != 1 {
			continue
		}
		if policies == nil {
			policies = make(map[int]*overLimitPolicy)
		}
		policies[rule.Index] = &overLimitPolicy{
			policy:   compileRuntimePolicy(nil, rule.OverLimit.Widen(cfg), mutationEng),
			declared: rule.OverLimit.declared(),
		}
	}
	return policies
}
