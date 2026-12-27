package config

import (
	"fmt"
	"strings"
)

// overLimitPaths are the rule paths an over_limit block is supported on. Rule
// paths have no alternation, so each create route needs its own rule.
const (
	overLimitDockerPath = "/containers/create"
	overLimitLibpodPath = "/libpod/containers/create"
)

// overLimitCeilings is the profile's values an over_limit block is checked
// against, from the request_body block that inspects the rule's route.
type overLimitCeilings struct {
	block                string
	images               []string
	allowAllCapabilities bool
	memory               int64
	memorySwap           int64
	pids                 int64
	nanoCPUs             int64
}

// validateOverLimits checks every over_limit block, top level and per client
// profile, against the request_body of the policy the rule belongs to. A
// profile inherits none of the top-level request_body.
func validateOverLimits(cfg *Config) []string {
	var errs []string
	for i, rule := range cfg.Rules {
		if rule.OverLimit != nil {
			errs = append(errs, validateOverLimit(cfg.Approvals.Enabled, fmt.Sprintf("rule %d: over_limit", i+1), "request_body", cfg.RequestBody, rule)...)
		}
	}
	for pi, profile := range cfg.Clients.Profiles {
		for i, rule := range profile.Rules {
			if rule.OverLimit == nil {
				continue
			}
			prefix := fmt.Sprintf("clients.profiles[%d]", pi)
			errs = append(errs, validateOverLimit(cfg.Approvals.Enabled, fmt.Sprintf("%s.rules[%d].over_limit", prefix, i), prefix+".request_body", profile.RequestBody, rule)...)
		}
	}
	return errs
}

func validateOverLimit(approvalsEnabled bool, field, bodyPrefix string, body RequestBodyConfig, rule RuleConfig) []string {
	var errs []string
	if !approvalsEnabled {
		errs = append(errs, field+" requires approvals.enabled: true")
	}
	if rule.Action != "allow" && rule.Action != RuleActionHold {
		errs = append(errs, fmt.Sprintf("%s is only supported on an allow or hold rule, got action %q", field, rule.Action))
	}

	var ceilings overLimitCeilings
	method := strings.TrimSpace(rule.Match.Method)
	switch {
	case strings.EqualFold(method, "POST") && rule.Match.Path == overLimitDockerPath:
		c := body.ContainerCreate
		ceilings = overLimitCeilings{bodyPrefix + ".container_create", c.AllowedImages, c.AllowAllCapabilities, c.MaxMemoryBytes, c.MaxMemorySwapBytes, c.MaxPids, c.MaxNanoCPUs}
	case strings.EqualFold(method, "POST") && rule.Match.Path == overLimitLibpodPath:
		c := body.LibpodContainerCreate
		ceilings = overLimitCeilings{bodyPrefix + ".libpod_container_create", c.AllowedImages, c.AllowAllCapabilities, c.MaxMemoryBytes, c.MaxMemorySwapBytes, c.MaxPids, c.MaxNanoCPUs}
	default:
		return append(errs, fmt.Sprintf("%s is only supported on a rule with match.method: POST and match.path: %s or %s, got %q %q",
			field, overLimitDockerPath, overLimitLibpodPath, rule.Match.Method, rule.Match.Path))
	}

	over := rule.OverLimit
	numbers := []struct {
		key     string
		wider   *int64
		ceiling int64
	}{
		{"max_memory_bytes", over.MaxMemoryBytes, ceilings.memory},
		{"max_memory_swap_bytes", over.MaxMemorySwapBytes, ceilings.memorySwap},
		{"max_pids", over.MaxPids, ceilings.pids},
		{"max_nano_cpus", over.MaxNanoCPUs, ceilings.nanoCPUs},
	}
	empty := len(over.AllowedCapabilities) == 0 && len(over.AllowedImages) == 0
	for _, n := range numbers {
		if n.wider == nil {
			continue
		}
		empty = false
		switch {
		case n.ceiling <= 0:
			errs = append(errs, fmt.Sprintf("%s.%s has nothing to raise: %s.%s sets no ceiling", field, n.key, ceilings.block, n.key))
		case *n.wider <= n.ceiling:
			errs = append(errs, fmt.Sprintf("%s.%s must be above %s.%s (%d), got %d", field, n.key, ceilings.block, n.key, n.ceiling, *n.wider))
		}
	}
	if empty {
		return append(errs, field+" is empty: set allowed_capabilities, allowed_images, max_memory_bytes, max_memory_swap_bytes, max_pids or max_nano_cpus")
	}

	if len(over.AllowedCapabilities) > 0 {
		if ceilings.allowAllCapabilities {
			errs = append(errs, fmt.Sprintf("%s.allowed_capabilities has nothing to add: %s.allow_all_capabilities already allows every capability", field, ceilings.block))
		}
		for i, capability := range over.AllowedCapabilities {
			// The inspector folds case and drops a CAP_ prefix.
			switch strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(capability)), "CAP_") {
			case "":
				errs = append(errs, fmt.Sprintf("%s.allowed_capabilities[%d] must not be blank", field, i))
			case "ALL":
				errs = append(errs, fmt.Sprintf("%s.allowed_capabilities[%d] must not be ALL: over_limit names single capabilities", field, i))
			}
		}
	}
	if len(over.AllowedImages) > 0 {
		if len(ceilings.images) == 0 {
			errs = append(errs, fmt.Sprintf("%s.allowed_images has nothing to add: an empty %s.allowed_images already allows any image", field, ceilings.block))
		}
		errs = append(errs, validateCreateImageAllowlist(field+".allowed_images", over.AllowedImages)...)
	}
	return errs
}
