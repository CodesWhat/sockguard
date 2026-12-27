package config

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"

	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/logopt"
)

const (
	maxMutationFieldBytes        = 4096
	maxMutationSecurityOpts      = 32
	maxMutationLogConfigOptions  = 32
	mutationRestartPolicyOnError = "on-failure"
)

// mutationFieldClaim is one set_container_fields rule's (surface, field)
// claim, checked by validateMutationFieldOverlaps.
type mutationFieldClaim struct {
	prefix  string
	surface string
	field   string
}

// validateMutationSetContainerFields validates one rule's set_container_fields
// block and returns the fields it claims on each surface. holds is whether any
// rule can hold a request for approval.
func validateMutationSetContainerFields(prefix string, rule MutationRuleConfig, holds bool) ([]string, []mutationFieldClaim) {
	var errs []string
	block := prefix + ".set_container_fields"
	libpod := false
	for _, surface := range rule.Surfaces {
		switch surface {
		case "container_create":
		case "libpod_container_create":
			libpod = true
		default:
			errs = append(errs, fmt.Sprintf("%s is not valid on surface %q: it applies to container_create and libpod_container_create only", block, surface))
		}
	}

	set := rule.SetContainerFields
	mode, _ := ParseRolloutMode(rule.Mode)
	enforced := mode == RolloutEnforce
	var fields []string

	if set.User != nil {
		fields = append(fields, "user")
		validateMutationFieldName(block+".user", *set.User, &errs)
	}
	if set.NetworkMode != nil {
		fields = append(fields, "network_mode")
		validateMutationFieldName(block+".network_mode", *set.NetworkMode, &errs)
	}
	if set.SecurityOpt != nil {
		fields = append(fields, "security_opt")
		if len(set.SecurityOpt) > maxMutationSecurityOpts {
			errs = append(errs, fmt.Sprintf("%s.security_opt must contain at most %d entries, got %d", block, maxMutationSecurityOpts, len(set.SecurityOpt)))
		} else {
			for i, option := range set.SecurityOpt {
				validateMutationFieldString(fmt.Sprintf("%s.security_opt[%d]", block, i), option, true, &errs)
			}
		}
	}
	if policy := set.RestartPolicy; policy != nil {
		fields = append(fields, "restart_policy")
		switch policy.Name {
		case "no", "always", "unless-stopped", mutationRestartPolicyOnError:
		default:
			errs = append(errs, enumValueError(block+".restart_policy.name", policy.Name, "no", "always", "unless-stopped", mutationRestartPolicyOnError))
		}
		if policy.MaximumRetryCount < 0 {
			errs = append(errs, block+".restart_policy.maximum_retry_count must not be negative")
		} else if policy.MaximumRetryCount > 0 && policy.Name != mutationRestartPolicyOnError {
			errs = append(errs, block+".restart_policy.maximum_retry_count applies to on-failure only")
		}
	}
	if logConfig := set.LogConfig; logConfig != nil {
		fields = append(fields, "log_config")
		validateMutationFieldString(block+".log_config.type", logConfig.Type, true, &errs)
		if len(logConfig.Config) > maxMutationLogConfigOptions {
			errs = append(errs, fmt.Sprintf("%s.log_config.config must contain at most %d entries, got %d", block, maxMutationLogConfigOptions, len(logConfig.Config)))
		} else {
			for _, name := range slices.Sorted(maps.Keys(logConfig.Config)) {
				validateMutationFieldString(block+".log_config.config option name", name, true, &errs)
				validateMutationFieldString(fmt.Sprintf("%s.log_config.config[%q]", block, name), logConfig.Config[name], false, &errs)
				// The approval page refuses an address it can't show, so a rule that
				// applies one would refuse every held create. The value is not
				// repeated.
				if _, ok := logopt.ShownAddress(name, logConfig.Config[name]); !ok && holds && enforced {
					errs = append(errs, fmt.Sprintf("%s.log_config.config[%q] is an address that can't be shown to an approver without a credential", block, logopt.OptionName(name)))
				}
			}
		}
	}
	if set.CgroupParent != nil {
		fields = append(fields, "cgroup_parent")
		parent := *set.CgroupParent
		validateMutationFieldString(block+".cgroup_parent", parent, true, &errs)
		if slices.Contains(strings.Split(parent, "/"), "..") {
			errs = append(errs, block+".cgroup_parent must not contain a '..' component")
		}
	}

	if libpod {
		errs = append(errs, validateMutationLibpodFields(block, set)...)
	}

	if len(fields) == 0 {
		errs = append(errs, containsAtLeastOneError(block, "field"))
	}

	claims := make([]mutationFieldClaim, 0, len(fields)*len(rule.Surfaces))
	for _, field := range fields {
		for _, surface := range rule.Surfaces {
			claims = append(claims, mutationFieldClaim{prefix: prefix, surface: surface, field: field})
		}
	}
	return errs, claims
}

// validateMutationLibpodFields refuses, at load, a value a libpod create can't
// express.
func validateMutationLibpodFields(block string, set *ContainerFieldsMutationConfig) []string {
	var errs []string
	check := func(field string, err error) {
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s cannot be applied to libpod_container_create: %s", field, err))
		}
	}
	if set.NetworkMode != nil {
		check(fmt.Sprintf("%s.network_mode %q", block, *set.NetworkMode), filter.CheckLibpodNetworkMode(*set.NetworkMode))
	}
	if len(set.SecurityOpt) <= maxMutationSecurityOpts {
		for i, option := range set.SecurityOpt {
			check(fmt.Sprintf("%s.security_opt[%d] %q", block, i, option), filter.CheckLibpodSecurityOpt(option))
		}
	}
	if logConfig := set.LogConfig; logConfig != nil && len(logConfig.Config) <= maxMutationLogConfigOptions {
		// The error names no value: a log option can hold a credential.
		check(block+".log_config", filter.CheckLibpodLogConfig(filter.LogConfigMutationOptions{Type: logConfig.Type, Config: logConfig.Config}))
	}
	return errs
}

// validateMutationFieldName checks a user or network name, which the daemon
// can't use with whitespace in it.
func validateMutationFieldName(field, value string, errs *[]string) {
	validateMutationFieldString(field, value, true, errs)
	if strings.ContainsFunc(value, unicode.IsSpace) {
		*errs = append(*errs, field+" must not contain whitespace")
	}
}

func validateMutationFieldString(field, value string, required bool, errs *[]string) {
	if required && strings.TrimSpace(value) == "" {
		*errs = append(*errs, requiredFieldError(field))
		return
	}
	if len(value) > maxMutationFieldBytes {
		*errs = append(*errs, fmt.Sprintf("%s exceeds %d bytes", field, maxMutationFieldBytes))
	}
	if containsControlOrNUL(value) {
		*errs = append(*errs, field+" must not contain control characters or NUL")
	}
}

// validateMutationFieldOverlaps rejects two rules that set the same field on
// the same surface, so the result never depends on rule order.
func validateMutationFieldOverlaps(claims []mutationFieldClaim) []string {
	var errs []string
	seen := make(map[string]string, len(claims))
	for _, claim := range claims {
		id := claim.surface + "\x00" + claim.field
		firstPrefix, ok := seen[id]
		if !ok {
			seen[id] = claim.prefix
			continue
		}
		if firstPrefix == claim.prefix {
			// A duplicate surface in one rule is reported on its own.
			continue
		}
		errs = append(errs, fmt.Sprintf(
			"%s.set_container_fields.%s overlaps %s on surface %q: two mutation rules must not set the same field on the same surface",
			claim.prefix, claim.field, firstPrefix, claim.surface,
		))
	}
	return errs
}
