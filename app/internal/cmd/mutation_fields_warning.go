package cmd

import (
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

const libpodContainerCreatePath = "/libpod/containers/create"

// warnIfSetContainerFieldsSkipsLibpod warns when an enforce rule forces a
// container setting that no enforce rule forces on the
// libpod_container_create surface, and the rules also allow Podman's native
// create route.
func warnIfSetContainerFieldsSkipsLibpod(cfg *config.Config, logger *slog.Logger) {
	if cfg == nil || logger == nil {
		return
	}
	ids, fields := setContainerFieldsMissingOnLibpod(cfg)
	if len(ids) == 0 || !libpodContainerCreateReachable(cfg) {
		return
	}
	logger.Warn("some set_container_fields settings aren't forced on POST "+libpodContainerCreatePath+", which this config lets through: containers created there keep the client's values, so unless that's intended, add the libpod_container_create surface to those rules, or deny that route in the top-level rules and in every assigned profile and set those profiles' mode to enforce",
		"mutation_rules", strings.Join(ids, ", "),
		"fields", strings.Join(fields, ", "),
	)
}

// setContainerFieldsMissingOnLibpod returns the settings enforce rules force
// elsewhere but not on libpod_container_create, and the rules that force them.
func setContainerFieldsMissingOnLibpod(cfg *config.Config) (ids, fields []string) {
	covered := make(map[string]bool)
	var others []config.MutationRuleConfig
	for _, rule := range cfg.Mutations.Rules {
		if mode, _ := config.ParseRolloutMode(rule.Mode); mode != config.RolloutEnforce || rule.SetContainerFields == nil {
			continue
		}
		if !slices.Contains(rule.Surfaces, "libpod_container_create") {
			others = append(others, rule)
			continue
		}
		for _, name := range setContainerFieldNames(rule.SetContainerFields) {
			covered[name] = true
		}
	}
	for _, rule := range others {
		missing := slices.DeleteFunc(setContainerFieldNames(rule.SetContainerFields), func(name string) bool { return covered[name] })
		if len(missing) == 0 {
			continue
		}
		ids = append(ids, rule.ID)
		fields = append(fields, missing...)
	}
	slices.Sort(fields)
	return ids, slices.Compact(fields)
}

// setContainerFieldNames lists the settings a rule forces, by config key.
func setContainerFieldNames(forced *config.ContainerFieldsMutationConfig) []string {
	var names []string
	for _, field := range []struct {
		name string
		set  bool
	}{
		{"user", forced.User != nil},
		{"network_mode", forced.NetworkMode != nil},
		{"security_opt", forced.SecurityOpt != nil},
		{"restart_policy", forced.RestartPolicy != nil},
		{"log_config", forced.LogConfig != nil},
		{"cgroup_parent", forced.CgroupParent != nil},
	} {
		if field.set {
			names = append(names, field.name)
		}
	}
	return names
}

// libpodContainerCreateReachable reports whether the rules of any reachable
// scope allow the native create route. Top-level rules are skipped when
// clients.default_profile makes them unreachable or no listener admits
// unprofiled clients, and so are profiles no client can select or no listener
// admits. A warn or audit profile forwards what its rules deny.
func libpodContainerCreateReachable(cfg *config.Config) bool {
	allows := func(rules []config.RuleConfig) bool {
		compiled, err := compileConfiguredRules(rules)
		if err != nil {
			return false
		}
		// An approved hold rule request is forwarded like an allowed one.
		configured, compiled := holdProjectedRules(rules, compiled)
		return slices.ContainsFunc(bodySensitiveWriteEndpoints, func(endpoint bodySensitiveWriteEndpoint) bool {
			return endpoint.method == http.MethodPost && endpoint.path == libpodContainerCreatePath &&
				len(allowedCatalogPaths(endpoint.method, endpoint.path, endpoint.identifierShape, endpoint.exclusions, configured, compiled)) > 0
		})
	}
	// Only a wildcard listener admits unprofiled clients. A concrete
	// allowed_profiles list refuses them and every other profile, in every
	// rollout mode.
	wildcard := false
	admitted := map[string]struct{}{}
	for _, listener := range cfg.EffectiveListeners() {
		wildcard = wildcard || listener.Wildcard()
		for _, name := range listener.AllowedProfiles {
			admitted[strings.TrimSpace(name)] = struct{}{}
		}
	}
	if wildcard && strings.TrimSpace(cfg.Clients.DefaultProfile) == "" && allows(cfg.Rules) {
		return true
	}
	assigned := replayAssignedProfiles(cfg.Clients)
	return slices.ContainsFunc(cfg.Clients.Profiles, func(profile config.ClientProfileConfig) bool {
		name := strings.TrimSpace(profile.Name)
		if _, ok := assigned[name]; !ok {
			return false
		}
		if _, ok := admitted[name]; !ok && !wildcard {
			return false
		}
		if mode, _ := config.ParseRolloutMode(profile.Mode); mode != config.RolloutEnforce {
			return true
		}
		return allows(profile.Rules)
	})
}
