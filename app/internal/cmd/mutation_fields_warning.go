package cmd

import (
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

const libpodContainerCreatePath = "/libpod/containers/create"

// warnIfSetContainerFieldsSkipsLibpod warns when an enforce rule forces
// container settings without the libpod_container_create surface and the rules
// also allow Podman's native create route.
func warnIfSetContainerFieldsSkipsLibpod(cfg *config.Config, logger *slog.Logger) {
	if cfg == nil || logger == nil {
		return
	}
	ids := enforcedSetContainerFieldsRules(cfg)
	if len(ids) == 0 || !libpodContainerCreateReachable(cfg) {
		return
	}
	logger.Warn("set_container_fields rules without the libpod_container_create surface don't apply to POST "+libpodContainerCreatePath+", which this config lets through: containers created there keep the client's settings, so unless that's intended, add the surface to those rules, or deny that route in the top-level rules and in every assigned profile and set those profiles' mode to enforce",
		"mutation_rules", strings.Join(ids, ", "),
	)
}

func enforcedSetContainerFieldsRules(cfg *config.Config) []string {
	var ids []string
	for _, rule := range cfg.Mutations.Rules {
		if mode, _ := config.ParseRolloutMode(rule.Mode); mode == config.RolloutEnforce && rule.SetContainerFields != nil && !slices.Contains(rule.Surfaces, "libpod_container_create") {
			ids = append(ids, rule.ID)
		}
	}
	return ids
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
