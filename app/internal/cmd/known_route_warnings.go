package cmd

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/proxy"
)

//go:embed known_api_routes.json
var knownAPIRoutesJSON []byte

type knownAPIRoute struct {
	Method        string `json:"method"`
	Path          string `json:"path"`
	machine       catalogRuleMachine
	alwaysStreams bool
}

var knownRouteParameter = regexp.MustCompile(`\{[^{}]+\}`)

var loadKnownAPIRoutes = sync.OnceValues(func() ([]knownAPIRoute, error) {
	var catalog struct {
		Routes []knownAPIRoute `json:"routes"`
	}
	if err := json.Unmarshal(knownAPIRoutesJSON, &catalog); err != nil {
		return nil, err
	}
	for i := range catalog.Routes {
		route := &catalog.Routes[i]
		var expression strings.Builder
		position := 0
		for _, bounds := range knownRouteParameter.FindAllStringIndex(route.Path, -1) {
			expression.WriteString(regexp.QuoteMeta(route.Path[position:bounds[0]]))
			parameter := route.Path[bounds[0]:bounds[1]]
			if strings.Contains(parameter, ":.*") {
				expression.WriteString(`(?s:.*)`)
			} else {
				expression.WriteString(`[^/]+`)
			}
			position = bounds[1]
		}
		expression.WriteString(regexp.QuoteMeta(route.Path[position:]))
		program, err := compileReachabilityProgram(expression.String())
		if err != nil {
			return nil, fmt.Errorf("route %s: %w", route.Path, err)
		}
		route.machine = catalogRuleMachine{program: program}
		// For single-segment parameters the streaming classifier depends on
		// the route shape, not the identifier. Leave slash-permissive routes
		// unclassified because a sample would only cover one of their shapes.
		if !strings.Contains(route.Path, ":.*}") {
			sample := knownRouteParameter.ReplaceAllString(route.Path, "sockguard-test")
			route.alwaysStreams = proxy.IsAlwaysStreamingPath(route.Method, sample)
		}
	}
	return catalog.Routes, nil
})

func classifyKnownAPIRoutes(rule config.RuleConfig, routes []knownAPIRoute) (known, onlyUnholdable bool) {
	target, err := compileCatalogRuleMachine(rule.Match.Path, "allow")
	if err != nil || len(target.program.Inst) > maxCatalogReachabilityInstructions {
		return true, false
	}
	budget := catalogReachabilityBudget{}
	for _, route := range routes {
		if !configuredRuleMatchesMethod(rule.Match.Method, route.Method) {
			continue
		}
		_, result := catalogAllowWitness([]catalogRuleMachine{route.machine, target}, &budget)
		if result == catalogUnreachable {
			continue
		}
		// An uncertain intersection can affect either diagnostic, so skip both.
		if result != catalogReachable || rule.Action != config.RuleActionHold || !route.alwaysStreams {
			return true, false
		}
		known = true
	}
	return known, known
}

func warnIfRulesMatchNoKnownRoute(cfg *config.Config, logger *slog.Logger) {
	routes, err := loadKnownAPIRoutes()
	if err != nil {
		logger.Warn("known API route diagnostics unavailable", "error", err)
		return
	}
	warn := func(prefix string, rules []config.RuleConfig) {
		for i, rule := range rules {
			known, onlyUnholdable := classifyKnownAPIRoutes(rule, routes)
			if known && !onlyUnholdable {
				continue
			}
			position := fmt.Sprintf("%s[%d]", prefix, i)
			if onlyUnholdable {
				logger.Warn("hold rule matches only streaming or upgrade routes in the known API catalog", "rule", position, "method", rule.Match.Method, "path", rule.Match.Path)
			} else {
				logger.Warn("rule matches no known Docker or Podman API route", "rule", position, "method", rule.Match.Method, "path", rule.Match.Path, "action", rule.Action)
			}
		}
	}
	warn("rules", cfg.Rules)
	for i, profile := range cfg.Clients.Profiles {
		warn(fmt.Sprintf("clients.profiles[%d].rules", i), profile.Rules)
	}
}

// libpodHealthcheckEndpoint is the one catalog route whose method is a read and
// whose effect is a command execution: Podman runs the container's own
// preconfigured healthcheck command inside the container. It is a warning, not
// a refusal, because the command is not caller-chosen and a broad
// GET /libpod/containers/** rule is a common, working config.
var libpodHealthcheckEndpoint = bodySensitiveWriteEndpoint{
	method:          http.MethodGet,
	path:            "/libpod/containers/sockguard-test/healthcheck",
	identifierShape: catalogIdentifierPath,
}

var libpodHealthcheckWarnOnce sync.Once

// warnIfLibpodHealthcheckReachable logs once per process when the top-level
// rules or a client profile allow GET /libpod/containers/{name}/healthcheck.
func warnIfLibpodHealthcheckReachable(cfg *config.Config, rules []*filter.CompiledRule, clientProfiles map[string]filter.Policy, logger *slog.Logger) {
	warnLibpodHealthcheckOnce(cfg, rules, clientProfiles, logger, &libpodHealthcheckWarnOnce)
}

func warnLibpodHealthcheckOnce(cfg *config.Config, rules []*filter.CompiledRule, clientProfiles map[string]filter.Policy, logger *slog.Logger, once *sync.Once) {
	reach := func(configured []config.RuleConfig, compiled []*filter.CompiledRule) []string {
		configured, compiled = holdProjectedRules(configured, compiled)
		e := libpodHealthcheckEndpoint
		return allowedCatalogPaths(e.method, e.path, e.identifierShape, e.exclusions, configured, compiled)
	}
	var exposed []string
	for _, path := range reach(cfg.Rules, rules) {
		exposed = append(exposed, "GET "+path)
	}
	configuredByName := make(map[string][]config.RuleConfig, len(cfg.Clients.Profiles))
	for _, profile := range cfg.Clients.Profiles {
		configuredByName[profile.Name] = profile.Rules
	}
	names := make([]string, 0, len(clientProfiles))
	for name := range clientProfiles {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, path := range reach(configuredByName[name], clientProfiles[name].Rules) {
			exposed = append(exposed, name+": GET "+path)
		}
	}
	if len(exposed) == 0 {
		return
	}
	once.Do(func() {
		logger.Warn("rules allow GET /libpod/containers/{name}/healthcheck, which runs the container's healthcheck command inside the container even though the method is a read; add a deny rule ahead of the allow if the client only needs to read",
			"exposed_endpoints", exposed,
		)
	})
}
