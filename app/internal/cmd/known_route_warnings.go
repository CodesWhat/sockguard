package cmd

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/proxy"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

type knownAPIRoute struct {
	Method        string `json:"method"`
	Path          string `json:"path"`
	machine       catalogRuleMachine
	alwaysStreams bool
}

var knownRouteParameter = regexp.MustCompile(`\{[^{}]+\}`)

var loadKnownAPIRoutes = sync.OnceValues(func() ([]knownAPIRoute, error) {
	catalog, err := route.Catalog()
	if err != nil {
		return nil, err
	}
	routes := make([]knownAPIRoute, len(catalog))
	for i, entry := range catalog {
		routes[i] = knownAPIRoute{Method: entry.Method, Path: entry.Path}
		route := &routes[i]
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
		// The streaming classifier depends on the route shape, not the
		// identifier. A slash-permissive route is classified only when a
		// one-segment and a slash-bearing sample agree, because one sample
		// covers one of its shapes.
		samples := []string{knownRouteParameter.ReplaceAllString(route.Path, "sockguard-test")}
		if strings.Contains(route.Path, ":.*}") {
			samples = append(samples, knownRouteParameter.ReplaceAllString(route.Path, "sockguard-test/sockguard-test"))
		}
		route.alwaysStreams = true
		for _, sample := range samples {
			if !proxy.IsAlwaysStreamingPath(route.Method, sample) {
				route.alwaysStreams = false
			}
		}
	}
	return routes, nil
})

// corsCatchAllMethod and corsCatchAllPath name moby's CORS preflight row. It
// answers OPTIONS for every path, so counting it would make every OPTIONS or
// method-* rule look like a known route and hide typos.
const (
	corsCatchAllMethod = http.MethodOptions
	corsCatchAllPath   = "/{anyroute:.*}"
)

func classifyKnownAPIRoutes(rule config.RuleConfig, routes []knownAPIRoute) (known, onlyUnholdable bool) {
	target, err := compileCatalogRuleMachine(rule.Match.Path, "allow")
	if err != nil || len(target.program.Inst) > maxCatalogReachabilityInstructions {
		return true, false
	}
	budget := catalogReachabilityBudget{}
	for _, route := range routes {
		if route.Method == corsCatchAllMethod && route.Path == corsCatchAllPath {
			continue
		}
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

// warnIfRulesAdmitDebugOrBuildkitControlRoutes warns, per rule, when a rule
// admits a route the refusal lists do not probe: the literal pprof routes and
// the BuildKit Control methods other than Solve. Refusing them would break
// configs that start today, so this only warns. The rule named is the one that
// wins first-match evaluation, so a deny ahead of the allow silences it. Only a
// deny with no match.query or match.body does: static evaluation skips a
// constrained deny, so the warning stays.
func warnIfRulesAdmitDebugOrBuildkitControlRoutes(cfg *config.Config, logger *slog.Logger) {
	warnings := derivedRouteWarnings()
	warn := func(prefix string, rules []config.RuleConfig) {
		if len(rules) == 0 {
			return
		}
		compiled, err := compileConfiguredRules(rules)
		if err != nil {
			return
		}
		compiled = filter.ProjectHoldToAllow(compiled)
		for _, w := range warnings {
			req := &http.Request{Method: w.method, URL: &url.URL{Path: w.path}}
			action, index, _ := filter.EvaluateStatic(compiled, req)
			if action != filter.ActionAllow || index < 0 || index >= len(rules) {
				continue
			}
			verb := "allows"
			if rules[index].Action == config.RuleActionHold {
				verb = "holds for approval"
			}
			position := fmt.Sprintf("%s[%d]", prefix, index)
			logger.Warn(fmt.Sprintf("%s %s %s %s, which %s; make sure that's intended", position, verb, w.method, w.path, w.exposes),
				"rule", position, "method", w.method, "path", w.path)
		}
	}
	warn("rules", cfg.Rules)
	for i, profile := range cfg.Clients.Profiles {
		warn(fmt.Sprintf("clients.profiles[%d].rules", i), profile.Rules)
	}
}
