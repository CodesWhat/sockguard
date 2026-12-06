package cmd

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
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
