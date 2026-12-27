package cmd

import (
	"fmt"
	"sort"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/admin"
	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

// approvalRuleSuggester returns the admin endpoint's rule suggester for cfg,
// which is published as policy generation version. A reload publishes the new
// proxy chain before the new admin chain, so an ask made under the new policy
// can be approved through the old admin handler. An entry from another
// generation gets no suggestion, because cfg may lack its hold constraints.
// The approval itself is unaffected. A zero version means unknown and skips
// the check.
func approvalRuleSuggester(cfg *config.Config, version int64) admin.RuleSuggester {
	return func(e approvals.Entry) admin.RuleSuggestion {
		if version != 0 && e.Info.PolicyVersion != version {
			return admin.RuleSuggestion{Reason: "no safe suggestion: the policy changed since this request was held; run `sockguard policy suggest` against the current config"}
		}
		return suggestApprovedRule(cfg, e)
	}
}

// suggestApprovedRule turns one approved ask into an allow rule in the policy
// suggest format. Only the request method, its normalized path (through
// generalizeSuggestPath) and the hold rule's own query and body constraints
// reach the snippet. Nothing else of the tenant's request does.
func suggestApprovedRule(cfg *config.Config, e approvals.Entry) admin.RuleSuggestion {
	// An allow rule runs the same limits again, so it can't stand in for one.
	if e.Info.OverLimit {
		return admin.RuleSuggestion{Reason: "no rule suggestion for a request over a limit: raise the limit in request_body.container_create (libpod_container_create for a Podman create) instead"}
	}
	rules := approvalProfileRules(cfg, e.Profile)
	n := e.Info.Rule
	if n < 1 || n > len(rules) || rules[n-1].Action != config.RuleActionHold {
		return admin.RuleSuggestion{Reason: "no safe suggestion: the hold rule is not in the running configuration"}
	}
	hold := rules[n-1]

	method := strings.ToUpper(e.Info.Method)
	if !safeSuggestMethod(method) {
		return admin.RuleSuggestion{Reason: "no safe suggestion: the request method is not one a rule can name safely"}
	}
	path, ok := generalizeSuggestPath(e.Info.Path)
	if !ok {
		return admin.RuleSuggestion{Reason: "no safe suggestion: the request path can't be turned into a rule without risking a broader match"}
	}

	rule := config.RuleConfig{
		Match: config.MatchConfig{
			Method: method,
			Path:   path,
			Query:  hold.Match.Query,
			Body:   hold.Match.Body,
		},
		Action: string(filter.ActionAllow),
		Reason: "suggested from an approved hold",
	}
	// The real compiler is the gate: nothing is returned that it rejects.
	if _, err := compileConfiguredRules([]config.RuleConfig{rule}); err != nil {
		return admin.RuleSuggestion{Reason: fmt.Sprintf("no safe suggestion: the rule failed validation: %v", err)}
	}

	var b strings.Builder
	b.WriteString("# SUGGESTION ONLY. --remember changes no policy. The approval is used once, by the held request if it is still waiting or else by the next identical retry within approvals.grant_ttl. Later identical requests are held again.\n")
	b.WriteString("# Review it, then copy it into your config and reload.\n")
	if e.Profile == filter.HoldAnonymousProfile {
		b.WriteString("# Profile: none. This belongs in the root rules list.\n")
	} else {
		if label := suggestProfileLabel(e.Profile); label == "(unprintable)" {
			b.WriteString("# Profile: profile name is not printable; see the approval with `sockguard approvals show`.\n")
		} else {
			fmt.Fprintf(&b, "# Profile: %s. This belongs under that profile's rules, not the root rules list.\n", label)
		}
	}
	fmt.Fprintf(&b, "# Place it above rule %d. Rules match first to last, so below that hold rule it never runs.\n", n)
	fmt.Fprintf(&b, "# Rule %d holds %s on %q.\n", n, holdMethodsLabel(hold.Match.Method), hold.Match.Path)
	if holdIsAsBroad(hold, method, path) {
		fmt.Fprintf(&b, "# WARNING: this is as broad as rule %d. It removes the approval requirement for everything rule %d holds.\n", n, n)
	}
	if strings.Contains(path, "*") {
		b.WriteString("# WARNING: a path segment was generalized to *. This allows the method on every resource that matches, not only the one you approved (for example every container).\n")
	}
	if hold.OverLimit != nil {
		fmt.Fprintf(&b, "# WARNING: rule %d has over_limit and this allow rule does not. Above it, a create past a limit is refused instead of asked about.\n", n)
	}
	fmt.Fprintf(&b, "# Placing it above rule %d can also shadow later deny or hold rules for requests it matches.\n", n)
	b.WriteString("rules:\n")
	b.WriteString("  - match:\n")
	fmt.Fprintf(&b, "      method: %q\n", method)
	fmt.Fprintf(&b, "      path: %q\n", path)
	writeSuggestConstraints(&b, "query", hold.Match.Query)
	writeSuggestConstraints(&b, "body", hold.Match.Body)
	b.WriteString("    action: allow\n")
	fmt.Fprintf(&b, "    reason: %q\n", rule.Reason)
	return admin.RuleSuggestion{Snippet: b.String(), Path: path}
}

// approvalProfileRules returns the rules list a hold rule number counts in:
// the profile's own list, or the root list for a request with no profile.
func approvalProfileRules(cfg *config.Config, profile string) []config.RuleConfig {
	if profile == filter.HoldAnonymousProfile {
		return cfg.Rules
	}
	for _, p := range cfg.Clients.Profiles {
		if p.Name == profile {
			return p.Rules
		}
	}
	return nil
}

// holdMethodsLabel prints the methods of a hold rule for a comment line.
func holdMethodsLabel(methods string) string {
	return fmt.Sprintf("%q", strings.Join(splitMethods(methods), ","))
}

// holdIsAsBroad reports whether the suggestion matches what the hold rule
// matches: the same single method and the same path pattern. Query and body
// constraints are copied from the hold rule, so they never differ.
func holdIsAsBroad(hold config.RuleConfig, method, path string) bool {
	methods := splitMethods(hold.Match.Method)
	return len(methods) == 1 && strings.EqualFold(methods[0], method) && hold.Match.Path == path
}

func writeSuggestConstraints(b *strings.Builder, name string, m map[string][]string) {
	if len(m) == 0 {
		return
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Fprintf(b, "      %s:\n", name)
	for _, k := range keys {
		vals := make([]string, len(m[k]))
		for i, v := range m[k] {
			vals[i] = fmt.Sprintf("%q", v)
		}
		fmt.Fprintf(b, "        %q: [%s]\n", k, strings.Join(vals, ", "))
	}
}
