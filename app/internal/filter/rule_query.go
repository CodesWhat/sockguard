package filter

import (
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// queryConstraint is one compiled `match.query` entry: the key has to be
// present and every occurrence of it (under any letter case) has to match one
// of patterns.
type queryConstraint struct {
	key      string
	patterns []string
}

// ValidateQueryConstraints reports why a rule's query constraint map cannot be
// compiled, or nil. The config validator and CompileRule share it so an
// authoring mistake is refused with the same wording wherever it is caught.
// The returned error names the offending key; callers prefix their own field
// path.
func ValidateQueryConstraints(query map[string][]string) error {
	seen := make(map[string]string, len(query))
	for key, patterns := range query {
		folded := strings.ToLower(key)
		if other, dup := seen[folded]; dup {
			a, b := other, key
			if a > b {
				a, b = b, a
			}
			return fmt.Errorf("query keys %q and %q differ only in letter case, which is ambiguous", a, b)
		}
		seen[folded] = key
		if key == "" {
			return fmt.Errorf("query key must not be empty")
		}
		if hasControlChar(key) {
			return fmt.Errorf("query key %q must not contain control characters", key)
		}
		if len(patterns) == 0 {
			return fmt.Errorf("query %q needs at least one pattern", key)
		}
		for _, pattern := range patterns {
			if hasControlChar(pattern) {
				return fmt.Errorf("query %q pattern %q must not contain control characters", key, pattern)
			}
		}
	}
	return nil
}

// ValidateQueryKeys reports why a rule's query_keys list cannot be compiled
// next to its query constraints, or nil. Like ValidateQueryConstraints it is
// shared by the config validator and CompileRule. Whether the rule's action may
// carry the list is the caller's check.
func ValidateQueryKeys(keys []string, query map[string][]string) error {
	queryKeys := slices.Sorted(maps.Keys(query))
	for i, key := range keys {
		if key == "" {
			return fmt.Errorf("query_keys name must not be empty")
		}
		if hasControlChar(key) {
			return fmt.Errorf("query_keys name %q must not contain control characters", key)
		}
		if strings.Contains(key, "*") {
			return fmt.Errorf("query_keys name %q contains \"*\": names are literal, wildcards are not supported", key)
		}
		for _, other := range keys[:i] {
			if other == key {
				return fmt.Errorf("query_keys name %q is listed twice", key)
			}
			if strings.EqualFold(other, key) {
				return fmt.Errorf("query_keys names %q and %q differ only in letter case, which is ambiguous", other, key)
			}
		}
		for _, queryKey := range queryKeys {
			if queryKey != key && strings.EqualFold(queryKey, key) {
				return fmt.Errorf("query_keys name %q and query key %q differ only in letter case, which is ambiguous", key, queryKey)
			}
		}
	}
	return nil
}

// compileAllowedKeys is every parameter name a closed rule lets a request
// carry: its query_keys and the keys of its query constraints.
func compileAllowedKeys(keys []string, query map[string][]string) map[string]struct{} {
	allowed := make(map[string]struct{}, len(keys)+len(query))
	for _, key := range keys {
		allowed[key] = struct{}{}
	}
	for key := range query {
		allowed[key] = struct{}{}
	}
	return allowed
}

// unlistedKeys returns, sorted, the parameter names in values that a closed
// rule does not allow.
func (cr *CompiledRule) unlistedKeys(values url.Values) []string {
	var unlisted []string
	for name := range values {
		if _, ok := cr.allowedKeys[name]; !ok {
			unlisted = append(unlisted, name)
		}
	}
	slices.Sort(unlisted)
	return unlisted
}

// QueryKeyRejection names a rule whose query_keys kept it from matching a
// request.
type QueryKeyRejection struct {
	// Index is the rule's position in the configured list.
	Index int
	// Keys are the request's parameter names the rule does not list, sorted.
	Keys []string
	// ParseError is set when the query string did not parse, so no name in it
	// could be checked.
	ParseError bool
}

// QueryKeyRejections explains, for `sockguard match`, which rules ahead of
// decided (the index of the rule that decided the request, or -1 for none)
// cover the request's method and path but were passed over because of
// query_keys. It reads both path views of an encoded libpod image-SCP route.
func QueryKeyRejections(rules []*CompiledRule, r *http.Request, decided int) []QueryKeyRejection {
	paths := []string{NormalizePath(r.URL.Path)}
	if routePath, encodedScp := normalizedLibpodImageScpRoutePath(r); encodedScp {
		paths = append(paths, routePath)
	}
	method := upperHTTPMethodASCII(r.Method)
	bit := httpMethodBit(method)
	q := &requestQuery{raw: r.URL.RawQuery}
	var rejections []QueryKeyRejection
	for _, rule := range rules {
		if decided >= 0 && rule.Index >= decided {
			break
		}
		if !rule.closedQuery || !slices.ContainsFunc(paths, func(p string) bool {
			return rule.matchesNormalizedUpperWithBit(method, bit, p)
		}) {
			continue
		}
		q.parse()
		if q.err != nil {
			rejections = append(rejections, QueryKeyRejection{Index: rule.Index, ParseError: true})
			continue
		}
		if unlisted := rule.unlistedKeys(q.values); len(unlisted) > 0 {
			rejections = append(rejections, QueryKeyRejection{Index: rule.Index, Keys: unlisted})
		}
	}
	return rejections
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func compileQueryConstraints(query map[string][]string) ([]queryConstraint, error) {
	if len(query) == 0 {
		return nil, nil
	}
	if err := ValidateQueryConstraints(query); err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(query))
	for key := range query {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	compiled := make([]queryConstraint, 0, len(keys))
	for _, key := range keys {
		compiled = append(compiled, queryConstraint{key: key, patterns: slices.Clone(query[key])})
	}
	return compiled, nil
}

// matchesValues reports whether the request's parameters satisfy the
// constraint. Occurrences are every parameter whose name equals the key under
// case-insensitive comparison, because Podman reads some names that way.
//
// An allow rule narrows, so every occurrence has to match at least one pattern
// and at least one occurrence has to be spelled exactly like the key (Docker
// reads names case-sensitively and would see a lone "Signal=USR1" as no signal
// at all). A repeated or differently cased key cannot smuggle a second value
// past it.
//
// A deny rule widens, so it fails closed the other way: it matches when any
// occurrence, under any letter case, matches a pattern.
func (c queryConstraint) matchesValues(values url.Values, action Action) bool {
	exact := false
	for name, vals := range values {
		if !strings.EqualFold(name, c.key) {
			continue
		}
		if name == c.key {
			exact = true
		}
		for _, value := range vals {
			if c.matchesValue(value) {
				if action == ActionDeny {
					return true
				}
			} else if action != ActionDeny {
				return false
			}
		}
	}
	return action != ActionDeny && exact
}

// occurrences counts the request parameters whose name equals the key under
// case-insensitive comparison, the same set matchesValues weighs.
func (c queryConstraint) occurrences(values url.Values) int {
	n := 0
	for name, vals := range values {
		if strings.EqualFold(name, c.key) {
			n += len(vals)
		}
	}
	return n
}

// matchesValue treats "*" as a run of any characters, empty included, and
// nothing else as special. Unlike a path glob it has no notion of "/", so
// matchGlobSegment's byte-wise walker is exactly the dialect.
func (c queryConstraint) matchesValue(value string) bool {
	for _, pattern := range c.patterns {
		if matchGlobSegment(pattern, value) {
			return true
		}
	}
	return false
}

// HasQuery reports whether the rule carries query constraints, query_keys
// included.
func (cr *CompiledRule) HasQuery() bool {
	return len(cr.query) > 0 || cr.closedQuery
}

// requestQuery lazily parses a request's raw query once for the whole rule
// walk. static switches rule evaluation into the over-approximating mode the
// startup analyses use (see EvaluateStatic).
type requestQuery struct {
	raw    string
	values url.Values
	err    error
	parsed bool
	static bool
}

func (q *requestQuery) parse() {
	if q.parsed {
		return
	}
	q.parsed = true
	q.values, q.err = url.ParseQuery(q.raw)
}

// matchesQuery reports whether the rule's query constraints hold. A rule
// without constraints always passes. A rule with query_keys also fails on any
// parameter name outside them and its query keys.
//
// A query url.ParseQuery rejects (bad percent-encoding, a ";" separator) is
// not trusted either way, so it fails closed: an allow rule does not match and
// a deny rule does.
//
// In static mode (no real request, only a path probe) the rule cannot be
// evaluated, so it is read pessimistically for exposure: an allow rule counts
// as matching because some query could satisfy it, and a deny rule does not
// because some query could dodge it.
func (cr *CompiledRule) matchesQuery(q *requestQuery) bool {
	if !cr.HasQuery() {
		return true
	}
	if q.static {
		return cr.Action == ActionAllow
	}
	q.parse()
	if q.err != nil {
		return cr.Action == ActionDeny
	}
	if cr.closedQuery {
		for name := range q.values {
			if _, ok := cr.allowedKeys[name]; !ok {
				return false
			}
		}
	}
	for _, c := range cr.query {
		if !c.matchesValues(q.values, cr.Action) {
			return false
		}
	}
	return true
}

// EvaluateStatic evaluates rules the way the startup exposure analyses need:
// query (query_keys included) and body constraints are ignored in the direction
// that over-reports. A
// constrained allow rule matches on method and path alone, and a constrained
// deny rule is skipped, so a conditional allow is never reported as unreachable
// and a conditional deny never shadows an allow.
func EvaluateStatic(rules []*CompiledRule, r *http.Request) (Action, int, string) {
	routePath, encodedScp := normalizedLibpodImageScpRoutePath(r)
	q := &requestQuery{static: true}
	b := &requestBody{static: true}
	action, index, reason, _ := evaluateRequestPolicyQuery(rules, r, q, b, NormalizePath(r.URL.Path), routePath, encodedScp)
	return action, index, reason
}

// FormatQueryKeys renders a rule's query_keys for rule listings, e.g.
// `[all,limit]`. It is "[]" for an empty list and "" when the list is unset.
func FormatQueryKeys(keys []string) string {
	if keys == nil {
		return ""
	}
	return "[" + strings.Join(keys, ",") + "]"
}

// FormatQuery renders the constraints in a stable, human-readable form for
// rule listings, e.g. `signal=USR1|SIGUSR1`. Empty when there are none.
func FormatQuery(query map[string][]string) string {
	if len(query) == 0 {
		return ""
	}
	keys := make([]string, 0, len(query))
	for key := range query {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+"="+strings.Join(query[key], "|"))
	}
	return strings.Join(parts, "&")
}
