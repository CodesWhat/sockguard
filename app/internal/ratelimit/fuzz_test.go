package ratelimit

import (
	"strings"
	"testing"
)

// maxReferenceInput bounds the pattern and path the reference matcher sees.
const maxReferenceInput = 128

// referenceGlobMatch is an independent matcher for the sockguard glob dialect
// ("*" within a segment, "**" across segments, "/**" as an optional group). It
// walks the pattern directly instead of going through a compiled regexp, so
// it can disagree with ToRegexString if that ever drifts.
func referenceGlobMatch(pattern, path []rune) bool {
	type key struct{ p, s int }
	memo := map[key]bool{}
	var match func(p, s int) bool
	match = func(p, s int) bool {
		if p == len(pattern) {
			return s == len(path)
		}
		k := key{p, s}
		if v, ok := memo[k]; ok {
			return v
		}
		var res bool
		switch {
		case p+2 < len(pattern) && pattern[p] == '/' && pattern[p+1] == '*' && pattern[p+2] == '*':
			// Optional group: nothing, or "/" followed by anything.
			res = match(p+3, s)
			if !res && s < len(path) && path[s] == '/' {
				for e := s + 1; e <= len(path) && !res; e++ {
					res = match(p+3, e)
				}
			}
		case p+1 < len(pattern) && pattern[p] == '*' && pattern[p+1] == '*':
			for e := s; e <= len(path) && !res; e++ {
				res = match(p+2, e)
			}
		case pattern[p] == '*':
			for e := s; e <= len(path) && !res; e++ {
				if e > s && path[e-1] == '/' {
					break
				}
				res = match(p+1, e)
			}
		default:
			res = s < len(path) && path[s] == pattern[p] && match(p+1, s+1)
		}
		memo[k] = res
		return res
	}
	return match(0, 0)
}

// FuzzCompileEndpointCosts exercises the one place a bad glob would crash the
// process (regexp.MustCompile at startup) and checks the cost lookup against
// an independent glob matcher: a request costs the rule's weight exactly when
// the method is allowed and the path matches, and 1 otherwise.
func FuzzCompileEndpointCosts(f *testing.F) {
	f.Add("/build", "POST", "post", "/build", 5.0)
	f.Add("/images/create", "", "POST", "/images/create", 10.0)
	f.Add("/containers/**", "GET", "GET", "/containers", 3.0)
	f.Add("/containers/*/exec", " post ", "POST", "/containers/abc/exec", 4.0)
	f.Add("/**/json", "", "GET", "/containers/abc/json", 2.0)
	f.Add("[(", "", "GET", "[(", 2.0)
	f.Add("/a?b$", "", "GET", "/a?b$", 2.0)
	f.Add("", "", "GET", "", 2.0)
	f.Add("/x**y", "", "GET", "/x/z/y", 2.0)

	f.Fuzz(func(t *testing.T, pattern, ruleMethod, reqMethod, path string, cost float64) {
		// The reference matcher is memoized but still cubic in the worst case,
		// so keep the inputs small enough for it to stay fast.
		if len(pattern) > maxReferenceInput || len(path) > maxReferenceInput {
			t.Skip("input too large for the reference matcher")
		}
		var methods []string
		if ruleMethod != "" {
			methods = []string{ruleMethod}
		}
		compiled := compileEndpointCosts([]EndpointCost{{PathGlob: pattern, Methods: methods, Cost: cost}})
		if len(compiled) != 1 {
			t.Fatalf("compileEndpointCosts returned %d rules for one input", len(compiled))
		}
		cp := &compiledProfile{endpointCosts: compiled}
		got := cp.costFor(reqMethod, path)

		// ToUpper on both sides mirrors costFor; EqualFold folds more runes.
		methodOK := len(methods) == 0 ||
			strings.ToUpper(strings.TrimSpace(ruleMethod)) == strings.ToUpper(reqMethod) //nolint:staticcheck // SA6005: must match production's ToUpper comparison, not EqualFold
		want := 1.0
		if methodOK && referenceGlobMatch([]rune(pattern), []rune(path)) {
			want = cost
		}
		// cost can be NaN, which never equals itself.
		if got != want && !(got != got && want != want) {
			t.Fatalf("costFor(%q, %q) with rule {%q %v %v} = %v, want %v",
				reqMethod, path, pattern, methods, cost, got, want)
		}
	})
}

// priorityNames is the literal contract for ParsePriority: the only names it
// knows, after lowercasing and trimming, and the tier each one means.
var priorityNames = map[string]Priority{
	"":       PriorityNormal,
	"normal": PriorityNormal,
	"low":    PriorityLow,
	"high":   PriorityHigh,
}

// FuzzParsePriority checks ParsePriority against that literal table: known
// names (any case, any surrounding space) map to the listed tier, every other
// string is rejected with PriorityNormal, and an accepted tier round-trips
// through String.
func FuzzParsePriority(f *testing.F) {
	for _, seed := range []string{"", "low", "normal", "high", " HIGH ", "Low\n", "urgent", "hi gh", "\x00", "LoW", "\tnormal\t", "highest", "lowx"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		want, known := priorityNames[strings.ToLower(strings.TrimSpace(s))]
		got, ok := ParsePriority(s)
		if ok != known {
			t.Fatalf("ParsePriority(%q) ok = %v, want %v", s, ok, known)
		}
		if got != want {
			t.Fatalf("ParsePriority(%q) = %v, want %v", s, got, want)
		}
		if ok {
			back, backOK := ParsePriority(got.String())
			if !backOK || back != got {
				t.Fatalf("ParsePriority(%q) = %v, but String() %q parses to (%v, %v)", s, got, got.String(), back, backOK)
			}
		}
	})
}

// TestParsePriorityKnownNames pins the table the fuzz target checks against.
func TestParsePriorityKnownNames(t *testing.T) {
	for name, want := range map[string]Priority{"": PriorityNormal, "normal": PriorityNormal, "LOW": PriorityLow, " high ": PriorityHigh} {
		if got, ok := ParsePriority(name); !ok || got != want {
			t.Errorf("ParsePriority(%q) = (%v, %v), want (%v, true)", name, got, ok, want)
		}
	}
	for _, name := range []string{"urgent", "hi gh", "lowest"} {
		if got, ok := ParsePriority(name); ok || got != PriorityNormal {
			t.Errorf("ParsePriority(%q) = (%v, %v), want (PriorityNormal, false)", name, got, ok)
		}
	}
}
