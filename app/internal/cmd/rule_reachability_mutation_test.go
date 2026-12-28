package cmd

import (
	"net/http"
	"strings"
	"testing"
	"unicode"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// TestAddReachabilityBoundaryRunes pins the neighbors each boundary rune
// contributes: boundary-1, boundary and boundary+1, minus anything outside the
// Unicode range or inside the surrogate block.
func TestAddReachabilityBoundaryRunes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		boundary rune
		present  []rune
		absent   []rune
	}{
		{
			name:     "just below the surrogate block",
			boundary: 0xD800,
			present:  []rune{0xD7FF},
			absent:   []rune{0xD800, 0xD801},
		},
		{
			name:     "just above the surrogate block",
			boundary: 0xDFFF,
			present:  []rune{0xE000},
			absent:   []rune{0xDFFE, 0xDFFF},
		},
		{
			name:     "lower edge of the rune range",
			boundary: 0,
			present:  []rune{0, 1},
			absent:   []rune{-1},
		},
		{
			name:     "upper edge of the rune range",
			boundary: unicode.MaxRune,
			present:  []rune{unicode.MaxRune - 1, unicode.MaxRune},
			absent:   []rune{unicode.MaxRune + 1},
		},
		{
			name:     "interior boundary keeps all three",
			boundary: 'm',
			present:  []rune{'l', 'm', 'n'},
			absent:   []rune{'k', 'o'},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := map[rune]struct{}{}
			addReachabilityBoundaryRunes(got, tt.boundary)
			for _, r := range tt.present {
				if _, ok := got[r]; !ok {
					t.Errorf("boundary %#x: %#x missing from %v", tt.boundary, r, got)
				}
			}
			for _, r := range tt.absent {
				if _, ok := got[r]; ok {
					t.Errorf("boundary %#x: %#x must not be a candidate", tt.boundary, r)
				}
			}
		})
	}
}

// TestReachabilityCandidateRunesBoundaries drives the same edges through a
// compiled program, so the candidate list is checked end to end: a class that
// ends at a surrogate edge or at the rune limits must offer the in-range
// neighbors and never an out-of-range or surrogate rune.
func TestReachabilityCandidateRunesBoundaries(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		pattern string
		present []rune
		absent  []rune
	}{
		{
			name:    "class ending below the surrogate block",
			pattern: "/**",
			present: []rune{0, 1, unicode.MaxRune - 1, unicode.MaxRune},
			absent:  []rune{-1, unicode.MaxRune + 1, 0xD800, 0xDFFF},
		},
		{
			name:    "literal class edges",
			pattern: "/a",
			present: []rune{'/', '.', '0'},
			absent:  []rune{-1, 0xD800, 0xDFFF},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			machine, err := compileCatalogRuleMachine(tt.pattern, "allow")
			if err != nil {
				t.Fatal(err)
			}
			product := newReachabilityProduct([]catalogRuleMachine{machine})
			state := make([]uint64, product.words)
			var budget catalogReachabilityBudget
			reachabilityAddClosure(machine.program, product.state(state, 0), machine.program.Start, &budget)
			var working reachabilityCandidates
			candidates := reachabilityCandidateRunes(product, state, &working, &budget)
			have := map[rune]bool{}
			for _, r := range candidates {
				have[r] = true
			}
			for _, r := range tt.present {
				if !have[r] {
					t.Errorf("candidate %#x missing from %v", r, candidates)
				}
			}
			for _, r := range tt.absent {
				if have[r] {
					t.Errorf("candidate %#x must not be offered", r)
				}
			}
		})
	}
}

// literalPatternWithInstructions returns a literal rule pattern whose compiled
// program has exactly want instructions.
func literalPatternWithInstructions(t *testing.T, want int) string {
	t.Helper()
	// Each literal character is about one instruction, so step by the
	// difference instead of compiling every length up to want.
	n := 1
	for range 8 {
		pattern := "/z" + strings.Repeat("a", n)
		machine, err := compileCatalogRuleMachine(pattern, "allow")
		if err != nil {
			t.Fatal(err)
		}
		if len(machine.program.Inst) == want {
			return pattern
		}
		n = max(1, n+want-len(machine.program.Inst))
	}
	t.Fatalf("no literal pattern compiles to exactly %d instructions", want)
	return ""
}

// TestFirstAllowedCatalogPathInstructionBudget pins the program-size cap: a
// total exactly equal to maxCatalogReachabilityInstructions is searched, one
// more instruction gives up as indeterminate.
func TestFirstAllowedCatalogPathInstructionBudget(t *testing.T) {
	t.Parallel()
	const catalogPath = "/containers/json"
	catalog, err := compileCatalogMachine(catalogPath, catalogIdentifierSegment)
	if err != nil {
		t.Fatal(err)
	}
	catalogSize := len(catalog.program.Inst)

	t.Run("rules count toward the total", func(t *testing.T) {
		t.Parallel()
		for _, tt := range []struct {
			name  string
			total int
			want  catalogReachability
		}{
			{"exactly the budget", maxCatalogReachabilityInstructions, catalogUnreachable},
			{"one over the budget", maxCatalogReachabilityInstructions + 1, catalogReachabilityIndeterminate},
		} {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()
				rules := []config.RuleConfig{{
					Match:  config.MatchConfig{Method: http.MethodGet, Path: literalPatternWithInstructions(t, tt.total-catalogSize)},
					Action: "allow",
				}}
				_, got := firstAllowedCatalogPath(http.MethodGet, catalogPath, catalogIdentifierSegment, nil, rules)
				if got != tt.want {
					t.Fatalf("result = %v, want %v", got, tt.want)
				}
			})
		}
	})

	t.Run("exclusions count toward the total", func(t *testing.T) {
		t.Parallel()
		for _, tt := range []struct {
			name  string
			total int
			want  catalogReachability
		}{
			{"exactly the budget", maxCatalogReachabilityInstructions, catalogUnreachable},
			{"one over the budget", maxCatalogReachabilityInstructions + 1, catalogReachabilityIndeterminate},
		} {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()
				exclusion := catalogPathExclusion{
					path:            literalPatternWithInstructions(t, tt.total-catalogSize),
					identifierShape: catalogIdentifierSegment,
				}
				_, got := firstAllowedCatalogPath(http.MethodGet, catalogPath, catalogIdentifierSegment, []catalogPathExclusion{exclusion}, nil)
				if got != tt.want {
					t.Fatalf("result = %v, want %v", got, tt.want)
				}
			})
		}
	})
}

// TestCatalogAllowWitnessStepBudget pins the NFA work cap: a search whose
// total cost lands exactly on maxCatalogReachabilitySteps still answers, one
// step more is indeterminate.
func TestCatalogAllowWitnessStepBudget(t *testing.T) {
	t.Parallel()
	catalog, err := compileCatalogMachine("/images/json", catalogIdentifierSegment)
	if err != nil {
		t.Fatal(err)
	}
	rule, err := compileCatalogRuleMachine("/images/**", "allow")
	if err != nil {
		t.Fatal(err)
	}
	machines := []catalogRuleMachine{catalog, rule}

	var cost catalogReachabilityBudget
	witness, result := catalogAllowWitness(machines, &cost)
	if result != catalogReachable || witness != "/images/json" {
		t.Fatalf("unspent search = %q, %v", witness, result)
	}

	tests := []struct {
		name  string
		extra int
		want  catalogReachability
	}{
		{"exactly the budget", 0, catalogReachable},
		{"one step over", 1, catalogReachabilityIndeterminate},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			budget := catalogReachabilityBudget{steps: maxCatalogReachabilitySteps - cost.steps + tt.extra}
			got, result := catalogAllowWitness(machines, &budget)
			if result != tt.want {
				t.Fatalf("result = %v, want %v", result, tt.want)
			}
			if result == catalogReachable && got != "/images/json" {
				t.Fatalf("witness = %q, want /images/json", got)
			}
			if result != catalogReachable && got != "" {
				t.Fatalf("indeterminate search returned witness %q", got)
			}
		})
	}
}

// TestReachabilityWitnessStopsAtStartState pins the reconstruction walk: the
// start state (parent -1) contributes no rune, and every hop after it is
// spelled in order.
func TestReachabilityWitnessStopsAtStartState(t *testing.T) {
	t.Parallel()
	queue := []reachabilityState{
		{parent: -1},
		{parent: 0, step: '/'},
		{parent: 1, step: 'a'},
		{parent: 2, step: 'b'},
	}
	tests := []struct {
		index int
		want  string
	}{
		{0, ""},
		{1, "/"},
		{2, "/a"},
		{3, "/ab"},
	}
	for _, tt := range tests {
		if got := reachabilityWitness(queue, tt.index); got != tt.want {
			t.Errorf("reachabilityWitness(index %d) = %q, want %q", tt.index, got, tt.want)
		}
	}
}
