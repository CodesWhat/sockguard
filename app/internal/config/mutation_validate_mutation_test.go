package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestMutationImageMatchesOverlapTable(t *testing.T) {
	t.Parallel()
	e := func(match, from string) mutationImageOverlapEntry {
		return mutationImageOverlapEntry{match: match, from: from}
	}
	tests := []struct {
		name string
		a, b mutationImageOverlapEntry
		want bool
	}{
		{"exact equal", e("exact", "app:1"), e("exact", "app:1"), true},
		{"exact differ by one char", e("exact", "app:1"), e("exact", "app:2"), false},
		{"exact is prefix of other exact", e("exact", "app"), e("exact", "app:1"), false},
		{"exact under prefix", e("exact", "reg.io/team/app"), e("prefix", "reg.io/team/"), true},
		{"exact equals prefix text", e("exact", "reg.io/"), e("prefix", "reg.io/"), true},
		{"exact shorter than prefix", e("exact", "reg.io"), e("prefix", "reg.io/"), false},
		{"exact outside prefix", e("exact", "other.io/app"), e("prefix", "reg.io/"), false},
		{"prefix over exact", e("prefix", "reg.io/team/"), e("exact", "reg.io/team/app"), true},
		{"prefix over exact shorter", e("prefix", "reg.io/team/"), e("exact", "reg.io/team"), false},
		{"prefix over exact outside", e("prefix", "reg.io/"), e("exact", "other.io/app"), false},
		{"prefix a covers prefix b", e("prefix", "reg.io/"), e("prefix", "reg.io/team/"), true},
		{"prefix b covers prefix a", e("prefix", "reg.io/team/"), e("prefix", "reg.io/"), true},
		{"prefix equal", e("prefix", "reg.io/"), e("prefix", "reg.io/"), true},
		{"prefix disjoint", e("prefix", "a.io/"), e("prefix", "b.io/"), false},
		{"unknown a", e("regex", "x"), e("exact", "x"), false},
		{"unknown b", e("exact", "x"), e("regex", "x"), false},
		{"both unknown", e("", "x"), e("", "x"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := mutationImageMatchesOverlap(tt.a, tt.b); got != tt.want {
				t.Fatalf("mutationImageMatchesOverlap(%+v, %+v) = %v, want %v", tt.a, tt.b, got, tt.want)
			}
		})
	}
}

func TestMutationImageOverlapRequiresSharedSurface(t *testing.T) {
	t.Parallel()
	entries := func(sa, sb string) []mutationImageOverlapEntry {
		return []mutationImageOverlapEntry{
			{prefix: "r0", surfaces: []string{sa}, match: "prefix", from: "reg.io/"},
			{prefix: "r1", surfaces: []string{sb}, match: "prefix", from: "reg.io/"},
		}
	}
	if errs := validateMutationImageOverlaps(entries("container_create", "service_create")); len(errs) != 0 {
		t.Fatalf("disjoint surfaces must not overlap, got %v", errs)
	}
	errs := validateMutationImageOverlaps(entries("service_create", "service_create"))
	if len(errs) != 1 || !strings.Contains(errs[0], "r0.remap_image and r1.remap_image overlap") {
		t.Fatalf("shared surface must overlap exactly once, got %v", errs)
	}
}

func mutationBoundaryInject(id string, labels map[string]string) MutationRuleConfig {
	return MutationRuleConfig{
		ID: id, Mode: "enforce", Surfaces: []string{"container_create"},
		InjectLabels: &InjectLabelsMutationConfig{Labels: labels},
	}
}

func mutationBoundaryRemap(id, from string) MutationRuleConfig {
	return MutationRuleConfig{
		ID: id, Mode: "enforce", Surfaces: []string{"service_create"},
		RemapImage: &ImageRemapMutationConfig{Match: "prefix", From: from, To: from + "x/"},
	}
}

func TestValidateMutationsConfigCountBoundaries(t *testing.T) {
	t.Parallel()

	rulesOf := func(n int) []MutationRuleConfig {
		rules := make([]MutationRuleConfig, n)
		for i := range rules {
			rules[i] = mutationBoundaryInject(fmt.Sprintf("r%d", i), map[string]string{fmt.Sprintf("k%d", i): "v"})
		}
		return rules
	}
	hasRuleCap := func(errs []string) bool {
		for _, e := range errs {
			if strings.Contains(e, "mutations.rules must contain at most") {
				return true
			}
		}
		return false
	}

	for _, tt := range []struct {
		n    int
		want bool
	}{{maxMutationRules - 1, false}, {maxMutationRules, false}, {maxMutationRules + 1, true}} {
		cfg := Defaults()
		cfg.Mutations.Rules = rulesOf(tt.n)
		if got := hasRuleCap(validateMutationsConfig(&cfg)); got != tt.want {
			t.Errorf("%d rules: rule cap error = %v, want %v", tt.n, got, tt.want)
		}
	}

	labelsOf := func(prefix string, n int) map[string]string {
		m := make(map[string]string, n)
		for i := 0; i < n; i++ {
			m[fmt.Sprintf("%s%d", prefix, i)] = "v"
		}
		return m
	}
	hasPerRule := func(errs []string) bool {
		for _, e := range errs {
			if strings.Contains(e, "inject_labels.labels must contain at most") {
				return true
			}
		}
		return false
	}
	for _, tt := range []struct {
		n    int
		want bool
	}{{maxMutationLabelsPerRule, false}, {maxMutationLabelsPerRule + 1, true}} {
		cfg := Defaults()
		cfg.Mutations.Rules = []MutationRuleConfig{mutationBoundaryInject("one", labelsOf("k", tt.n))}
		if got := hasPerRule(validateMutationsConfig(&cfg)); got != tt.want {
			t.Errorf("%d labels in one rule: per-rule error = %v, want %v", tt.n, got, tt.want)
		}
	}

	hasTotal := func(errs []string) bool {
		for _, e := range errs {
			if strings.Contains(e, "total inject_labels.labels entries") {
				return true
			}
		}
		return false
	}
	// 8 rules of 32 labels is exactly the 256 total cap; one more label tips it.
	totalRules := func(extra int) []MutationRuleConfig {
		var rules []MutationRuleConfig
		for i := 0; i < maxMutationLabelsTotal/maxMutationLabelsPerRule; i++ {
			rules = append(rules, mutationBoundaryInject(fmt.Sprintf("t%d", i), labelsOf(fmt.Sprintf("t%d_", i), maxMutationLabelsPerRule)))
		}
		if extra > 0 {
			rules = append(rules, mutationBoundaryInject("extra", labelsOf("extra", extra)))
		}
		return rules
	}
	for _, tt := range []struct {
		extra int
		want  bool
	}{{0, false}, {1, true}} {
		cfg := Defaults()
		cfg.Mutations.Rules = totalRules(tt.extra)
		if got := hasTotal(validateMutationsConfig(&cfg)); got != tt.want {
			t.Errorf("total labels +%d: total error = %v, want %v", tt.extra, got, tt.want)
		}
	}
}

func TestValidateMutationsConfigFieldSizeBoundaries(t *testing.T) {
	t.Parallel()
	contains := func(errs []string, sub string) bool {
		for _, e := range errs {
			if strings.Contains(e, sub) {
				return true
			}
		}
		return false
	}
	run := func(rule MutationRuleConfig) []string {
		cfg := Defaults()
		cfg.Mutations.Rules = []MutationRuleConfig{rule}
		return validateMutationsConfig(&cfg)
	}

	for _, tt := range []struct {
		n    int
		want bool
	}{{maxMutationLabelKeyBytes, false}, {maxMutationLabelKeyBytes + 1, true}} {
		errs := run(mutationBoundaryInject("k", map[string]string{strings.Repeat("a", tt.n): "v"}))
		if got := contains(errs, "exceeds 128 bytes"); got != tt.want {
			t.Errorf("label key %d bytes: exceeds error = %v, want %v (%v)", tt.n, got, tt.want, errs)
		}
	}
	for _, tt := range []struct {
		n    int
		want bool
	}{{maxMutationLabelValueBytes, false}, {maxMutationLabelValueBytes + 1, true}} {
		errs := run(mutationBoundaryInject("v", map[string]string{"k": strings.Repeat("a", tt.n)}))
		if got := contains(errs, "value exceeds 4096 bytes"); got != tt.want {
			t.Errorf("label value %d bytes: exceeds error = %v, want %v", tt.n, got, tt.want)
		}
	}
	for _, tt := range []struct {
		n    int
		want bool
	}{{maxMutationImageFieldBytes, false}, {maxMutationImageFieldBytes + 1, true}} {
		from := "r/" + strings.Repeat("a", tt.n-2)
		rule := MutationRuleConfig{
			ID: "img", Mode: "enforce", Surfaces: []string{"service_create"},
			RemapImage: &ImageRemapMutationConfig{Match: "prefix", From: from, To: "dst/"},
		}
		errs := run(rule)
		if got := contains(errs, "remap_image.from exceeds 4096 bytes"); got != tt.want {
			t.Errorf("from %d bytes: exceeds error = %v, want %v", len(from), got, tt.want)
		}
	}
}

func TestValidateMutationsConfigRuleIDAndBlocks(t *testing.T) {
	t.Parallel()
	contains := func(errs []string, sub string) bool {
		for _, e := range errs {
			if strings.Contains(e, sub) {
				return true
			}
		}
		return false
	}
	run := func(rules ...MutationRuleConfig) []string {
		cfg := Defaults()
		cfg.Mutations.Rules = rules
		return validateMutationsConfig(&cfg)
	}
	labels := map[string]string{"k": "v"}

	for _, tt := range []struct {
		id      string
		invalid bool
	}{
		{"a", false},
		{strings.Repeat("a", 64), false},
		{strings.Repeat("a", 65), true},
		{"", true},
		{".a", true},
		{"-a", true},
		{"a.b_c-d", false},
		{"a b", true},
	} {
		errs := run(mutationBoundaryInject(tt.id, labels))
		if got := contains(errs, ".id must match"); got != tt.invalid {
			t.Errorf("id %q: invalid = %v, want %v (%v)", tt.id, got, tt.invalid, errs)
		}
	}

	both := mutationBoundaryInject("both", labels)
	both.RemapImage = &ImageRemapMutationConfig{Match: "exact", From: "a", To: "b"}
	if errs := run(both); !contains(errs, "got both") {
		t.Errorf("two blocks: want 'got both', got %v", errs)
	}
	all := both
	all.RemapBindSource = &BindSourceRemapMutationConfig{From: "/a", To: "/b"}
	if errs := run(all); !contains(errs, "got all three") {
		t.Errorf("three blocks: want 'got all three', got %v", errs)
	}
	none := MutationRuleConfig{ID: "none", Mode: "enforce", Surfaces: []string{"container_create"}}
	if errs := run(none); !contains(errs, "got neither") {
		t.Errorf("no blocks: want 'got neither', got %v", errs)
	}

	dup := run(mutationBoundaryInject("same", map[string]string{"a": "1"}), mutationBoundaryInject("same", map[string]string{"b": "1"}))
	if !contains(dup, "mutations.rules[1].id") || contains(dup, "mutations.rules[0].id") {
		t.Errorf("duplicate id must flag only the second rule, got %v", dup)
	}

	if errs := run(mutationBoundaryInject("bad", labels), MutationRuleConfig{ID: "bad2", Mode: "loud", Surfaces: []string{"container_create"}, InjectLabels: &InjectLabelsMutationConfig{Labels: map[string]string{"z": "1"}}}); !contains(errs, "mode must be one of") {
		t.Errorf("bad mode not rejected: %v", errs)
	}

	// Overlap detection runs across the whole rule list.
	if errs := run(mutationBoundaryRemap("p0", "reg.io/"), mutationBoundaryRemap("p1", "reg.io/team/")); !contains(errs, "overlap") {
		t.Errorf("prefix remaps sharing a surface must overlap, got %v", errs)
	}
	if errs := run(mutationBoundaryRemap("p0", "reg.io/"), mutationBoundaryRemap("p1", "other.io/")); contains(errs, "overlap") {
		t.Errorf("disjoint prefix remaps must not overlap, got %v", errs)
	}
}

func TestValidateLimitsConfigBoundaries(t *testing.T) {
	t.Parallel()
	ptr := func(n int64) *int64 { return &n }
	hasErr := func(cfg LimitsConfig, sub string) bool {
		for _, e := range validateLimitsConfig("limits", cfg) {
			if strings.Contains(e, sub) {
				return true
			}
		}
		return false
	}
	rate := func(tps, burst float64, costs ...EndpointCostConfig) LimitsConfig {
		return LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: tps, Burst: burst, EndpointCosts: costs}}
	}

	for _, tt := range []struct {
		priority string
		bad      bool
	}{{"", false}, {"low", false}, {"normal", false}, {"high", false}, {" High ", false}, {"HIGH", false}, {"urgent", true}, {"medium", true}} {
		if got := hasErr(LimitsConfig{Priority: tt.priority}, "priority must be one of"); got != tt.bad {
			t.Errorf("priority %q: error = %v, want %v", tt.priority, got, tt.bad)
		}
	}

	if hasErr(rate(1, 1), "tokens_per_second must be > 0") {
		t.Error("tokens_per_second 1 must pass")
	}
	if !hasErr(rate(0, 1), "tokens_per_second must be > 0") {
		t.Error("tokens_per_second 0 must fail")
	}
	if !hasErr(rate(-1, 1), "tokens_per_second must be > 0") {
		t.Error("tokens_per_second -1 must fail")
	}

	if !hasErr(rate(1, -0.5), "burst must not be negative") {
		t.Error("negative burst must fail")
	}
	if got := validateLimitsConfig("limits", rate(5, 0)); len(got) != 0 {
		t.Errorf("burst 0 defaults to tokens_per_second, got %v", got)
	}
	if got := validateLimitsConfig("limits", rate(0.5, 0)); len(got) != 0 {
		t.Errorf("fractional rate with burst 0 floors at 1, got %v", got)
	}
	if !hasErr(rate(0.5, 0.9), "burst must be >= 1 or 0") {
		t.Error("burst 0.9 must fail")
	}
	if got := validateLimitsConfig("limits", rate(0.5, 1)); len(got) != 0 {
		t.Errorf("burst exactly 1 must pass, got %v", got)
	}
	if got := validateLimitsConfig("limits", rate(5, 5)); len(got) != 0 {
		t.Errorf("burst == tokens_per_second must pass, got %v", got)
	}
	if !hasErr(rate(5, 4.9), "burst must be >= tokens_per_second") {
		t.Error("burst just under tokens_per_second must fail")
	}

	if got := validateLimitsConfig("limits", rate(65535, 65535)); len(got) != 0 {
		t.Errorf("burst exactly 65535 must pass, got %v", got)
	}
	if !hasErr(rate(65536, 65536), "must not exceed 65535") {
		t.Error("burst 65536 must fail")
	}
	if !hasErr(rate(1, 65535.5), "must not exceed 65535") {
		t.Error("burst 65535.5 must fail")
	}

	cost := func(c float64) EndpointCostConfig { return EndpointCostConfig{Path: "/x", Cost: c} }
	if got := validateLimitsConfig("limits", rate(5, 5, cost(5))); len(got) != 0 {
		t.Errorf("cost == burst must pass, got %v", got)
	}
	if !hasErr(rate(5, 5, cost(5.5)), "must not exceed effective burst") {
		t.Error("cost just over burst must fail")
	}
	if got := validateLimitsConfig("limits", rate(5, 5, cost(1))); len(got) != 0 {
		t.Errorf("cost 1 must pass, got %v", got)
	}
	if !hasErr(rate(5, 5, cost(0.99)), "cost must be >= 1") {
		t.Error("cost 0.99 must fail")
	}
	// burst omitted: effective burst is the rate, so a cost above the rate fails.
	if !hasErr(rate(5, 0, cost(6)), "must not exceed effective burst") {
		t.Error("cost above defaulted burst must fail")
	}
	if !hasErr(rate(5, 5, EndpointCostConfig{Path: "  ", Cost: 1}), "path") {
		t.Error("blank cost path must fail")
	}
	if !hasErr(rate(5, 5, EndpointCostConfig{Path: "/x", Methods: []string{" "}, Cost: 1}), "methods[0] must not be empty") {
		t.Error("blank cost method must fail")
	}

	conc := func(n int64, streams *int64) LimitsConfig {
		return LimitsConfig{Concurrency: &ConcurrencyConfig{MaxInflight: n, MaxStreams: streams}}
	}
	if hasErr(conc(1, nil), "max_inflight must be > 0") {
		t.Error("max_inflight 1 must pass")
	}
	if !hasErr(conc(0, nil), "max_inflight must be > 0") {
		t.Error("max_inflight 0 must fail")
	}
	if !hasErr(conc(-1, nil), "max_inflight must be > 0") {
		t.Error("max_inflight -1 must fail")
	}
	if hasErr(conc(1, ptr(0)), "max_streams must be >= 0") {
		t.Error("max_streams 0 must pass")
	}
	if !hasErr(conc(1, ptr(-1)), "max_streams must be >= 0") {
		t.Error("max_streams -1 must fail")
	}
}
