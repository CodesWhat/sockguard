package config

import (
	"strings"
	"testing"
	"time"
)

// MUT-1b: tests that pin the remaining config mutation survivors.

func TestOwnershipActiveNeedsAnEffectiveOwner(t *testing.T) {
	t.Parallel()

	cfg := Defaults()
	cfg.Clients.Profiles = []ClientProfileConfig{{Name: "plain"}}
	if cfg.OwnershipActive() {
		t.Fatal("OwnershipActive() = true with no owner anywhere")
	}

	owner := "ci"
	cfg.Clients.Profiles = []ClientProfileConfig{{Name: "plain"}, {Name: "scoped", Ownership: ClientProfileOwnershipConfig{Owner: &owner}}}
	if !cfg.OwnershipActive() {
		t.Fatal("OwnershipActive() = false with a profile owner")
	}

	empty := ""
	cfg.Clients.Profiles = []ClientProfileConfig{{Name: "cleared", Ownership: ClientProfileOwnershipConfig{Owner: &empty}}}
	cfg.Ownership.Owner = "root-owner"
	if !cfg.OwnershipActive() {
		t.Fatal("OwnershipActive() = false with a root owner")
	}
	cfg.Ownership.Owner = ""
	if cfg.OwnershipActive() {
		t.Fatal("OwnershipActive() = true with only a cleared profile owner")
	}
}

// More configured profiles than the raw document describes must not index past
// the raw list.
func TestRestoreDeviceRequestOptionKeysToleratesFewerRawProfiles(t *testing.T) {
	t.Parallel()
	cfg := Defaults()
	cfg.Clients.Profiles = []ClientProfileConfig{{Name: "a"}, {Name: "b"}}
	raw := map[string]any{
		"clients": map[string]any{
			"profiles": []any{map[string]any{"name": "a"}},
		},
	}
	restoreDeviceRequestOptionKeys(&cfg, raw)
}

// Empty bytes are an empty document for every provenance and decode helper.
func TestEmptyDocumentBytesAreAnEmptyDocument(t *testing.T) {
	t.Parallel()
	if explicitLegacyListenBytes(nil) {
		t.Error("explicitLegacyListenBytes(nil) = true")
	}
	prov, err := explicitEndpointConfigBytes(nil)
	if err != nil {
		t.Errorf("explicitEndpointConfigBytes(nil) error = %v", err)
	}
	if prov.network || prov.libpodNetwork || len(prov.profiles) != 0 {
		t.Errorf("explicitEndpointConfigBytes(nil) = %+v, want nothing set", prov)
	}
}

// An empty map and an absent one are the same policy, so a map that is empty on
// one side and absent on the other is no change, while a map that gains an
// entry is.
func TestPolicyChangesEmptyMapsAreNotAChange(t *testing.T) {
	t.Parallel()

	active := Defaults()
	candidate := Defaults()
	active.OTLP.Headers = nil
	candidate.OTLP.Headers = map[string]string{}
	if changes := PolicyChanges(&active, &candidate); len(changes) != 0 {
		t.Fatalf("nil versus empty map reported %v", changes)
	}

	active.OTLP.Headers = map[string]string{}
	candidate.OTLP.Headers = map[string]string{"X-Key": "v"}
	if changes := PolicyChanges(&active, &candidate); len(changes) != 1 {
		t.Fatalf("a map gaining an entry reported %v, want one change", changes)
	}

	active.OTLP.Headers = map[string]string{"X-Key": "v"}
	candidate.OTLP.Headers = map[string]string{}
	if changes := PolicyChanges(&active, &candidate); len(changes) != 1 {
		t.Fatalf("a map losing its entry reported %v, want one change", changes)
	}
}

// restoreRuleListMatchKeys only restores what the typed config has: a rule
// with no typed query keeps none, whatever the raw document holds.
func TestRestoreRuleListMatchKeysLeavesEmptyTypedMapsAlone(t *testing.T) {
	t.Parallel()
	rules := []RuleConfig{{Match: MatchConfig{
		Body: map[string][]string{"Image": {"alpine"}},
	}}}
	raw := []any{map[string]any{"match": map[string]any{
		"query": map[string]any{"Name": "x"},
		"body":  map[string]any{"Image": "alpine"},
	}}}
	restoreRuleListMatchKeys(rules, raw)
	if len(rules[0].Match.Query) != 0 {
		t.Fatalf("Query = %v, want it left empty", rules[0].Match.Query)
	}

	rules = []RuleConfig{{Match: MatchConfig{
		Query: map[string][]string{"name": {"x"}},
	}}}
	raw = []any{map[string]any{"match": map[string]any{
		"query": map[string]any{"Name": "x"},
		"body":  map[string]any{"Image": "alpine"},
	}}}
	restoreRuleListMatchKeys(rules, raw)
	if len(rules[0].Match.Body) != 0 {
		t.Fatalf("Body = %v, want it left empty", rules[0].Match.Body)
	}
	if _, ok := rules[0].Match.Query["Name"]; !ok {
		t.Fatalf("Query = %v, want the raw spelling restored", rules[0].Match.Query)
	}
}

// When several spellings of a key are present, the lexically smallest wins no
// matter the map's iteration order.
func TestRawKeyPrefersTheLexicallySmallestSpelling(t *testing.T) {
	t.Parallel()
	m := map[string]any{"foo": "lower", "Foo": "title", "fOO": "mixed"}
	for i := 0; i < 50; i++ {
		if got := rawKey(m, "FOO"); got != "title" {
			t.Fatalf("rawKey() = %v, want the Foo spelling", got)
		}
	}
}

// preserveEmptyConfigValue keeps an empty map with non-string keys distinct
// from an absent one, and leaves a non-empty one alone.
func TestPreserveEmptyConfigValueMapWithNonStringKeys(t *testing.T) {
	t.Parallel()
	if got := preserveEmptyConfigValue(map[any]any{}); got != (emptyConfigValue{}) {
		t.Fatalf("empty map[any]any = %#v, want emptyConfigValue", got)
	}
	full := map[any]any{1: "x"}
	got, ok := preserveEmptyConfigValue(full).(map[any]any)
	if !ok || got[1] != "x" {
		t.Fatalf("non-empty map[any]any = %#v, want it unchanged", got)
	}
	if got := preserveEmptyConfigValue(map[string]any{}); got != (emptyConfigValue{}) {
		t.Fatalf("empty map[string]any = %#v, want emptyConfigValue", got)
	}
}

func TestValidateRulesNumbersMessagesFromOne(t *testing.T) {
	t.Parallel()
	cfg := Defaults()
	cfg.Rules = []RuleConfig{
		{Match: MatchConfig{Method: "GET", Path: "/ping"}, Action: "allow"},
		{Match: MatchConfig{Method: "POST", Path: "/containers/create", Body: map[string][]string{"Image": {"a"}, "image": {"b"}}}, Action: "allow"},
	}
	errs := validateRules(&cfg)
	if len(errs) != 1 || !strings.Contains(errs[0], "rule 2: match.body") {
		t.Fatalf("errs = %v, want one error naming rule 2: match.body", errs)
	}
}

func TestValidateMutationsAllSurfacesAreAllowed(t *testing.T) {
	t.Parallel()
	cfg := Defaults()
	cfg.Mutations.Rules = []MutationRuleConfig{
		bindRule("all", "/builds", "/srv/b", "container_create", "libpod_container_create", "service_create", "service_update"),
	}
	for _, e := range validateMutationsConfig(&cfg) {
		if strings.Contains(e, "at most") {
			t.Errorf("a rule naming every surface once was refused for its size: %s", e)
		}
	}
}

func TestValidateMutationBindPathLengthCap(t *testing.T) {
	t.Parallel()
	at := "/" + strings.Repeat("a", maxMutationImageFieldBytes-1)
	var errs []string
	validateMutationBindPath("remap.from", at, &errs)
	for _, e := range errs {
		if strings.Contains(e, "exceeds") {
			t.Errorf("a path of exactly %d bytes was refused: %s", maxMutationImageFieldBytes, e)
		}
	}
	errs = nil
	validateMutationBindPath("remap.from", at+"a", &errs)
	found := false
	for _, e := range errs {
		found = found || strings.Contains(e, "exceeds")
	}
	if !found {
		t.Errorf("a path one byte over the cap was accepted: %v", errs)
	}
}

func TestDeviceRequestCountBounds(t *testing.T) {
	t.Parallel()
	check := func(count int) []string {
		return validateContainerCreateConfig("request_body", ContainerCreateRequestBodyConfig{
			AllowedDeviceRequests: []AllowedDeviceRequest{{Driver: "nvidia", Count: &count}},
		})
	}
	for _, ok := range []int{-1, 0, 1, 8} {
		for _, e := range check(ok) {
			if strings.Contains(e, ".count must be") {
				t.Errorf("count %d refused: %s", ok, e)
			}
		}
	}
	for _, bad := range []int{-2, -100} {
		found := false
		for _, e := range check(bad) {
			found = found || strings.Contains(e, ".count must be")
		}
		if !found {
			t.Errorf("count %d accepted", bad)
		}
	}
}

func TestExecAllowedUsersMessagesNameTheEntry(t *testing.T) {
	t.Parallel()
	errs := validateExecConfig("request_body", ExecRequestBodyConfig{AllowedUsers: []string{"1000", " 2000"}})
	if len(errs) != 1 || !strings.Contains(errs[0], "allowed_users entry 2 must not have leading or trailing whitespace") {
		t.Fatalf("errs = %v", errs)
	}
	errs = validateExecConfig("request_body", ExecRequestBodyConfig{AllowedUsers: []string{"1000", "1000"}})
	if len(errs) != 1 || !strings.Contains(errs[0], "allowed_users entry 2 is a duplicate") {
		t.Fatalf("errs = %v", errs)
	}
}

func TestExecSessionsMaxEntriesIsInclusive(t *testing.T) {
	t.Parallel()
	c := ExecSessionsConfig{Enabled: true, TTL: "1m", MaxEntries: maxExecSessionEntries}
	if errs := validateExecSessions(c); len(errs) != 0 {
		t.Fatalf("max_entries at the cap refused: %v", errs)
	}
	c.MaxEntries = maxExecSessionEntries + 1
	if errs := validateExecSessions(c); len(errs) != 1 {
		t.Fatalf("max_entries over the cap = %v, want one error", errs)
	}
	c.MaxEntries = 1
	if errs := validateExecSessions(c); len(errs) != 0 {
		t.Fatalf("max_entries 1 refused: %v", errs)
	}
}

func TestOTLPBoundsAreInclusive(t *testing.T) {
	t.Parallel()
	valid := func(mut func(*OTLPConfig)) []string {
		cfg := enabledOTLP()
		mut(&cfg.OTLP)
		return validateOTLP(&cfg, validateStructural)
	}
	if errs := valid(func(o *OTLPConfig) { o.QueueSize, o.BatchSize = 1, 1 }); len(errs) != 0 {
		t.Errorf("queue_size 1 and batch_size 1 refused: %v", errs)
	}
	if errs := valid(func(o *OTLPConfig) { o.QueueSize, o.BatchSize = 64, 64 }); len(errs) != 0 {
		t.Errorf("batch_size equal to queue_size refused: %v", errs)
	}
	if errs := valid(func(o *OTLPConfig) { o.QueueSize = 65536 }); len(errs) != 0 {
		t.Errorf("queue_size 65536 refused: %v", errs)
	}
	if errs := valid(func(o *OTLPConfig) { o.FlushInterval = "0s" }); len(errs) != 1 {
		t.Errorf("flush_interval 0s = %v, want one error", errs)
	}
	if errs := valid(func(o *OTLPConfig) { o.FlushInterval = "1ns" }); len(errs) != 0 {
		t.Errorf("flush_interval 1ns refused: %v", errs)
	}
	if errs := valid(func(o *OTLPConfig) { o.BatchSize = o.QueueSize + 1 }); len(errs) != 1 {
		t.Errorf("batch_size over queue_size = %v, want one error", errs)
	}
}

func TestValidOTLPHeaderNameCharacterClasses(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"a", "z", "A", "Z", "0", "9", "!", "~", "X-Api-Key", "a!#$%&'*+-.^_`|~9"} {
		if !validOTLPHeaderName(name) {
			t.Errorf("validOTLPHeaderName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"", " ", "a b", "a:b", "a\x00", "é", "{", "`a}", "@", "[", "/"} {
		if validOTLPHeaderName(name) {
			t.Errorf("validOTLPHeaderName(%q) = true, want false", name)
		}
	}
}

// Every approvals bound is inclusive at its top, and a count of one is the
// smallest allowed.
func TestApprovalsBoundsAreInclusiveAtTheTop(t *testing.T) {
	t.Parallel()
	base := Defaults().Approvals
	if errs := validateApprovalsBounds(base); len(errs) != 0 {
		t.Fatalf("defaults refused: %v", errs)
	}
	atBounds := base
	atBounds.AskTTL = approvalsMaxAsk.String()
	atBounds.GrantTTL = approvalsMaxGrant.String()
	atBounds.MaxPending = approvalsMaxPendingCap
	atBounds.MaxNewPerHour = approvalsMaxNewPerHour
	if errs := validateApprovalsBounds(atBounds); len(errs) != 0 {
		t.Fatalf("values at the top refused: %v", errs)
	}
	atFloor := base
	atFloor.AskTTL = approvalsMinAsk.String()
	atFloor.GrantTTL = approvalsMinGrant.String()
	atFloor.MaxPending = 1
	atFloor.MaxNewPerHour = 1
	if errs := validateApprovalsBounds(atFloor); len(errs) != 0 {
		t.Fatalf("values at the floor refused: %v", errs)
	}
	over := base
	over.AskTTL = (approvalsMaxAsk + time.Second).String()
	over.GrantTTL = (approvalsMaxGrant + time.Second).String()
	over.MaxPending = approvalsMaxPendingCap + 1
	over.MaxNewPerHour = approvalsMaxNewPerHour + 1
	if errs := validateApprovalsBounds(over); len(errs) != 4 {
		t.Fatalf("values over the top = %v, want 4 errors", errs)
	}
}
