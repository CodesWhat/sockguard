package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestValidateTCPListenerRejectsUnixOnlyOwnership(t *testing.T) {
	t.Parallel()
	gid := 1000
	cfg := listenerTestConfig(ListenerConfig{
		Name:            "ci",
		ListenConfig:    ListenConfig{Address: "127.0.0.1:2375", SocketGID: &gid},
		AllowedProfiles: []string{"ci"},
	})
	requireValidationContains(t, &cfg, "listeners[ci].socket_gid is only valid for unix listeners")
}

func TestValidateSocketOwnershipRejectsNegativeGID(t *testing.T) {
	t.Parallel()
	gid := -5
	errs := validateSocketOwnership("listen", ListenConfig{Socket: "/run/s.sock", SocketMode: HardenedListenSocketMode, SocketGID: &gid})
	if !containsSubstring(errs, "listen.socket_gid must be >= 0, got -5") {
		t.Fatalf("errs = %v, want a negative socket_gid error", errs)
	}
}

func TestValidateKeylessTrustEntriesRequiredAndRegex(t *testing.T) {
	t.Parallel()
	errs := validateKeylessTrustEntries("trust", nil, []keylessEntry{
		{Issuer: "https://issuer.example", SubjectPattern: ""},
		{Issuer: "", SubjectPattern: "(unclosed"},
		{Issuer: "https://issuer.example", SubjectPattern: "^ok@example\\.com$"},
	})
	for _, want := range []string{
		"trust.allowed_keyless[0].subject_pattern is required",
		"trust.allowed_keyless[1].issuer is required",
		"trust.allowed_keyless[1].subject_pattern:",
	} {
		if !containsSubstring(errs, want) {
			t.Errorf("errs = %v, missing %q", errs, want)
		}
	}
	if containsSubstring(errs, "allowed_keyless[2]") {
		t.Errorf("errs = %v, a valid keyless entry must not be flagged", errs)
	}
}

func TestValidateImageTrustVerifyTimeout(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		timeout string
		bad     bool
	}{
		{"30s", false},
		{"", false},
		{"soon", true},
		{"0s", true},
		{"-5s", true},
	} {
		errs := validateImageTrustConfig("trust", ImageTrustConfig{
			Mode:               "enforce",
			AllowedSigningKeys: []SigningKeyConfig{{PEM: "pem"}},
			AllowAllRegistries: true,
			VerifyTimeout:      tc.timeout,
		}, nil)
		if got := containsSubstring(errs, "trust.verify_timeout must be a positive duration"); got != tc.bad {
			t.Errorf("verify_timeout %q: flagged = %v, want %v (errs = %v)", tc.timeout, got, tc.bad, errs)
		}
	}
}

func TestValidateNamespaceSharingContainerEntries(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		entry string
		bad   bool
	}{
		{"sidecar", false},
		{"abc123", false},
		{"", true},
		{" padded ", true},
	} {
		docker := validateContainerCreateConfig("rb", ContainerCreateRequestBodyConfig{AllowedNamespaceSharingContainers: []string{tc.entry}})
		libpod := validateLibpodContainerCreateConfig("rb", LibpodContainerCreateRequestBodyConfig{AllowedNamespaceSharingContainers: []string{tc.entry}})
		for name, errs := range map[string][]string{"container_create": docker, "libpod_container_create": libpod} {
			if got := containsSubstring(errs, "allowed_namespace_sharing_containers entries must be non-empty"); got != tc.bad {
				t.Errorf("%s entry %q: flagged = %v, want %v (errs = %v)", name, tc.entry, got, tc.bad, errs)
			}
		}
	}
}

func TestValidateMutationRuleAllThreeBlocks(t *testing.T) {
	t.Parallel()
	cfg := Defaults()
	rule := validInjectRule("all-three", "container_create", map[string]string{"k": "v"})
	rule.RemapImage = validRemapConfig()
	rule.RemapBindSource = &BindSourceRemapMutationConfig{}
	cfg.Mutations.Rules = []MutationRuleConfig{rule}
	assertValidationErrorContains(t, &cfg, "got all three")
}

func TestValidateMutationInjectLabelsCapsLabelsPerRule(t *testing.T) {
	t.Parallel()
	cfg := Defaults()
	rule := validInjectRule("too-many", "container_create", mutationLabels(0, maxMutationLabelsPerRule+1))
	errs, _ := validateMutationInjectLabels("mutations.rules[0]", rule, &cfg)
	if !containsSubstring(errs, fmt.Sprintf("must contain at most %d entries, got %d", maxMutationLabelsPerRule, maxMutationLabelsPerRule+1)) {
		t.Fatalf("errs = %v, want the per-rule label cap error", errs)
	}
}

func TestValidateMutationBindPathLength(t *testing.T) {
	t.Parallel()
	var errs []string
	if validateMutationBindPath("to", "/"+strings.Repeat("a", maxMutationImageFieldBytes), &errs) {
		t.Fatal("an over-long path must be rejected")
	}
	if !containsSubstring(errs, fmt.Sprintf("to exceeds %d bytes", maxMutationImageFieldBytes)) {
		t.Fatalf("errs = %v, want a length error", errs)
	}
}

func TestValidateBuildkitAckSkipsProfilesWithoutBuildkit(t *testing.T) {
	t.Parallel()
	cfg := Defaults()
	cfg.InsecureAcceptOpaqueBuildkitTunnels = true
	cfg.Clients.Profiles = []ClientProfileConfig{{Name: "plain"}}
	if errs := validateBuildkitAckMutualExclusion(&cfg); len(errs) != 0 {
		t.Fatalf("errs = %v, want none for a profile without request_body.buildkit", errs)
	}
}
