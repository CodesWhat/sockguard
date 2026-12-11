package config

import (
	"fmt"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestMutationSurvivors1211ResolveYAMLAliasDepthLimit(t *testing.T) {
	scalar := &yaml.Node{Kind: yaml.ScalarNode, Value: "end"}
	chain := func(hops int) *yaml.Node {
		n := scalar
		for i := 0; i < hops; i++ {
			n = &yaml.Node{Kind: yaml.AliasNode, Alias: n}
		}
		return n
	}
	tests := []struct {
		name     string
		hops     int
		resolves bool
	}{
		{"no alias", 0, true},
		{"64 hops", 64, true},
		{"65 hops is the last that resolves", 65, true},
		{"66 hops gives up", 66, false},
		{"200 hops gives up", 200, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolveYAMLAlias(chain(tt.hops))
			if (got == scalar) != tt.resolves || (!tt.resolves && got != nil) {
				t.Fatalf("resolveYAMLAlias(%d hops) = %v, resolves=%v", tt.hops, got, tt.resolves)
			}
		})
	}
}

func TestMutationSurvivors1211YAMLPathMalformedAndNestedErrors(t *testing.T) {
	t.Run("odd length mapping content is ignored, not indexed past the end", func(t *testing.T) {
		root := &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{{Kind: yaml.ScalarNode, Value: "dangling"}}}
		got, err := yamlPath([]*yaml.Node{root}, []string{"dangling"})
		if err != nil || len(got) != 0 {
			t.Fatalf("got %v, err %v, want nothing", got, err)
		}
	})
	t.Run("an error below a matched key is returned", func(t *testing.T) {
		cyclic := &yaml.Node{Kind: yaml.MappingNode}
		cyclic.Content = []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!merge"}, cyclic}
		root := &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{{Kind: yaml.ScalarNode, Value: "a"}, cyclic}}
		got, err := yamlPath([]*yaml.Node{root}, []string{"a", "b"})
		if err == nil || !strings.Contains(err.Error(), "cyclic YAML merge") {
			t.Fatalf("got %v, err %v, want a cyclic merge error", got, err)
		}
	})
}

func TestMutationSurvivors1211ExpiryTrackerPositions(t *testing.T) {
	const doc = `clients:
  header_credential_profiles:
    - profile: a
      credentials:
        - {id: one, expires: ""}
        - {id: two, expires: ""}
        - {id: three, expires: "2999-01-01T00:00:00Z"}
    - profile: b
      credentials:
        - {id: four, expires: "2999-01-01T00:00:00Z"}
        - {id: five, expires: ""}
`
	cfg, err := LoadBytes([]byte(doc))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	profiles := cfg.Clients.HeaderCredentialProfiles
	want := [][]bool{{true, true, false}, {false, true}}
	if len(profiles) != len(want) {
		t.Fatalf("profiles = %d, want %d", len(profiles), len(want))
	}
	for i, w := range want {
		if len(profiles[i].Credentials) != len(w) {
			t.Fatalf("profile %d credentials = %d, want %d", i, len(profiles[i].Credentials), len(w))
		}
		for j, flagged := range w {
			if got := profiles[i].Credentials[j].expiresWrittenEmpty; got != flagged {
				t.Errorf("profile %d credential %d expiresWrittenEmpty = %v, want %v", i, j, got, flagged)
			}
		}
	}
}

func TestMutationSurvivors1211ExpiryTrackerApplyIgnoresOutOfRange(t *testing.T) {
	cfg := &Config{}
	cfg.Clients.HeaderCredentialProfiles = []ClientHeaderCredentialProfileConfig{
		{Credentials: []ClientHeaderCredentialConfig{{ID: "only"}}},
	}
	tracker := &headerCredentialExpiryTracker{empty: []headerCredentialPosition{
		{profile: 1, credential: 0},
		{profile: 0, credential: 1},
		{profile: 0, credential: 0},
	}}
	tracker.apply(cfg)
	if !cfg.Clients.HeaderCredentialProfiles[0].Credentials[0].expiresWrittenEmpty {
		t.Fatal("in-range position was not marked")
	}
}

func TestMutationSurvivors1211ValidRFC3339OffsetLength(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"+00:00", true},
		{"-23:59", true},
		{"+24:00", false},
		{"+00:60", false},
		{"+0:00", false},
		{"", false},
		{"Z", true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := validRFC3339Offset(tt.in); got != tt.want {
				t.Fatalf("validRFC3339Offset(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestMutationSurvivors1211HeaderCredentialTotalBoundary(t *testing.T) {
	build := func(total int) (*Config, map[string]struct{}) {
		cfg := &Config{}
		var entries []ClientHeaderCredentialProfileConfig
		for left := total; left > 0; {
			n := min(left, MaxHeaderCredentialsPerEntry)
			entries = append(entries, ClientHeaderCredentialProfileConfig{
				Profile:     "p",
				Credentials: make([]ClientHeaderCredentialConfig, n),
			})
			left -= n
		}
		cfg.Clients.HeaderCredentialProfiles = entries
		return cfg, map[string]struct{}{"p": {}}
	}
	tests := []struct {
		name    string
		total   int
		wantErr bool
	}{
		{"exactly at the cap", MaxHeaderCredentialsTotal, false},
		{"one over the cap", MaxHeaderCredentialsTotal + 1, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, profiles := build(tt.total)
			found := false
			for _, e := range validateClientsHeaderCredentialProfiles(cfg, profiles) {
				if strings.Contains(e, "credentials in total") {
					found = true
					if !strings.Contains(e, fmt.Sprintf("got %d", tt.total)) {
						t.Errorf("error %q should report %d", e, tt.total)
					}
				}
			}
			if found != tt.wantErr {
				t.Fatalf("total error present = %v, want %v", found, tt.wantErr)
			}
		})
	}
}

func TestMutationSurvivors1211HeaderCredentialListenersCheckLegacyListen(t *testing.T) {
	t.Run("legacy listen is checked when no listeners are declared", func(t *testing.T) {
		cfg := &Config{}
		cfg.Listen.HeaderCredentials = HeaderCredentialsRequired
		errs := validateHeaderCredentialListeners(cfg)
		if !hasErrorContaining(errs, "listen.header_credentials: required") || hasErrorContaining(errs, "listeners[") {
			t.Fatalf("errs = %v, want a listen.header_credentials error", errs)
		}
	})
	t.Run("declared listeners are checked instead of the legacy listen", func(t *testing.T) {
		cfg := &Config{}
		cfg.Listen.HeaderCredentials = HeaderCredentialsRequired
		cfg.Listeners = []ListenerConfig{{Name: "a", ListenConfig: ListenConfig{HeaderCredentials: HeaderCredentialsRequired}}}
		errs := validateHeaderCredentialListeners(cfg)
		if !hasErrorContaining(errs, "listeners[0].header_credentials: required") || hasErrorContaining(errs, "listen.header_credentials: required") {
			t.Fatalf("errs = %v, want only listeners[0] errors", errs)
		}
	})
}

func hasErrorContaining(errs []string, sub string) bool {
	for _, e := range errs {
		if strings.Contains(e, sub) {
			return true
		}
	}
	return false
}
