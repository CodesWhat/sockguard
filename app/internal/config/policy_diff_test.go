package config

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestPolicyChanges(t *testing.T) {
	rules := []RuleConfig{
		{Match: MatchConfig{Method: "GET", Path: "/version"}, Action: "allow"},
		{Match: MatchConfig{Method: "GET", Path: "/_ping"}, Action: "deny"},
	}
	tests := []struct {
		name   string
		change func(*Config, *Config)
		want   []PolicyChange
	}{
		{name: "unchanged", want: []PolicyChange{}},
		{name: "scalar", change: func(_, b *Config) { b.Response.RedactContainerEnv = false }, want: []PolicyChange{{"response.redact_container_env", "modified"}}},
		{name: "ordered rules", change: func(a, b *Config) {
			a.Rules = slices.Clone(rules)
			b.Rules = slices.Clone(rules)
			slices.Reverse(b.Rules)
		}, want: []PolicyChange{{"rules[0].action", "modified"}, {"rules[0].match.path", "modified"}, {"rules[1].action", "modified"}, {"rules[1].match.path", "modified"}}},
		{name: "added rule", change: func(a, b *Config) { a.Rules = rules[:1]; b.Rules = rules }, want: []PolicyChange{{"rules[1]", "added"}}},
		{name: "removed rule", change: func(a, b *Config) { a.Rules = rules; b.Rules = rules[:1] }, want: []PolicyChange{{"rules[1]", "removed"}}},
		{name: "profile scope", change: func(a, b *Config) {
			a.Clients.Profiles = []ClientProfileConfig{{Name: "ci", Rules: rules[:1]}}
			b.Clients.Profiles = []ClientProfileConfig{{Name: "ci", Rules: rules}}
		}, want: []PolicyChange{{"clients.profiles[0].rules[1]", "added"}}},
		{name: "listener scope", change: func(a, b *Config) {
			a.Listeners = []ListenerConfig{{Name: "private", AllowedProfiles: []string{"ci"}}}
			b.Listeners = []ListenerConfig{{Name: "private", AllowedProfiles: []string{"ops"}}}
		}, want: []PolicyChange{{"listeners[0].allowed_profiles[0]", "modified"}}},
		{name: "embedded listener", change: func(a, b *Config) {
			a.Listeners = []ListenerConfig{{Name: "private", ListenConfig: ListenConfig{Socket: "/old"}}}
			b.Listeners = []ListenerConfig{{Name: "private", ListenConfig: ListenConfig{Socket: "/new"}}}
		}, want: []PolicyChange{{"listeners[0].socket", "modified"}}},
		{name: "nil and empty lists", change: func(a, b *Config) { a.Listeners = nil; b.Listeners = []ListenerConfig{} }, want: []PolicyChange{}},
		{name: "optional pointer", change: func(_, b *Config) { value := 100; b.Listen.SocketUID = &value }, want: []PolicyChange{{"listen.socket_uid", "added"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, b := Defaults(), Defaults()
			if tt.change != nil {
				tt.change(&a, &b)
			}
			if got := PolicyChanges(&a, &b); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("changes = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestPolicyChangesNeverExposeValuesOrMapKeys(t *testing.T) {
	a, b := Defaults(), Defaults()
	a.Listen.TLS.KeyFile, b.Listen.TLS.KeyFile = "/private/old-secret", "/private/new-secret"
	a.Mutations.Rules = []MutationRuleConfig{{ID: "labels", InjectLabels: &InjectLabelsMutationConfig{Labels: map[string]string{"private-key": "old-secret"}}}}
	b.Mutations.Rules = []MutationRuleConfig{{ID: "labels", InjectLabels: &InjectLabelsMutationConfig{Labels: map[string]string{"private-key": "new-secret"}}}}
	changes := PolicyChanges(&a, &b)
	want := []PolicyChange{{"listen.tls.key_file", "modified"}, {"mutations.rules[0].inject_labels.labels", "modified"}}
	if !reflect.DeepEqual(changes, want) {
		t.Fatalf("changes = %+v, want %+v", changes, want)
	}
	body, err := json.Marshal(changes)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"private-key", "old-secret", "new-secret", "/private/"} {
		if strings.Contains(string(body), secret) {
			t.Fatalf("response exposes %q", secret)
		}
	}
}

func TestPolicyChangesIgnoreYAMLFormatting(t *testing.T) {
	a, err := LoadBytes([]byte("response: {redact_container_env: false}\n"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadBytes([]byte("# same effective defaults\nresponse:\n  redact_container_env: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := PolicyChanges(a, b); len(got) != 0 {
		t.Fatalf("formatting produced changes: %+v", got)
	}
}

func TestValidatePolicyDiffPath(t *testing.T) {
	for _, endpoint := range []string{"relative", "/admin/validate", "/admin//validate", "/admin/policy/version", "/health", "/metrics", "/ready"} {
		t.Run(endpoint, func(t *testing.T) {
			cfg := Defaults()
			cfg.Admin.Enabled, cfg.Metrics.Enabled, cfg.Health.Readiness.Enabled = true, true, true
			cfg.Admin.PolicyDiffPath = endpoint
			if err := ValidateStructural(&cfg); err == nil || !strings.Contains(err.Error(), "admin.policy_diff_path") {
				t.Fatalf("validation = %v, want policy diff path rejection", err)
			}
		})
	}
}

func TestAdminProjectionMasksSecretValuesOnly(t *testing.T) {
	t.Parallel()
	cfg := Defaults()
	cfg.OTLP.Headers = map[string]string{"Authorization": "Bearer s3cret", "X-Team": "ops"}
	cfg.Response.RedactContainerEnv = false

	got := AdminProjection(&cfg)
	if len(got.OTLP.Headers) != 2 {
		t.Fatalf("header names = %v, want both kept", got.OTLP.Headers)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{"s3cret", "ops\""} {
		if strings.Contains(string(raw), leaked) {
			t.Fatalf("projection still carries %q: %s", leaked, raw)
		}
	}
	if got.Response.RedactContainerEnv {
		t.Fatal("projection dropped a non-secret field")
	}
	if cfg.OTLP.Headers["Authorization"] != "Bearer s3cret" {
		t.Fatal("projection modified its input")
	}
	if AdminProjection(nil) != nil {
		t.Fatal("AdminProjection(nil) must stay nil")
	}
	empty := Defaults()
	empty.OTLP.Headers = nil
	if AdminProjection(&empty).OTLP.Headers != nil {
		t.Fatal("a nil header map must stay nil")
	}
}

func TestAdminProjectionMasksForcedLogOptionValues(t *testing.T) {
	t.Parallel()
	mk := func(options map[string]string) *Config {
		c := Defaults()
		user := "1000"
		c.Mutations.Rules = []MutationRuleConfig{
			{ID: "user", SetContainerFields: &ContainerFieldsMutationConfig{User: &user}},
			{ID: "logs", SetContainerFields: &ContainerFieldsMutationConfig{User: &user, LogConfig: &ContainerLogMutationConfig{Type: "splunk", Config: options}}},
		}
		return &c
	}
	cfg := mk(map[string]string{"splunk-token": "s3cret"})
	got := AdminProjection(cfg)
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "s3cret") {
		t.Fatalf("projection still carries the option value: %s", raw)
	}
	logs := got.Mutations.Rules[1].SetContainerFields
	if logs.LogConfig.Type != "splunk" || *logs.User != "1000" || len(logs.LogConfig.Config) != 1 {
		t.Fatalf("projection dropped a non-secret field: %+v", logs)
	}
	if cfg.Mutations.Rules[1].SetContainerFields.LogConfig.Config["splunk-token"] != "s3cret" {
		t.Fatal("projection modified its input")
	}
	if changes := PolicyChanges(got, AdminProjection(mk(map[string]string{"splunk-token": "guess"}))); len(changes) != 0 {
		t.Fatalf("a changed option value shows as %v", changes)
	}
	if changes := PolicyChanges(got, AdminProjection(mk(map[string]string{"splunk-url": "x"}))); len(changes) == 0 {
		t.Fatal("a changed option name must show")
	}
}

func TestAdminProjectionMasksLogDestinationCredentials(t *testing.T) {
	t.Parallel()
	for name, list := range map[string]func(*RequestBodyConfig) *[]string{
		"container_create":        func(b *RequestBodyConfig) *[]string { return &b.ContainerCreate.AllowedLogEndpointOptions },
		"libpod_container_create": func(b *RequestBodyConfig) *[]string { return &b.LibpodContainerCreate.AllowedLogEndpointOptions },
		"service":                 func(b *RequestBodyConfig) *[]string { return &b.Service.AllowedLogEndpointOptions },
		"libpod_play_kube":        func(b *RequestBodyConfig) *[]string { return &b.LibpodPlayKube.AllowedLogEndpointOptions },
	} {
		for _, inProfile := range []bool{false, true} {
			mk := func(entry string) *Config {
				c := Defaults()
				c.Clients.Profiles = []ClientProfileConfig{{Name: "agent"}}
				body := &c.RequestBody
				if inProfile {
					body = &c.Clients.Profiles[0].RequestBody
				}
				*list(body) = []string{"gelf-address", entry}
				return &c
			}
			cfg := mk("splunk-url=https://user:s3cret@logs.internal/?k=s3cret")
			got := AdminProjection(cfg)
			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "s3cret") || !strings.Contains(string(raw), "logs.internal") {
				t.Errorf("%s, profile %t: projection carries the credential or lost the host: %s", name, inProfile, raw)
			}
			if raw, _ := json.Marshal(cfg); !strings.Contains(string(raw), "user:s3cret@") {
				t.Errorf("%s, profile %t: projection modified its input", name, inProfile)
			}
			if changes := PolicyChanges(got, AdminProjection(mk("splunk-url=https://user:guess@logs.internal/?k=guess"))); len(changes) != 0 {
				t.Errorf("%s, profile %t: a changed credential shows as %v", name, inProfile, changes)
			}
			for _, other := range []string{"splunk-url=https://user:s3cret@other.internal/?k=s3cret", "splunk-url"} {
				if changes := PolicyChanges(got, AdminProjection(mk(other))); len(changes) == 0 {
					t.Errorf("%s, profile %t: %q must show as a change", name, inProfile, other)
				}
			}
			// An address that can't be shown safely hides whole.
			if changes := PolicyChanges(AdminProjection(mk("syslog-address=udp://h/@a")), AdminProjection(mk("syslog-address=udp://h/@b"))); len(changes) != 0 {
				t.Errorf("%s, profile %t: an unshowable address shows as %v", name, inProfile, changes)
			}
		}
	}
}

func TestPolicyChangesOverProjectionIgnoreHeaderValuesButNotNames(t *testing.T) {
	t.Parallel()
	mk := func(h map[string]string) *Config {
		c := Defaults()
		c.OTLP.Headers = h
		return AdminProjection(&c)
	}
	same := PolicyChanges(mk(map[string]string{"Authorization": "a"}), mk(map[string]string{"Authorization": "b"}))
	if len(same) != 0 {
		t.Fatalf("changed header value reported: %v", same)
	}
	added := PolicyChanges(mk(map[string]string{"Authorization": "a"}), mk(map[string]string{"Authorization": "a", "X-New": "b"}))
	if len(added) != 1 || added[0].Path != "otlp.headers" {
		t.Fatalf("added header name not reported: %v", added)
	}
}
