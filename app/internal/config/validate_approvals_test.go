package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// approvalsReadyConfig is a config with a hold rule, approvals enabled and a
// unix admin listener, which is the minimum that validates.
func approvalsReadyConfig() Config {
	cfg := Defaults()
	cfg.Approvals.Enabled = true
	cfg.Admin.Enabled = true
	cfg.Admin.Listen.Socket = "/run/sockguard-admin.sock"
	cfg.Rules = []RuleConfig{
		{Match: MatchConfig{Method: "POST", Path: "/containers/create"}, Action: RuleActionHold, Reason: "new containers need an operator"},
		{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
	}
	return cfg
}

func TestApprovalsDefaults(t *testing.T) {
	got := Defaults().Approvals
	want := ApprovalsConfig{
		Enabled:       false,
		Wait:          "30s",
		AskTTL:        "10m",
		GrantTTL:      "5m",
		MaxPending:    4,
		MaxNewPerHour: 20,
		MaxBodyBytes:  65536,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Approvals defaults = %+v, want %+v", got, want)
	}
	cfg := Defaults()
	if err := Validate(&cfg); err != nil {
		t.Fatalf("default config must validate: %v", err)
	}
}

func TestValidateApprovalsHoldRules(t *testing.T) {
	tlsComplete := ListenTLSConfig{CertFile: "c.pem", KeyFile: "k.pem", ClientCAFile: "ca.pem"}
	tests := []struct {
		name   string
		mutate func(*Config)
		want   string // substring; empty means valid
	}{
		{"unix admin socket", func(*Config) {}, ""},
		{"mutual TLS admin address", func(c *Config) {
			c.Admin.Listen = AdminListenConfig{ListenConfig: ListenConfig{Address: "127.0.0.1:2377", TLS: tlsComplete}}
		}, ""},
		{"hold with approvals disabled", func(c *Config) { c.Approvals.Enabled = false }, "rule 1: action hold requires approvals.enabled: true"},
		{"hold in a profile with approvals disabled", func(c *Config) {
			c.Approvals.Enabled = false
			c.Rules = []RuleConfig{{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"}}
			c.Clients.Profiles = []ClientProfileConfig{{
				Name:  "ci",
				Rules: []RuleConfig{{Match: MatchConfig{Method: "POST", Path: "/containers/create"}, Action: RuleActionHold}, {Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"}},
			}}
		}, "clients.profiles[0].rules[0]: action hold requires approvals.enabled: true"},
		{"approvals enabled with admin disabled", func(c *Config) { c.Admin.Enabled = false }, "approvals.enabled requires admin.enabled: true"},
		{"in-band admin", func(c *Config) { c.Admin.Listen = AdminListenConfig{} }, "requires a dedicated admin.listen"},
		{"plaintext loopback tcp admin", func(c *Config) {
			c.Admin.Listen = AdminListenConfig{ListenConfig: ListenConfig{Address: "127.0.0.1:2377"}}
		}, "mutual TLS"},
		{"plaintext tcp admin with every insecure flag", func(c *Config) {
			c.Admin.Listen = AdminListenConfig{
				ListenConfig:          ListenConfig{Address: "10.0.0.5:2377", InsecureAllowPlainTCP: true, InsecureAllowUnauthenticatedClients: true},
				InsecureAllowWideOpen: true,
			}
		}, "mutual TLS"},
		{"insecure flag on a unix admin listener", func(c *Config) {
			c.Admin.Listen.InsecureAllowPlainTCP = true
		}, "does not allow any admin.listen.insecure_* flag"},
		{"wide open flag on an mtls admin listener", func(c *Config) {
			c.Admin.Listen = AdminListenConfig{ListenConfig: ListenConfig{Address: "127.0.0.1:2377", TLS: tlsComplete}, InsecureAllowWideOpen: true}
		}, "does not allow any admin.listen.insecure_* flag"},
		{"abstract admin socket with @", func(c *Config) { c.Admin.Listen.Socket = "@sockguard-admin" }, "filesystem path"},
		{"abstract admin socket with a leading NUL", func(c *Config) { c.Admin.Listen.Socket = "\x00sockguard-admin" }, "filesystem path"},
		{"admin path under the approvals root", func(c *Config) { c.Admin.Path = "/admin/approvals/validate" }, "admin.path must not equal or sit under /admin/approvals"},
		{"policy version path equals the approvals root", func(c *Config) { c.Admin.PolicyVersionPath = "/admin/approvals" }, "admin.policy_version_path must not equal or sit under /admin/approvals"},
		{"policy diff path cleaned into the approvals root", func(c *Config) { c.Admin.PolicyDiffPath = "/admin/x/../approvals/" }, "admin.policy_diff_path must not equal or sit under /admin/approvals"},
		{"sibling path is fine", func(c *Config) { c.Admin.Path = "/admin/approvals-validate" }, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := approvalsReadyConfig()
			tt.mutate(&cfg)
			err := ValidateStructural(&cfg)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("ValidateStructural() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("ValidateStructural() = %v, want error containing %q", err, tt.want)
			}
		})
	}
}

func TestValidateApprovalsBounds(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*ApprovalsConfig)
		want   string
	}{
		{"wait zero", func(c *ApprovalsConfig) { c.Wait = "0s" }, ""},
		{"wait ceiling", func(c *ApprovalsConfig) { c.Wait = "55s" }, ""},
		{"wait above ceiling", func(c *ApprovalsConfig) { c.Wait = "56s" }, "approvals.wait must be a duration between 0s and 55s"},
		{"wait negative", func(c *ApprovalsConfig) { c.Wait = "-1s" }, "approvals.wait"},
		{"wait unparseable", func(c *ApprovalsConfig) { c.Wait = "soon" }, "approvals.wait"},
		{"ask ttl floor", func(c *ApprovalsConfig) { c.AskTTL = "1m" }, ""},
		{"ask ttl below floor", func(c *ApprovalsConfig) { c.AskTTL = "59s" }, "approvals.ask_ttl"},
		{"ask ttl above ceiling", func(c *ApprovalsConfig) { c.AskTTL = "61m" }, "approvals.ask_ttl"},
		{"grant ttl floor", func(c *ApprovalsConfig) { c.GrantTTL = "30s" }, ""},
		{"grant ttl below floor", func(c *ApprovalsConfig) { c.GrantTTL = "29s" }, "approvals.grant_ttl"},
		{"grant ttl above ceiling", func(c *ApprovalsConfig) { c.GrantTTL = "2h" }, "approvals.grant_ttl"},
		{"max pending ceiling", func(c *ApprovalsConfig) { c.MaxPending = 16 }, ""},
		{"max pending zero", func(c *ApprovalsConfig) { c.MaxPending = 0 }, "approvals.max_pending must be between 1 and 16"},
		{"max pending above ceiling", func(c *ApprovalsConfig) { c.MaxPending = 17 }, "approvals.max_pending must be between 1 and 16"},
		{"max new per hour ceiling", func(c *ApprovalsConfig) { c.MaxNewPerHour = 240 }, ""},
		{"max new per hour zero", func(c *ApprovalsConfig) { c.MaxNewPerHour = 0 }, "approvals.max_new_per_hour"},
		{"max new per hour above ceiling", func(c *ApprovalsConfig) { c.MaxNewPerHour = 241 }, "approvals.max_new_per_hour"},
		{"max body floor", func(c *ApprovalsConfig) { c.MaxBodyBytes = 1024 }, ""},
		{"max body ceiling", func(c *ApprovalsConfig) { c.MaxBodyBytes = 1 << 20 }, ""},
		{"max body below floor", func(c *ApprovalsConfig) { c.MaxBodyBytes = 1023 }, "approvals.max_body_bytes"},
		{"max body above ceiling", func(c *ApprovalsConfig) { c.MaxBodyBytes = 1<<20 + 1 }, "approvals.max_body_bytes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := approvalsReadyConfig()
			tt.mutate(&cfg.Approvals)
			err := ValidateStructural(&cfg)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("ValidateStructural() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("ValidateStructural() = %v, want error containing %q", err, tt.want)
			}
		})
	}

	t.Run("disabled block is not bound-checked", func(t *testing.T) {
		cfg := Defaults()
		cfg.Approvals.Wait = "soon"
		cfg.Approvals.MaxPending = 99
		if err := Validate(&cfg); err != nil {
			t.Fatalf("Validate() = %v, want nil for a disabled block", err)
		}
	})
}

func TestApprovalsConfigDurations(t *testing.T) {
	c := Defaults().Approvals
	wait, err := c.ParsedWait()
	if err != nil || wait.String() != "30s" {
		t.Fatalf("ParsedWait = %v, %v", wait, err)
	}
	ask, err := c.ParsedAskTTL()
	if err != nil || ask.String() != "10m0s" {
		t.Fatalf("ParsedAskTTL = %v, %v", ask, err)
	}
	grant, err := c.ParsedGrantTTL()
	if err != nil || grant.String() != "5m0s" {
		t.Fatalf("ParsedGrantTTL = %v, %v", grant, err)
	}
}

func TestApprovalsLoadStrictDecode(t *testing.T) {
	const holdRules = `
rules:
  - match: { method: POST, path: "/containers/create" }
    action: hold
  - match: { method: "*", path: "/**" }
    action: deny
`
	t.Run("keys load", func(t *testing.T) {
		cfg, err := LoadBytes([]byte(`
approvals:
  enabled: true
  wait: 20s
  ask_ttl: 15m
  grant_ttl: 2m
  max_pending: 8
  max_new_per_hour: 40
  max_body_bytes: 2048
` + holdRules))
		if err != nil {
			t.Fatalf("LoadBytes error = %v", err)
		}
		want := ApprovalsConfig{Enabled: true, Wait: "20s", AskTTL: "15m", GrantTTL: "2m", MaxPending: 8, MaxNewPerHour: 40, MaxBodyBytes: 2048}
		if !reflect.DeepEqual(cfg.Approvals, want) {
			t.Fatalf("Approvals = %+v, want %+v", cfg.Approvals, want)
		}
		if cfg.Rules[0].Action != RuleActionHold {
			t.Fatalf("rule 1 action = %q, want hold", cfg.Rules[0].Action)
		}
	})

	t.Run("unknown key is rejected", func(t *testing.T) {
		_, err := LoadBytes([]byte("approvals:\n  enabled: true\n  waite: 20s\n"))
		if err == nil || !strings.Contains(err.Error(), "approvals") {
			t.Fatalf("LoadBytes error = %v, want an approvals decode error", err)
		}
	})

	t.Run("mistyped value is rejected", func(t *testing.T) {
		_, err := LoadBytes([]byte("approvals:\n  enabled: true\n  max_pending: many\n"))
		if err == nil || !strings.Contains(err.Error(), "approvals") {
			t.Fatalf("LoadBytes error = %v, want an approvals decode error", err)
		}
	})

	for field, value := range map[string]string{
		"max_pending":      "8.5",
		"max_new_per_hour": "20.5",
		"max_body_bytes":   "65536.5",
	} {
		t.Run("fractional "+field, func(t *testing.T) {
			config := "approvals:\n  " + field + ": " + value + "\n"
			_, err := LoadBytes([]byte(config))
			if err == nil || !strings.Contains(err.Error(), field) {
				t.Fatalf("LoadBytes error = %v, want a decode error for %s", err, field)
			}
		})
	}

	t.Run("env override still applies", func(t *testing.T) {
		t.Setenv("SOCKGUARD_APPROVALS_ENABLED", "true")
		t.Setenv("SOCKGUARD_APPROVALS_MAX_PENDING", "9")
		cfg, err := Load("/nonexistent-so-defaults-and-env-only.yaml")
		if err != nil {
			t.Fatalf("Load error = %v", err)
		}
		if !cfg.Approvals.Enabled || cfg.Approvals.MaxPending != 9 {
			t.Fatalf("Approvals = %+v, want enabled with max_pending 9", cfg.Approvals)
		}
	})
}

func TestValidateApprovalsWebhook(t *testing.T) {
	secretDir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(secretDir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good", strings.Repeat("k", 32))
	short := write("short", "tooshort")

	tests := []struct {
		name    string
		hook    ApprovalsWebhookConfig
		enabled bool
		want    string
	}{
		{"unset", ApprovalsWebhookConfig{}, true, ""},
		{"https", ApprovalsWebhookConfig{URL: "https://hooks.example.com/x", SecretFile: good}, true, ""},
		{"loopback http", ApprovalsWebhookConfig{URL: "http://127.0.0.1:9000/x", SecretFile: good}, true, ""},
		{"remote http", ApprovalsWebhookConfig{URL: "http://hooks.example.com/x", SecretFile: good}, true, "approvals.webhook.url must use https"},
		{"credentials in url", ApprovalsWebhookConfig{URL: "https://u:p@hooks.example.com/x", SecretFile: good}, true, "approvals.webhook.url must not contain credentials"},
		{"relative url", ApprovalsWebhookConfig{URL: "hooks.example.com/x", SecretFile: good}, true, "approvals.webhook.url must be an absolute URL"},
		{"url without secret", ApprovalsWebhookConfig{URL: "https://hooks.example.com/x"}, true, "approvals.webhook.secret_file is required"},
		{"secret without url", ApprovalsWebhookConfig{SecretFile: good}, true, "approvals.webhook.url is required"},
		{"missing secret file", ApprovalsWebhookConfig{URL: "https://hooks.example.com/x", SecretFile: filepath.Join(secretDir, "absent")}, true, "approvals.webhook.secret_file"},
		{"short secret file", ApprovalsWebhookConfig{URL: "https://hooks.example.com/x", SecretFile: short}, true, "approvals.webhook.secret_file must hold at least 32 bytes"},
		{"approvals disabled", ApprovalsWebhookConfig{URL: "https://hooks.example.com/x", SecretFile: good}, false, "approvals.webhook requires approvals.enabled"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := approvalsReadyConfig()
			cfg.Approvals.Enabled = tt.enabled
			if !tt.enabled {
				cfg.Rules = []RuleConfig{{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"}}
			}
			cfg.Approvals.Webhook = tt.hook
			err := Validate(&cfg)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("Validate error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate error = %v, want containing %q", err, tt.want)
			}
		})
	}

	t.Run("structural validation never opens the secret file", func(t *testing.T) {
		cfg := approvalsReadyConfig()
		cfg.Approvals.Webhook = ApprovalsWebhookConfig{URL: "https://hooks.example.com/x", SecretFile: filepath.Join(secretDir, "absent")}
		if err := ValidateStructural(&cfg); err != nil {
			t.Fatalf("ValidateStructural error = %v, want the file left unread", err)
		}
	})
}

func TestApprovalsWebhookLoadStrictDecode(t *testing.T) {
	t.Run("keys load", func(t *testing.T) {
		cfg, err := LoadBytes([]byte("approvals:\n  webhook:\n    url: https://hooks.example.com/x\n    secret_file: /run/secrets/hook\n"))
		if err != nil {
			t.Fatalf("LoadBytes error = %v", err)
		}
		want := ApprovalsWebhookConfig{URL: "https://hooks.example.com/x", SecretFile: "/run/secrets/hook"}
		if cfg.Approvals.Webhook != want {
			t.Fatalf("Webhook = %+v, want %+v", cfg.Approvals.Webhook, want)
		}
	})
	t.Run("unknown key is rejected", func(t *testing.T) {
		_, err := LoadBytes([]byte("approvals:\n  webhook:\n    urls: https://hooks.example.com/x\n"))
		if err == nil || !strings.Contains(err.Error(), "approvals") {
			t.Fatalf("LoadBytes error = %v, want an approvals decode error", err)
		}
	})
}
