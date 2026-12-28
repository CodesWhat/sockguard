package cmd

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

func TestTempStorageWarning(t *testing.T) {
	unwritable := func(string) error { return errors.New("read-only file system") }
	rules := func(rules ...config.RuleConfig) func(cfg *config.Config) {
		return func(cfg *config.Config) { cfg.Rules = rules }
	}
	allowAll := allowRule("*", "/**")

	tests := []struct {
		name  string
		setup func(cfg *config.Config)
		probe func(string) error
		// want is the affected_requests value, empty for no warning.
		want string
	}{
		{"reads only", rules(allowRule(http.MethodGet, "/**")), unwritable, ""},
		{"no rules", rules(), unwritable, ""},
		{"writable directory", rules(allowAll), probeTempStorage, ""},
		{"default request_body", rules(allowAll), unwritable, "builds, container archive uploads, plugin creates"},
		{"image load without a registry", rules(allowRule(http.MethodPost, "/images/load")), unwritable, ""},
		{"image load", func(cfg *config.Config) {
			cfg.Rules = []config.RuleConfig{allowRule(http.MethodPost, "/images/load")}
			cfg.RequestBody.ImageLoad.AllowUntagged = true
		}, unwritable, "image loads"},
		{"image import", func(cfg *config.Config) {
			cfg.Rules = []config.RuleConfig{allowRule(http.MethodPost, "/libpod/images/import")}
			cfg.RequestBody.ImagePull.AllowImports = true
		}, unwritable, "image imports"},
		{"archive of one named container", rules(allowRule(http.MethodPut, "/containers/web/archive")), unwritable, "container archive uploads"},
		{"build with nothing left to inspect", func(cfg *config.Config) {
			cfg.Rules = []config.RuleConfig{allowRule(http.MethodPost, "/build")}
			cfg.InsecureAllowBodyBlindWrites = true
			cfg.RequestBody.Build.AllowRunInstructions = true
			cfg.RequestBody.Build.AllowRemoteContext = true
		}, unwritable, ""},
		{"hold rule", rules(config.RuleConfig{Action: config.RuleActionHold, Match: config.MatchConfig{Method: http.MethodPost, Path: "/build"}}), unwritable, "builds"},
		{"denied ahead of the allow", rules(
			config.RuleConfig{Action: "deny", Match: config.MatchConfig{Method: "*", Path: "/build"}},
			allowRule(http.MethodPost, "/build"),
		), unwritable, ""},
		{"profile", func(cfg *config.Config) {
			cfg.Rules = []config.RuleConfig{allowRule(http.MethodGet, "/**")}
			cfg.Clients.Profiles = []config.ClientProfileConfig{{Name: "ci", Rules: []config.RuleConfig{allowRule(http.MethodPost, "/build")}}}
		}, unwritable, "builds"},
		{"top level unreachable behind a default profile", func(cfg *config.Config) {
			cfg.Rules = []config.RuleConfig{allowAll}
			cfg.Clients.DefaultProfile = "ro"
			cfg.Clients.Profiles = []config.ClientProfileConfig{{Name: "ro", Rules: []config.RuleConfig{allowRule(http.MethodGet, "/**")}}}
		}, unwritable, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			tc.setup(cfg)
			dir := t.TempDir()
			var out bytes.Buffer
			warnTempStorageUnwritable(cfg, slog.New(slog.NewTextHandler(&out, nil)), dir, tc.probe)
			got := out.String()
			if tc.want == "" {
				if got != "" {
					t.Fatalf("unexpected warning: %s", got)
				}
				return
			}
			want := `affected_requests=` + quoteIfSpaced(tc.want)
			if !strings.Contains(got, "level=WARN") || !strings.Contains(got, "directory="+dir) ||
				!strings.Contains(got, want) || !strings.Contains(got, "TMPDIR") {
				t.Fatalf("warning = %q, want %q for %s", got, want, dir)
			}
		})
	}
}

func quoteIfSpaced(value string) string {
	if strings.ContainsRune(value, ' ') {
		return `"` + value + `"`
	}
	return value
}

func TestProbeTempStorage(t *testing.T) {
	dir := t.TempDir()
	if err := probeTempStorage(dir); err != nil {
		t.Fatalf("writable directory: %v", err)
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Fatalf("probe left %v behind (%v)", left, err)
	}
	if err := probeTempStorage(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing directory probed as writable")
	}
}
