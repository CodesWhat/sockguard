package cmd

import (
	"bytes"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

func routeWarnLog(t *testing.T, cfg *config.Config) string {
	t.Helper()
	var buf bytes.Buffer
	warnIfRulesAdmitDebugOrBuildkitControlRoutes(cfg, slog.New(slog.NewTextHandler(&buf, nil)))
	return buf.String()
}

func warnOnlyAllow(method, path string) config.RuleConfig {
	return config.RuleConfig{Match: config.MatchConfig{Method: method, Path: path}, Action: "allow"}
}

func TestDerivedRouteWarningsCoverTheThirteenRows(t *testing.T) {
	got := map[string]string{}
	for _, w := range derivedRouteWarnings() {
		got[w.method+" "+w.path] = w.exposes
	}
	if len(got) != 13 {
		t.Fatalf("derivedRouteWarnings() has %d rows, want 13: %v", len(got), got)
	}
	for _, key := range []string{"GET /debug/pprof/cmdline", "GET /debug/pprof/profile", "GET /debug/pprof/symbol", "GET /debug/pprof/trace", "POST /debug/pprof/symbol"} {
		if got[key] != pprofExposes {
			t.Errorf("%s: exposes %q, want pprof wording", key, got[key])
		}
	}
	if got["POST /moby.buildkit.v1.Control/Prune"] != buildkitControlExposes {
		t.Errorf("Control/Prune exposes %q, want BuildKit wording", got["POST /moby.buildkit.v1.Control/Prune"])
	}
}

func TestWarnsWhenARuleAdmitsOnlyOnePprofRoute(t *testing.T) {
	cfg := config.Defaults()
	cfg.Rules = []config.RuleConfig{
		warnOnlyAllow(http.MethodGet, "/version"),
		warnOnlyAllow(http.MethodGet, "/debug/pprof/profile"),
	}
	log := routeWarnLog(t, &cfg)
	want := "rules[1] allows GET /debug/pprof/profile, which exposes daemon profiling and runtime data; make sure that's intended"
	if !strings.Contains(log, want) {
		t.Fatalf("log missing %q:\n%s", want, log)
	}
	if strings.Count(log, "level=WARN") != 1 {
		t.Fatalf("want exactly one warning, got:\n%s", log)
	}
}

func TestWarnsWhenARuleAdmitsOnlyOneBuildkitControlMethod(t *testing.T) {
	cfg := config.Defaults()
	cfg.Rules = []config.RuleConfig{warnOnlyAllow(http.MethodPost, "/moby.buildkit.v1.Control/Prune")}
	log := routeWarnLog(t, &cfg)
	if !strings.Contains(log, "rules[0] allows POST /moby.buildkit.v1.Control/Prune, which is a direct BuildKit Control gRPC route") ||
		!strings.Contains(log, "make sure that's intended") {
		t.Fatalf("missing BuildKit warning:\n%s", log)
	}
	if strings.Count(log, "level=WARN") != 1 {
		t.Fatalf("want exactly one warning, got:\n%s", log)
	}
}

func TestWarnsForProfileRulesAndHolds(t *testing.T) {
	cfg := config.Defaults()
	cfg.Clients.Profiles = []config.ClientProfileConfig{{Name: "ops", Rules: []config.RuleConfig{
		{Match: config.MatchConfig{Method: http.MethodPost, Path: "/debug/pprof/symbol"}, Action: config.RuleActionHold},
	}}}
	log := routeWarnLog(t, &cfg)
	if !strings.Contains(log, "clients.profiles[0].rules[0] holds for approval POST /debug/pprof/symbol") {
		t.Fatalf("missing profile hold warning:\n%s", log)
	}
}

func TestNoRouteWarningWhenRulesDoNotAdmitThem(t *testing.T) {
	cfg := config.Defaults()
	cfg.Rules = []config.RuleConfig{
		{Match: config.MatchConfig{Method: "*", Path: "/debug/**"}, Action: "deny"},
		{Match: config.MatchConfig{Method: "*", Path: "/moby.buildkit.v1.Control/**"}, Action: "deny"},
		warnOnlyAllow(http.MethodGet, "/**"),
		warnOnlyAllow(http.MethodPost, "/**"),
		warnOnlyAllow(http.MethodGet, "/containers/json"),
		warnOnlyAllow(http.MethodPost, "/debug/pprof/profile"),
	}
	if log := routeWarnLog(t, &cfg); log != "" {
		t.Fatalf("unexpected warning:\n%s", log)
	}
}

func TestRouteWarningsNeverRefuseAValidConfig(t *testing.T) {
	cfg := config.Defaults()
	// The acknowledgments a config admitting these routes already needs. The
	// warning adds no refusal on top of them.
	cfg.InsecureAllowReadExfiltration = true
	cfg.InsecureAcceptOpaqueBuildkitTunnels = true //nolint:staticcheck // SA1019: exercising the deprecated flag intentionally
	cfg.Rules = []config.RuleConfig{
		warnOnlyAllow(http.MethodGet, "/debug/pprof/profile"),
		warnOnlyAllow(http.MethodPost, "/moby.buildkit.v1.Control/Info"),
		{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
	}
	if _, err := validateAndCompileRules(&cfg); err != nil {
		t.Fatalf("validateAndCompileRules() error = %v, want nil", err)
	}
	if log := routeWarnLog(t, &cfg); strings.Count(log, "level=WARN") != 2 {
		t.Fatalf("want two warnings, got:\n%s", log)
	}
}

func TestRunValidateWarnsAndPassesForWarnOnlyRoutes(t *testing.T) {
	clearSockguardEnv(t)
	cfgPath := filepath.Join(t.TempDir(), "sockguard.yaml")
	yaml := `
listen:
  socket: /tmp/sockguard.sock
upstream:
  socket: /var/run/docker.sock
insecure_allow_read_exfiltration: true
insecure_accept_opaque_buildkit_tunnels: true
rules:
  - match: { method: POST, path: "/debug/pprof/symbol" }
    action: allow
  - match: { method: POST, path: "/moby.buildkit.v1.Control/Status" }
    action: allow
  - match: { method: "*", path: "/**" }
    action: deny
`
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	oldCfgFile := cfgFile
	cfgFile = cfgPath
	t.Cleanup(func() { cfgFile = oldCfgFile })

	var out, errOut bytes.Buffer
	command := &cobra.Command{Use: "validate"}
	command.SetOut(&out)
	command.SetErr(&errOut)
	if err := runValidate(command, nil); err != nil {
		t.Fatalf("runValidate() error = %v, want nil", err)
	}
	if !strings.Contains(out.String(), "validation passed") {
		t.Fatalf("validation did not pass:\n%s", out.String())
	}
	for _, want := range []string{"rules[0] allows POST /debug/pprof/symbol", "rules[1] allows POST /moby.buildkit.v1.Control/Status"} {
		if !strings.Contains(errOut.String(), want) {
			t.Fatalf("stderr missing %q:\n%s", want, errOut.String())
		}
	}
}
