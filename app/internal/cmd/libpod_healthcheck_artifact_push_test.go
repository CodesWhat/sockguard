package cmd

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

// GET /libpod/containers/{name}/healthcheck makes Podman run the container's
// healthcheck command, but it is only a startup warning: a broad
// GET /libpod/containers/** rule keeps validating without any acknowledgment.
func TestBroadLibpodContainerReadsStillValidateWithoutAck(t *testing.T) {
	for _, path := range []string{"/libpod/containers/**", "/libpod/**"} {
		cfg := config.Defaults()
		cfg.Rules = []config.RuleConfig{
			{Match: config.MatchConfig{Method: http.MethodGet, Path: path}, Action: "allow"},
			{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
		}
		cfg.InsecureAllowReadExfiltration = true
		if _, err := validateAndCompileRules(&cfg); err != nil {
			t.Fatalf("%s: validateAndCompileRules() error = %v, want nil", path, err)
		}
	}
}

func healthcheckWarnLog(t *testing.T, rules []config.RuleConfig, profileRules []config.RuleConfig) string {
	t.Helper()
	compiled, err := compileConfiguredRules(rules)
	if err != nil {
		t.Fatalf("compileConfiguredRules: %v", err)
	}
	cfg := config.Defaults()
	cfg.Rules = rules
	profiles := map[string]filter.Policy{}
	if profileRules != nil {
		cfg.Clients.Profiles = []config.ClientProfileConfig{{Name: "reader", Rules: profileRules}}
		profileCompiled, err := compileConfiguredRules(profileRules)
		if err != nil {
			t.Fatalf("compileConfiguredRules: %v", err)
		}
		profiles["reader"] = filter.Policy{Rules: profileCompiled}
	}
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	warnLibpodHealthcheckOnce(&cfg, compiled, profiles, logger, &sync.Once{})
	return buf.String()
}

func TestWarnsWhenRulesReachLibpodHealthcheck(t *testing.T) {
	broad := []config.RuleConfig{
		{Match: config.MatchConfig{Method: http.MethodGet, Path: "/libpod/containers/**"}, Action: "allow"},
	}
	log := healthcheckWarnLog(t, broad, nil)
	if !strings.Contains(log, "level=WARN") || !strings.Contains(log, "/libpod/containers/{name}/healthcheck") ||
		!strings.Contains(log, "healthcheck command inside the container") {
		t.Fatalf("warning missing the route or reason; log: %q", log)
	}

	profile := healthcheckWarnLog(t, nil, broad)
	if !strings.Contains(profile, "reader: GET ") {
		t.Fatalf("warning did not name the profile; log: %q", profile)
	}
}

func TestNoHealthcheckWarningWhenUnreachable(t *testing.T) {
	denied := []config.RuleConfig{
		{Match: config.MatchConfig{Method: http.MethodGet, Path: "/libpod/containers/**/healthcheck"}, Action: "deny"},
		{Match: config.MatchConfig{Method: http.MethodGet, Path: "/libpod/containers/**"}, Action: "allow"},
	}
	narrow := []config.RuleConfig{
		{Match: config.MatchConfig{Method: http.MethodGet, Path: "/libpod/containers/*/json"}, Action: "allow"},
	}
	for name, rules := range map[string][]config.RuleConfig{"denied ahead of allow": denied, "narrow reads": narrow} {
		if log := healthcheckWarnLog(t, rules, nil); log != "" {
			t.Fatalf("%s: unexpected warning: %q", name, log)
		}
	}
}

// POST /libpod/artifacts/{name}/push sends artifact content to a registry the
// caller names, the same exposure as image and manifest pushes.
func TestValidateRefusesLibpodArtifactPushWithoutExfiltrationAck(t *testing.T) {
	for _, path := range []string{"/libpod/artifacts/**", "/libpod/artifacts/*/push", "/libpod/artifacts/team/*/push"} {
		t.Run(path, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Rules = []config.RuleConfig{
				{Match: config.MatchConfig{Method: http.MethodPost, Path: path}, Action: "allow"},
				{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
			}

			err := errorFromValidate(t, &cfg)
			if !strings.Contains(err.Error(), "POST /libpod/artifacts/") || !strings.Contains(err.Error(), "/push") ||
				!strings.Contains(err.Error(), "insecure_allow_read_exfiltration") {
				t.Fatalf("error = %q, want the artifact push named with the read-exfiltration acknowledgment demanded", err)
			}

			cfg.InsecureAllowReadExfiltration = true
			if _, err := validateAndCompileRules(&cfg); err != nil {
				t.Fatalf("validateAndCompileRules() error = %v once acknowledged, want nil", err)
			}
		})
	}
}
