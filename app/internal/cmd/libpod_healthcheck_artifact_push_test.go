package cmd

import (
	"net/http"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// GET /libpod/containers/{name}/healthcheck makes Podman run the container's
// healthcheck command inside the container, so it is classed with the
// uninspected exec routes: a rule that reaches it needs
// insecure_allow_body_blind_writes, even though its method is a read.
func TestValidateRefusesLibpodHealthcheckWithoutBlindWriteAck(t *testing.T) {
	for _, path := range []string{"/libpod/containers/**", "/libpod/containers/*/healthcheck", "/libpod/**"} {
		t.Run(path, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Rules = []config.RuleConfig{
				{Match: config.MatchConfig{Method: http.MethodGet, Path: path}, Action: "allow"},
				{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
			}
			cfg.InsecureAllowReadExfiltration = true

			err := errorFromValidate(t, &cfg)
			if !strings.Contains(err.Error(), "GET /libpod/containers/") || !strings.Contains(err.Error(), "healthcheck") ||
				!strings.Contains(err.Error(), "insecure_allow_body_blind_writes=true") {
				t.Fatalf("error = %q, want the healthcheck route named with the blind-write acknowledgment demanded", err)
			}

			cfg.InsecureAllowBodyBlindWrites = true
			if _, err := validateAndCompileRules(&cfg); err != nil {
				t.Fatalf("validateAndCompileRules() error = %v once acknowledged, want nil", err)
			}
		})
	}
}

func TestValidateAllowsNarrowLibpodContainerReadsWithoutBlindWriteAck(t *testing.T) {
	cfg := config.Defaults()
	cfg.Rules = []config.RuleConfig{
		{Match: config.MatchConfig{Method: http.MethodGet, Path: "/libpod/containers/json"}, Action: "allow"},
		{Match: config.MatchConfig{Method: http.MethodGet, Path: "/libpod/containers/*/json"}, Action: "allow"},
		{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
	}
	if _, err := validateAndCompileRules(&cfg); err != nil {
		t.Fatalf("validateAndCompileRules() error = %v, want nil for list and inspect reads", err)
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

// A GET route is skipped by the write-route classification, so a read with an
// execution side effect is pinned here: it has to sit in a layer the proxy
// enforces, not only in the catalog.
func TestKnownSideEffectReadRoutesAreClassified(t *testing.T) {
	routes, err := loadKnownAPIRoutes()
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	sideEffectReads := []string{"GET /libpod/containers/{name:.*}/healthcheck"}
	for _, key := range sideEffectReads {
		found := false
		for _, route := range routes {
			if route.Method+" "+route.Path != key {
				continue
			}
			found = true
			if layer := classifyWriteRoute(route); layer == "" {
				t.Errorf("%s is a read with an execution side effect and no layer classifies it", key)
			}
		}
		if !found {
			t.Errorf("%s is not in the route catalog", key)
		}
	}
}
