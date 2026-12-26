package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// TestServeChainImagePullHoldsAllowedPlatforms sends version-prefixed pulls
// through the production handler chain, with the list on the default policy
// or on the client profile the request lands in, and counts what reaches the
// daemon.
func TestServeChainImagePullHoldsAllowedPlatforms(t *testing.T) {
	const (
		compat = "/v1.45/images/create?fromImage=docker.io%2Flibrary%2Fbusybox&tag=latest"
		libpod = "/v5.0.0/libpod/images/pull?reference=docker.io%2Flibrary%2Fbusybox"
	)
	rules := []config.RuleConfig{
		{Match: config.MatchConfig{Method: http.MethodPost, Path: "/images/create"}, Action: "allow"},
		{Match: config.MatchConfig{Method: http.MethodPost, Path: "/libpod/images/pull"}, Action: "allow"},
		{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
	}
	for _, profile := range []bool{false, true} {
		name := "default policy"
		if profile {
			name = "client profile"
		}
		t.Run(name, func(t *testing.T) {
			var pulls atomic.Int32
			daemon := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch apipath.NormalizePath(r.URL.Path) {
				case "/version":
					_ = json.NewEncoder(w).Encode(engineChainVersion(true))
				case "/images/create", "/libpod/images/pull":
					pulls.Add(1)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			})
			addr := newEngineChain(t, "img-platform", daemon, func(cfg *config.Config) {
				cfg.Rules = rules
				body := cfg.RequestBody
				body.ImagePull.AllowedPlatforms = []string{"linux/amd64"}
				if !profile {
					cfg.RequestBody = body
					return
				}
				cfg.Clients.Profiles = []config.ClientProfileConfig{{Name: "amd", Rules: rules, RequestBody: body}}
				cfg.Clients.DefaultProfile = "amd"
			})

			for _, tt := range []struct {
				target  string
				allowed bool
			}{
				{compat + "&platform=linux%2Famd64", true},
				{compat, true},
				{compat + "&platform=linux%2Farm64", false},
				{libpod + "&os=linux&arch=amd64&variant=", true},
				{libpod + "&OS=linux&Arch=arm64", false},
			} {
				req, err := http.NewRequest(http.MethodPost, "http://"+addr+tt.target, nil)
				if err != nil {
					t.Fatalf("new request: %v", err)
				}
				before := pulls.Load()
				resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
				if err != nil {
					t.Fatalf("POST %s: %v", tt.target, err)
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()

				want, wantPulls := http.StatusForbidden, int32(0)
				if tt.allowed {
					want, wantPulls = http.StatusOK, 1
				}
				if resp.StatusCode != want || pulls.Load()-before != wantPulls {
					t.Errorf("POST %s: status = %d, daemon pulls = %d, want %d and %d; body: %s",
						tt.target, resp.StatusCode, pulls.Load()-before, want, wantPulls, strings.TrimSpace(string(body)))
				}
			}
		})
	}
}
