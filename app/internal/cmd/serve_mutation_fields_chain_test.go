package cmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// Loads the documented YAML and sends a create through the whole handler chain
// to a fake daemon.
func TestBuildServeHandlerSetContainerFields(t *testing.T) {
	cfg, err := config.LoadBytes([]byte(`
request_body:
  container_create:
    allowed_log_drivers: [json-file]
mutations:
  rules:
    - id: agent-containers
      surfaces: [container_create]
      set_container_fields:
        user: "1000:1000"
        network_mode: agents
        security_opt: ["no-new-privileges:true"]
        restart_policy: { name: on-failure, maximum_retry_count: 3 }
        log_config: { type: json-file, config: { max-size: 10m } }
        cgroup_parent: /agents
`))
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	var received []byte
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"Id":"abc"}`)
	})
	cfg.Upstream.Socket = shortSocketPath(t, "mutation-fields")
	cfg.Health.Enabled = false
	cfg.Log.AccessLog = false
	if err := config.Validate(cfg); err != nil {
		t.Fatalf("validate: %v", err)
	}
	rules, err := compileRuleConfigsForTest([]config.RuleConfig{allowRule(http.MethodPost, "/containers/create")})
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}
	var handler http.Handler = upstream
	for _, layer := range buildServeHandlerLayers(cfg, newDiscardLogger(), nil, rules, newServeTestDeps(), nil) {
		handler = layer.with(handler)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1.53/containers/create", strings.NewReader(
		`{"Image":"alpine:3.21","User":"0","HostConfig":{"NetworkMode":"bridge","SecurityOpt":null},"NetworkingConfig":{"EndpointsConfig":{"bridge":{}}}}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	want := `{"HostConfig":{"CgroupParent":"/agents","LogConfig":{"Config":{"max-size":"10m"},"Type":"json-file"},"NetworkMode":"agents","RestartPolicy":{"MaximumRetryCount":3,"Name":"on-failure"},"SecurityOpt":["no-new-privileges:true"]},"Image":"alpine:3.21","NetworkingConfig":{"EndpointsConfig":{}},"User":"1000:1000"}`
	if string(received) != want {
		t.Fatalf("daemon received\n got: %s\nwant: %s", received, want)
	}
}

func TestBuildServeHandlerSetContainerFieldsLibpod(t *testing.T) {
	cfg, err := config.LoadBytes([]byte(`
request_body:
  libpod_container_create:
    allowed_log_drivers: [k8s-file]
mutations:
  rules:
    - id: agent-containers
      surfaces: [container_create, libpod_container_create]
      set_container_fields:
        user: "1000:1000"
        network_mode: agents
        security_opt: ["no-new-privileges:true"]
        restart_policy: { name: on-failure, maximum_retry_count: 3 }
        log_config: { type: k8s-file, config: { max-size: 10m } }
        cgroup_parent: /agents
`))
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	var received []byte
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"Id":"abc"}`)
	})
	cfg.Upstream.Socket = shortSocketPath(t, "libpod-fields")
	cfg.Health.Enabled = false
	cfg.Log.AccessLog = false
	if err := config.Validate(cfg); err != nil {
		t.Fatalf("validate: %v", err)
	}
	rules, err := compileRuleConfigsForTest([]config.RuleConfig{allowRule(http.MethodPost, "/libpod/containers/create")})
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}
	var handler http.Handler = upstream
	for _, layer := range buildServeHandlerLayers(cfg, newDiscardLogger(), nil, rules, newServeTestDeps(), nil) {
		handler = layer.with(handler)
	}

	req := httptest.NewRequest(http.MethodPost, "/v5.8.0/libpod/containers/create", strings.NewReader(
		`{"image":"alpine:3.21","systemd":"false","User":"0","netns":{"nsmode":"private"},"Networks":{"podman":{}}}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	want := `{"Networks":{"agents":{}},"cgroup_parent":"/agents","image":"alpine:3.21","log_configuration":{"driver":"k8s-file","size":10000000},"netns":{"nsmode":"bridge"},"no_new_privileges":true,"restart_policy":"on-failure","restart_tries":3,"systemd":"false","user":"1000:1000"}`
	if string(received) != want {
		t.Fatalf("daemon received\n got: %s\nwant: %s", received, want)
	}
}
