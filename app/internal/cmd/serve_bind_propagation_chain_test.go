package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"sync"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// bindPropagationChainDaemon answers GET /version as dockerd (or Podman), GET /info with a
// fixed DockerRootDir (or an error), and records every other request it gets.
type bindPropagationChainDaemon struct {
	podman     bool
	infoStatus int

	mu        sync.Mutex
	infoCalls int
	seen      []string
}

func (d *bindPropagationChainDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	normPath := apipath.NormalizePath(r.URL.Path)
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && normPath == "/version":
		_ = json.NewEncoder(w).Encode(engineChainVersion(d.podman))
		return
	case r.Method == http.MethodGet && normPath == "/info":
		d.mu.Lock()
		d.infoCalls++
		d.mu.Unlock()
		if d.infoStatus != 0 {
			w.WriteHeader(d.infoStatus)
			return
		}
		_, _ = w.Write([]byte(`{"DockerRootDir":"/var/lib/docker","CgroupVersion":"2"}`))
		return
	}
	_, _ = io.Copy(io.Discard, r.Body)
	d.mu.Lock()
	d.seen = append(d.seen, r.Method+" "+normPath)
	d.mu.Unlock()
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write([]byte(`{"Id":"x"}`))
}

func (d *bindPropagationChainDaemon) state() (int, []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.infoCalls, slices.Clone(d.seen)
}

// TestServeChainBindPropagation sends binds through the production chain with
// allowed_bind_propagation set globally or on the default client profile. It
// pins that dockerd's rslave default inside the daemon root is read from
// GET /info on the upstream, that a failed read refuses the create with a 502
// before it reaches the daemon, and that a profile's list replaces the
// global one in both directions.
func TestServeChainBindPropagation(t *testing.T) {
	type gates = config.RequestBodyConfig
	private := func(body *gates) {
		body.ContainerCreate.AllowedBindPropagation = []string{"private", "rprivate"}
		body.LibpodContainerCreate.AllowedBindPropagation = []string{"private", "rprivate"}
		body.Service.AllowedBindPropagation = []string{"private", "rprivate"}
	}
	slave := func(body *gates) {
		body.ContainerCreate.AllowedBindPropagation = []string{"rslave"}
		body.Service.AllowedBindPropagation = []string{"rslave"}
	}
	const (
		compatPath  = "/v1.41/containers/create"
		libpodPath  = "/v6.1.3/libpod/containers/create"
		servicePath = "/v1.41/services/create"
		inRoot      = "/var/lib/docker/deployments/app"
	)
	binds := func(bind string) string {
		return `{"Image":"alpine","HostConfig":{"Binds":["` + bind + `"]}}`
	}
	mount := func(source string) string {
		return `{"Image":"alpine","HostConfig":{"Mounts":[{"Type":"bind","Source":"` + source + `","Target":"/data"}]}}`
	}
	service := func(source string) string {
		return `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Mounts":[{"Type":"bind","Source":"` + source + `","Target":"/data"}]}}}`
	}
	created := func(route string) []string { return []string{"POST " + route} }

	tests := []struct {
		name       string
		global     func(*gates)
		profile    func(*gates)
		podman     bool
		infoStatus int
		path       string
		body       string
		wantStatus int
		wantSeen   []string
		wantInfo   int
	}{
		{name: "off: rshared bind", path: compatPath, body: binds(inRoot + ":/app:rshared"), wantStatus: http.StatusCreated, wantSeen: created("/containers/create")},
		{name: "rshared bind", global: private, path: compatPath, body: binds(inRoot + ":/app:rshared"), wantStatus: http.StatusForbidden},
		{name: "bind outside the root is rprivate", global: private, path: compatPath, body: binds("/srv/app:/app"), wantStatus: http.StatusCreated, wantSeen: created("/containers/create"), wantInfo: 1},
		{name: "bind inside the root is rslave", global: private, path: compatPath, body: binds(inRoot + ":/app"), wantStatus: http.StatusForbidden, wantInfo: 1},
		{name: "mount inside the root is rslave", global: private, path: compatPath, body: mount(inRoot), wantStatus: http.StatusForbidden, wantInfo: 1},
		{name: "rslave listed: bind inside the root", global: slave, path: compatPath, body: binds(inRoot + ":/app"), wantStatus: http.StatusCreated, wantSeen: created("/containers/create"), wantInfo: 1},
		{name: "rslave listed: bind outside the root", global: slave, path: compatPath, body: mount("/srv/app"), wantStatus: http.StatusForbidden, wantInfo: 1},
		{name: "failed /info refuses the create", global: slave, infoStatus: http.StatusInternalServerError, path: compatPath, body: binds(inRoot + ":/app"), wantStatus: http.StatusBadGateway, wantInfo: 1},
		{name: "failed /info is not needed with a named mode", global: slave, infoStatus: http.StatusInternalServerError, path: compatPath, body: binds(inRoot + ":/app:rslave"), wantStatus: http.StatusCreated, wantSeen: created("/containers/create")},

		{name: "service: mount inside the root is rslave", global: private, path: servicePath, body: service(inRoot), wantStatus: http.StatusForbidden, wantInfo: 1},
		{name: "service: mount outside the root", global: private, path: servicePath, body: service("/srv/app"), wantStatus: http.StatusCreated, wantSeen: created("/services/create"), wantInfo: 1},
		{name: "service: failed /info", global: slave, infoStatus: http.StatusServiceUnavailable, path: servicePath, body: service(inRoot), wantStatus: http.StatusBadGateway, wantInfo: 1},

		{name: "libpod: rootfs_propagation", global: private, path: libpodPath, body: `{"systemd":"false","image":"alpine","rootfs_propagation":"rshared"}`, wantStatus: http.StatusForbidden},
		{name: "libpod: bind defaults to rprivate without /info", global: private, path: libpodPath, body: `{"systemd":"false","image":"alpine","mounts":[{"type":"bind","source":"` + inRoot + `","destination":"/d"}]}`, wantStatus: http.StatusCreated, wantSeen: created("/libpod/containers/create")},

		{name: "podman: bind inside the root defaults to rprivate without /info", podman: true, global: private, path: compatPath, body: binds(inRoot + ":/app"), wantStatus: http.StatusCreated, wantSeen: created("/containers/create")},

		{name: "profile sets the list the global config leaves off", profile: private, path: compatPath, body: binds(inRoot + ":/app"), wantStatus: http.StatusForbidden, wantInfo: 1},
		{name: "profile without the list lifts the global one", global: private, profile: func(*gates) {}, path: compatPath, body: binds(inRoot + ":/app:rshared"), wantStatus: http.StatusCreated, wantSeen: created("/containers/create")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			daemon := &bindPropagationChainDaemon{podman: tt.podman, infoStatus: tt.infoStatus}
			addr := newEngineChain(t, "bindprop", daemon, func(cfg *config.Config) {
				cfg.Response.DenyVerbosity = "verbose"
				cfg.Rules = []config.RuleConfig{
					{Match: config.MatchConfig{Method: http.MethodPost, Path: "/containers/create"}, Action: "allow"},
					{Match: config.MatchConfig{Method: http.MethodPost, Path: "/libpod/containers/create"}, Action: "allow"},
					{Match: config.MatchConfig{Method: http.MethodPost, Path: "/services/create"}, Action: "allow"},
					{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
				}
				body := &cfg.RequestBody
				body.ContainerCreate.AllowedBindMounts = []string{"/srv", "/var/lib/docker"}
				body.LibpodContainerCreate.AllowedBindMounts = []string{"/srv", "/var/lib/docker"}
				body.Service.AllowedBindMounts = []string{"/srv", "/var/lib/docker"}
				if tt.global != nil {
					tt.global(body)
				}
				if tt.profile != nil {
					profileBody := *body
					profileBody.ContainerCreate.AllowedBindPropagation = nil
					profileBody.LibpodContainerCreate.AllowedBindPropagation = nil
					profileBody.Service.AllowedBindPropagation = nil
					tt.profile(&profileBody)
					cfg.Clients.Profiles = []config.ClientProfileConfig{{Name: "default", Rules: cfg.Rules, RequestBody: profileBody}}
					cfg.Clients.DefaultProfile = "default"
				}
			})
			status, respBody := sendNamespaceChainRequest(t, "http://"+addr+tt.path, tt.body)
			if status != tt.wantStatus {
				t.Errorf("status = %d, want %d; body: %s", status, tt.wantStatus, respBody)
			}
			infoCalls, seen := daemon.state()
			if !slices.Equal(seen, tt.wantSeen) {
				t.Errorf("daemon saw %q, want %q", seen, tt.wantSeen)
			}
			if infoCalls != tt.wantInfo {
				t.Errorf("GET /info calls = %d, want %d", infoCalls, tt.wantInfo)
			}
		})
	}
}
