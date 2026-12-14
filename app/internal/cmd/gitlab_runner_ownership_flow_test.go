package cmd

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// glDaemon is a small stateful Docker daemon: containers, networks and volumes
// keep the labels they were created with, so the owner stamp is observable.
type glDaemon struct {
	mu         sync.Mutex
	containers map[string]*glResource
	networks   map[string]*glResource
	volumes    map[string]*glResource
	seq        int
	calls      []string
}

type glResource struct {
	ID, Name string
	Labels   map[string]string
	Body     map[string]any
}

func newGLDaemon() *glDaemon {
	return &glDaemon{
		containers: map[string]*glResource{},
		networks:   map[string]*glResource{},
		volumes:    map[string]*glResource{},
	}
}

func (d *glDaemon) seed(kind, name string, labels map[string]string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.seq++
	r := &glResource{ID: fmt.Sprintf("%s%060d", kind[:1], d.seq), Name: name, Labels: labels}
	switch kind {
	case "container":
		d.containers[name] = r
	case "network":
		d.networks[name] = r
	case "volume":
		d.volumes[name] = r
	}
}

func (d *glDaemon) find(m map[string]*glResource, ref string) *glResource {
	if r, ok := m[ref]; ok {
		return r
	}
	for _, r := range m {
		if r.ID == ref {
			return r
		}
	}
	return nil
}

func (d *glDaemon) remove(m map[string]*glResource, r *glResource) { delete(m, r.Name) }

func glJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func glMatchesLabelFilter(r *glResource, raw string) bool {
	if raw == "" {
		return true
	}
	var want []string
	var asList map[string][]string
	if err := json.Unmarshal([]byte(raw), &asList); err == nil {
		want = asList["label"]
	} else {
		var asMap map[string]map[string]bool
		if err := json.Unmarshal([]byte(raw), &asMap); err == nil {
			for k := range asMap["label"] {
				want = append(want, k)
			}
		}
	}
	for _, w := range want {
		k, v, hasV := strings.Cut(w, "=")
		got, ok := r.Labels[k]
		if !ok || (hasV && got != v) {
			return false
		}
	}
	return true
}

func (d *glDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	path := r.URL.Path
	if strings.HasPrefix(path, "/v1.") {
		if i := strings.Index(path[1:], "/"); i > 0 {
			path = path[i+1:]
		}
	}
	d.calls = append(d.calls, r.Method+" "+path)
	q := r.URL.Query()
	parts := strings.Split(strings.Trim(path, "/"), "/")
	var body map[string]any
	if r.Body != nil && (r.Method == http.MethodPost) {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	labelsOf := func(b map[string]any) map[string]string {
		out := map[string]string{}
		if m, ok := b["Labels"].(map[string]any); ok {
			for k, v := range m {
				out[k], _ = v.(string)
			}
		}
		return out
	}
	notFound := func() { glJSON(w, http.StatusNotFound, map[string]string{"message": "not found"}) }

	switch {
	case path == "/_ping" || path == "/version" || path == "/info":
		glJSON(w, 200, map[string]any{"ApiVersion": "1.45", "OSType": "linux"})

	case r.Method == http.MethodPost && path == "/images/create":
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"status":"Status: Image is up to date"}` + "\n"))
	case r.Method == http.MethodGet && parts[0] == "images" && parts[len(parts)-1] == "json":
		glJSON(w, 200, map[string]any{"Id": "sha256:" + strings.Repeat("a", 64), "Config": map[string]any{"Labels": map[string]string{}}})

	case r.Method == http.MethodPost && path == "/volumes/create":
		name, _ := body["Name"].(string)
		v := d.volumes[name]
		if v == nil {
			v = &glResource{Name: name, Labels: labelsOf(body)}
			d.volumes[name] = v
		}
		glJSON(w, 201, map[string]any{"Name": v.Name, "Labels": v.Labels})
	case r.Method == http.MethodGet && path == "/volumes":
		var out []map[string]any
		for _, v := range d.volumes {
			if glMatchesLabelFilter(v, q.Get("filters")) {
				out = append(out, map[string]any{"Name": v.Name, "Labels": v.Labels})
			}
		}
		glJSON(w, 200, map[string]any{"Volumes": out})
	case parts[0] == "volumes" && len(parts) == 2:
		v := d.find(d.volumes, parts[1])
		if v == nil {
			notFound()
			return
		}
		if r.Method == http.MethodDelete {
			d.remove(d.volumes, v)
			w.WriteHeader(204)
			return
		}
		glJSON(w, 200, map[string]any{"Name": v.Name, "Labels": v.Labels})

	case r.Method == http.MethodPost && path == "/networks/create":
		name, _ := body["Name"].(string)
		d.seq++
		n := &glResource{ID: fmt.Sprintf("n%063d", d.seq), Name: name, Labels: labelsOf(body)}
		d.networks[name] = n
		glJSON(w, 201, map[string]any{"Id": n.ID})
	case r.Method == http.MethodGet && path == "/networks":
		out := []map[string]any{}
		for _, n := range d.networks {
			if glMatchesLabelFilter(n, q.Get("filters")) {
				out = append(out, map[string]any{"Id": n.ID, "Name": n.Name, "Labels": n.Labels})
			}
		}
		glJSON(w, 200, out)
	case parts[0] == "networks" && len(parts) == 2:
		n := d.find(d.networks, parts[1])
		if n == nil {
			notFound()
			return
		}
		if r.Method == http.MethodDelete {
			d.remove(d.networks, n)
			w.WriteHeader(204)
			return
		}
		glJSON(w, 200, map[string]any{"Id": n.ID, "Name": n.Name, "Labels": n.Labels, "Containers": map[string]any{}})
	case parts[0] == "networks" && len(parts) == 3 && r.Method == http.MethodPost:
		if d.find(d.networks, parts[1]) == nil {
			notFound()
			return
		}
		w.WriteHeader(200)

	case r.Method == http.MethodPost && path == "/containers/create":
		name := q.Get("name")
		d.seq++
		c := &glResource{ID: fmt.Sprintf("c%063d", d.seq), Name: name, Body: body}
		if cfg, ok := body["Config"].(map[string]any); ok {
			c.Labels = labelsOf(cfg)
		} else {
			c.Labels = labelsOf(body)
		}
		if name == "" {
			name = c.ID
			c.Name = name
		}
		d.containers[c.Name] = c
		glJSON(w, 201, map[string]any{"Id": c.ID, "Warnings": []string{}})
	case r.Method == http.MethodGet && path == "/containers/json":
		out := []map[string]any{}
		for _, c := range d.containers {
			if glMatchesLabelFilter(c, q.Get("filters")) {
				out = append(out, map[string]any{"Id": c.ID, "Names": []string{"/" + c.Name}, "Labels": c.Labels})
			}
		}
		glJSON(w, 200, out)
	case parts[0] == "containers" && len(parts) >= 2:
		c := d.find(d.containers, parts[1])
		if c == nil {
			notFound()
			return
		}
		switch {
		case len(parts) == 2 && r.Method == http.MethodDelete:
			d.remove(d.containers, c)
			w.WriteHeader(204)
		case len(parts) == 3 && parts[2] == "json":
			glJSON(w, 200, map[string]any{"Id": c.ID, "Name": "/" + c.Name,
				"Config": map[string]any{"Labels": c.Labels}, "HostConfig": c.Body["HostConfig"], "State": map[string]any{"Running": true}})
		case len(parts) == 3 && parts[2] == "exec":
			glJSON(w, 201, map[string]any{"Id": "e" + c.ID[1:]})
		case len(parts) == 3 && (parts[2] == "logs" || parts[2] == "attach"):
			w.Header().Set("Content-Type", "application/vnd.docker.raw-stream")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("job output\n"))
		case len(parts) == 3 && parts[2] == "wait":
			glJSON(w, 200, map[string]any{"StatusCode": 0})
		default:
			w.WriteHeader(204)
		}
	case parts[0] == "exec" && len(parts) == 3:
		if parts[2] == "json" {
			glJSON(w, 200, map[string]any{"ExitCode": 0, "Running": false, "ContainerID": "c" + parts[1][1:]})
			return
		}
		w.WriteHeader(200)
	default:
		notFound()
	}
}

func (d *glDaemon) count(call string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, c := range d.calls {
		if c == call {
			n++
		}
	}
	return n
}

// glChain loads the shipped gitlab-runner preset and wires it through the real
// serve chain in front of the daemon.
func glChain(t *testing.T, d *glDaemon) http.Handler {
	t.Helper()
	socketPath := shortSocketPath(t, "gl-owner")
	startUnixHTTPUpstream(t, socketPath, d)

	cfg, err := config.Load(filepath.Join("..", "..", "configs", "gitlab-runner.yaml"))
	if err != nil {
		t.Fatalf("load preset: %v", err)
	}
	cfg.Upstream.Socket = socketPath
	cfg.Health.Enabled = false
	cfg.Log.AccessLog = false
	rules, err := compileRuleConfigsForTest(cfg.Rules)
	if err != nil {
		t.Fatal(err)
	}
	return buildServeHandler(t, cfg, newDiscardLogger(), nil, rules, newServeTestDeps())
}

func glDo(h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func glWant(t *testing.T, h http.Handler, label string, want int, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := glDo(h, method, target, body)
	if rec.Code != want {
		t.Fatalf("%s: %s %s = %d %s, want %d", label, method, target, rec.Code, rec.Body.String(), want)
	}
	return rec
}

func glJobContainer(extra string) string {
	return `{"Image":"alpine:3","Labels":{"com.gitlab.gitlab-runner.managed":"true"},"HostConfig":{"SecurityOpt":["no-new-privileges:true"]` + extra + `}}`
}

const (
	glCacheVol = "runner-abc-project-1-concurrent-0-cache-0123456789abcdef0123456789abcdef"
	glHelper   = "registry.gitlab.com%2Fgitlab-org%2Fgitlab-runner%2Fgitlab-runner-helper&tag=x86_64-v17.0.0"
)

// TestGitLabRunnerOwnershipJobFlow walks the Docker executor's calls (pull,
// cache volume, per-job network or links, service and build containers,
// attach, exec, logs, wait, cleanup) through the shipped preset with ownership
// wired, and checks every resource ends up stamped and removable.
func TestGitLabRunnerOwnershipJobFlow(t *testing.T) {
	for _, mode := range []string{"network-per-build", "default-network"} {
		t.Run(mode, func(t *testing.T) {
			d := newGLDaemon()
			h := glChain(t, d)
			const key = "com.sockguard.owner"

			glWant(t, h, "ping", 200, http.MethodGet, "/_ping", "")
			glWant(t, h, "version", 200, http.MethodGet, "/v1.45/version", "")
			glWant(t, h, "info", 200, http.MethodGet, "/v1.45/info", "")
			glWant(t, h, "helper pull", 200, http.MethodPost, "/v1.45/images/create?fromImage="+glHelper, "")
			glWant(t, h, "helper inspect", 200, http.MethodGet, "/v1.45/images/registry.gitlab.com/gitlab-org/gitlab-runner/gitlab-runner-helper:x86_64-v17.0.0/json", "")
			glWant(t, h, "job image pull", 200, http.MethodPost, "/v1.45/images/create?fromImage=alpine&tag=3", "")

			// Cache volume: first use, then reuse by the next job.
			vol := `{"Name":"` + glCacheVol + `","Labels":{"com.gitlab.gitlab-runner.type":"cache","com.gitlab.gitlab-runner.reusable":"true"}}`
			glWant(t, h, "cache volume create", 201, http.MethodPost, "/v1.45/volumes/create", vol)
			glWant(t, h, "cache volume reuse", 201, http.MethodPost, "/v1.45/volumes/create", vol)
			if got := d.volumes[glCacheVol].Labels[key]; got != "gitlab-runner" {
				t.Fatalf("cache volume owner label = %q", got)
			}
			glWant(t, h, "cache volume inspect", 200, http.MethodGet, "/v1.45/volumes/"+glCacheVol, "")
			tmp := "runner-abc-project-1-concurrent-0-job-9-cache-ffff"
			glWant(t, h, "temp volume create", 201, http.MethodPost, "/v1.45/volumes/create", `{"Name":"`+tmp+`","Labels":{"com.gitlab.gitlab-runner.reusable":"false"}}`)

			bindCache := `,"Binds":["` + glCacheVol + `:/cache"]`
			netName := "runner-abc-project-1-concurrent-0-job-9-network"
			var svcExtra, buildExtra, svcName string
			svcName = "runner-abc-project-1-concurrent-0-postgres-0"
			if mode == "network-per-build" {
				glWant(t, h, "network create", 201, http.MethodPost, "/v1.45/networks/create", `{"Name":"`+netName+`","Labels":{"com.gitlab.gitlab-runner.managed":"true"},"EnableIPv6":false}`)
				glWant(t, h, "network inspect", 200, http.MethodGet, "/v1.45/networks/"+netName, "")
				svcExtra = `,"NetworkMode":"` + netName + `"`
				buildExtra = bindCache + `,"NetworkMode":"` + netName + `"`
			} else {
				// Without FF_NETWORK_PER_BUILD the job runs on the default bridge with no
				// service containers: the preset refuses the ExtraHosts and Links the
				// runner would use to reach them (see the refusal test).
				buildExtra = bindCache
			}

			names := []string{}
			if mode == "network-per-build" {
				glWant(t, h, "service create", 201, http.MethodPost, "/v1.45/containers/create?name="+svcName, glJobContainer(svcExtra))
				glWant(t, h, "service start", 204, http.MethodPost, "/v1.45/containers/"+svcName+"/start", "")
				names = append(names, svcName)
			}
			build := "runner-abc-project-1-concurrent-0-build"
			glWant(t, h, "build create", 201, http.MethodPost, "/v1.45/containers/create?name="+build, glJobContainer(buildExtra))
			glWant(t, h, "helper create", 201, http.MethodPost, "/v1.45/containers/create?name=runner-abc-helper", glJobContainer(bindCache))
			for _, n := range append(names, build, "runner-abc-helper") {
				if got := d.containers[n].Labels[key]; got != "gitlab-runner" {
					t.Fatalf("container %s owner label = %q", n, got)
				}
			}
			glWant(t, h, "build start", 204, http.MethodPost, "/v1.45/containers/"+build+"/start", "")
			glWant(t, h, "build inspect", 200, http.MethodGet, "/v1.45/containers/"+build+"/json", "")
			glWant(t, h, "attach", 200, http.MethodPost, "/v1.45/containers/"+build+"/attach?stream=1&stdout=1&stderr=1", "")
			execRec := glWant(t, h, "exec create", 201, http.MethodPost, "/v1.45/containers/"+build+"/exec", `{"Cmd":["sh","-c","echo hi"],"AttachStdout":true}`)
			var execResp struct {
				ID string `json:"Id"`
			}
			_ = json.Unmarshal(execRec.Body.Bytes(), &execResp)
			glWant(t, h, "exec start", 200, http.MethodPost, "/v1.45/exec/"+execResp.ID+"/start", `{"Detach":false}`)
			glWant(t, h, "exec inspect", 200, http.MethodGet, "/v1.45/exec/"+execResp.ID+"/json", "")
			glWant(t, h, "logs", 200, http.MethodGet, "/v1.45/containers/"+build+"/logs?follow=1&stdout=1&stderr=1", "")
			glWant(t, h, "wait", 200, http.MethodPost, "/v1.45/containers/"+build+"/wait", "")
			glWant(t, h, "kill", 204, http.MethodPost, "/v1.45/containers/"+build+"/kill?signal=SIGKILL", "")

			// Cleanup: the runner lists networks, inspects each, disconnects, removes.
			rec := glWant(t, h, "network list", 200, http.MethodGet, "/v1.45/networks", "")
			if mode == "network-per-build" && !strings.Contains(rec.Body.String(), netName) {
				t.Fatalf("network list lost the owned network: %s", rec.Body.String())
			}
			if mode == "network-per-build" {
				// The preset refuses force disconnect. The runner only logs that failure
				// and goes on to force-remove the container, which is what follows.
				glWant(t, h, "network disconnect", 403, http.MethodPost, "/v1.45/networks/"+netName+"/disconnect", `{"Container":"`+build+`","Force":true}`)
			}
			for _, n := range append([]string{build, "runner-abc-helper"}, names...) {
				glWant(t, h, "container remove", 204, http.MethodDelete, "/v1.45/containers/"+n+"?v=1&force=1", "")
			}
			glWant(t, h, "temp volume remove", 204, http.MethodDelete, "/v1.45/volumes/"+tmp+"?force=1", "")
			if mode == "network-per-build" {
				glWant(t, h, "network remove", 204, http.MethodDelete, "/v1.45/networks/"+netName, "")
			}
			if _, ok := d.volumes[glCacheVol]; !ok {
				t.Fatal("reusable cache volume was removed")
			}
		})
	}
}

// First use of a named volume the config.toml mounts: it doesn't exist, so
// sockguard creates it with the owner label before the container create. The
// preset's implicit_volume_names limits that to runner-* names.
func TestGitLabRunnerOwnershipFirstUseVolume(t *testing.T) {
	d := newGLDaemon()
	h := glChain(t, d)
	glWant(t, h, "create", 201, http.MethodPost, "/v1.45/containers/create?name=job", glJobContainer(`,"Binds":["runner-data:/data"]`))
	if got := d.volumes["runner-data"]; got == nil || got.Labels["com.sockguard.owner"] != "gitlab-runner" {
		t.Fatalf("runner-data volume = %+v, want created with the owner label", got)
	}
	if d.count("POST /volumes/create") != 1 {
		t.Fatalf("calls = %v", d.calls)
	}
}

// A missing name outside runner-* isn't created: the create gets the
// missing-volume 404 and the daemon never sees a volume create.
func TestGitLabRunnerOwnershipRefusesUnlistedFirstUseVolume(t *testing.T) {
	d := newGLDaemon()
	h := glChain(t, d)
	glWant(t, h, "create", 404, http.MethodPost, "/v1.45/containers/create?name=job", glJobContainer(`,"Binds":["postgres-data:/data"]`))
	if d.volumes["postgres-data"] != nil || d.count("POST /volumes/create") != 0 {
		t.Fatalf("volume %+v calls %v, want nothing created", d.volumes["postgres-data"], d.calls)
	}
}

// Foreign and unlabeled containers, networks and volumes are refused.
func TestGitLabRunnerOwnershipRefusesForeignAndUnlabeled(t *testing.T) {
	d := newGLDaemon()
	// Every seeded item carries the runner's managed label, so the mock's own
	// label filter keeps them in a list and only sockguard's owner narrowing
	// can drop them.
	const managed = "com.gitlab.gitlab-runner.managed"
	other := map[string]string{"com.sockguard.owner": "someone-else", managed: "true"}
	none := map[string]string{managed: "true"}
	d.seed("container", "foreign-c", other)
	d.seed("container", "bare-c", none)
	d.seed("network", "foreign-n", other)
	d.seed("network", "bare-n", none)
	d.seed("volume", "foreign-v", other)
	d.seed("volume", "bare-v", none)
	d.seed("volume", glCacheVol, none)
	h := glChain(t, d)

	refused := func(label, method, target, body string) {
		t.Helper()
		rec := glDo(h, method, target, body)
		if rec.Code < 400 {
			t.Errorf("%s: %s %s = %d, want a refusal", label, method, target, rec.Code)
		}
	}
	// The filter refuses the legacy Links field outright, owned target or not.
	d.seed("container", "owned-c", map[string]string{"com.sockguard.owner": "gitlab-runner"})
	refused("extra hosts", http.MethodPost, "/v1.45/containers/create?name=x", glJobContainer(`,"ExtraHosts":["postgres:172.17.0.2"]`))
	refused("links to an owned container", http.MethodPost, "/v1.45/containers/create?name=x", glJobContainer(`,"Links":["owned-c:db"]`))
	for _, c := range []string{"foreign-c", "bare-c"} {
		refused(c+" inspect", http.MethodGet, "/v1.45/containers/"+c+"/json", "")
		refused(c+" attach", http.MethodPost, "/v1.45/containers/"+c+"/attach?stream=1", "")
		refused(c+" exec", http.MethodPost, "/v1.45/containers/"+c+"/exec", `{"Cmd":["sh"]}`)
		refused(c+" kill", http.MethodPost, "/v1.45/containers/"+c+"/kill", "")
		refused(c+" logs", http.MethodGet, "/v1.45/containers/"+c+"/logs?stdout=1", "")
		refused(c+" stats", http.MethodGet, "/v1.45/containers/"+c+"/stats?stream=0", "")
		refused(c+" top", http.MethodGet, "/v1.45/containers/"+c+"/top", "")
		refused(c+" changes", http.MethodGet, "/v1.45/containers/"+c+"/changes", "")
		refused(c+" wait", http.MethodPost, "/v1.45/containers/"+c+"/wait", "")
		refused(c+" start", http.MethodPost, "/v1.45/containers/"+c+"/start", "")
		refused(c+" stop", http.MethodPost, "/v1.45/containers/"+c+"/stop", "")
		refused(c+" remove", http.MethodDelete, "/v1.45/containers/"+c+"?force=1", "")
		refused(c+" link", http.MethodPost, "/v1.45/containers/create?name=x", glJobContainer(`,"Links":["`+c+`:db"]`))
		refused(c+" volumes-from", http.MethodPost, "/v1.45/containers/create?name=x", glJobContainer(`,"VolumesFrom":["`+c+`"]`))
		refused(c+" netns", http.MethodPost, "/v1.45/containers/create?name=x", glJobContainer(`,"NetworkMode":"container:`+c+`"`))
	}
	for _, n := range []string{"foreign-n", "bare-n"} {
		refused(n+" inspect", http.MethodGet, "/v1.45/networks/"+n, "")
		refused(n+" connect", http.MethodPost, "/v1.45/networks/"+n+"/connect", `{"Container":"x"}`)
		refused(n+" disconnect", http.MethodPost, "/v1.45/networks/"+n+"/disconnect", `{"Container":"owned-c"}`)
		refused(n+" remove", http.MethodDelete, "/v1.45/networks/"+n, "")
		refused(n+" create-on", http.MethodPost, "/v1.45/containers/create?name=x", glJobContainer(`,"NetworkMode":"`+n+`"`))
	}
	for _, v := range []string{"foreign-v", "bare-v", glCacheVol} {
		refused(v+" inspect", http.MethodGet, "/v1.45/volumes/"+v, "")
		refused(v+" remove", http.MethodDelete, "/v1.45/volumes/"+v, "")
		refused(v+" create", http.MethodPost, "/v1.45/volumes/create", `{"Name":"`+v+`"}`)
		refused(v+" mount", http.MethodPost, "/v1.45/containers/create?name=x", glJobContainer(`,"Binds":["`+v+`:/cache"]`))
		refused(v+" Mounts entry", http.MethodPost, "/v1.45/containers/create?name=x", glJobContainer(`,"Mounts":[{"Type":"volume","Source":"`+v+`","Target":"/cache"}]`))
	}

	// An owned network can't disconnect a foreign or unlabeled container.
	d.seed("network", "owned-n", map[string]string{"com.sockguard.owner": "gitlab-runner"})
	for _, c := range []string{"foreign-c", "bare-c"} {
		refused("owned network disconnect of "+c, http.MethodPost, "/v1.45/networks/owned-n/disconnect", `{"Container":"`+c+`"}`)
		refused("owned network connect of "+c, http.MethodPost, "/v1.45/networks/owned-n/connect", `{"Container":"`+c+`"}`)
	}

	// Lists show only what this owner holds, with the runner's filter and with
	// none. The foreign and bare items match the managed label, so only the
	// owner narrowing keeps them out.
	d.seed("container", "mine-c", map[string]string{"com.sockguard.owner": "gitlab-runner", managed: "true"})
	d.seed("network", "mine-n", map[string]string{"com.sockguard.owner": "gitlab-runner", managed: "true"})
	d.seed("volume", "mine-v", map[string]string{"com.sockguard.owner": "gitlab-runner", managed: "true"})
	managedFilter := "&filters=" + url.QueryEscape(`{"label":["`+managed+`=true"]}`)
	lists := []struct {
		name, path, mine string
		leaked           []string
	}{
		{"container", "/v1.45/containers/json?all=1", "mine-c", []string{"foreign-c", "bare-c"}},
		{"network", "/v1.45/networks?x=1", "mine-n", []string{"foreign-n", "bare-n"}},
		{"volume", "/v1.45/volumes?x=1", "mine-v", []string{"foreign-v", "bare-v", glCacheVol}},
	}
	for _, l := range lists {
		for mode, suffix := range map[string]string{"runner filter": managedFilter, "no filter": ""} {
			rec := glWant(t, h, l.name+" list ("+mode+")", 200, http.MethodGet, l.path+suffix, "")
			body := rec.Body.String()
			if !strings.Contains(body, l.mine) {
				t.Errorf("%s list (%s) dropped the owned item %s: %s", l.name, mode, l.mine, body)
			}
			for _, gone := range l.leaked {
				if strings.Contains(body, gone) {
					t.Errorf("%s list (%s) leaked %s: %s", l.name, mode, gone, body)
				}
			}
		}
	}
	for name := range d.containers {
		if name == "x" {
			t.Errorf("a refused create reached the daemon")
		}
	}
}
