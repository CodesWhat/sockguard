//go:build integration

package integration_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/ownership"
)

// ghaPresetConfigPath returns the absolute path to the GitHub Actions Runner
// preset YAML.
func ghaPresetConfigPath(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed — cannot locate preset config")
	}
	return filepath.Join(filepath.Dir(filepath.Dir(thisFile)), "configs", "github-actions-runner.yaml")
}

// newGHAPresetHandler loads the github-actions-runner.yaml preset and builds the
// full sockguard middleware chain pointing at socketPath.
func newGHAPresetHandler(t *testing.T, socketPath string) http.Handler {
	t.Helper()

	cfg, err := config.Load(ghaPresetConfigPath(t))
	if err != nil {
		t.Fatalf("load GHA preset: %v", err)
	}

	policyConfig := presetPolicyConfig(cfg)
	// The serve chain wires the exec-start inspector from the upstream; without
	// it the runner's exec start is denied for want of an inspection source.
	policyConfig.Exec.InspectStart = filter.NewDockerExecInspector(socketPath)

	return newIntegrationProxyHandlerWithOptions(
		t,
		socketPath,
		cfg.Rules,
		filter.Options{
			PolicyConfig:          policyConfig,
			AllowReadExfiltration: cfg.InsecureAllowReadExfiltration,
		},
		ghaOwnershipOptions(cfg),
	)
}

// ghaOwnershipOptions builds the ownership options the way the real config
// load and serve chain do: owner, label key and implicit_volumes all come from
// the preset's ownership block.
func ghaOwnershipOptions(cfg *config.Config) ownership.Options {
	eff := cfg.EffectiveOwnership(nil)
	return ownership.Options{
		Owner:                           eff.Owner,
		LabelKey:                        cfg.Ownership.LabelKey,
		AllowUnownedImages:              eff.AllowUnownedImages,
		AllowCrossOwnerNamespaceSharing: eff.AllowCrossOwnerNamespaceSharing,
		ImplicitVolumes:                 eff.ImplicitVolumes,
		AllOwners:                       eff.AllOwners,
	}
}

// ghaBodyDenied fires a single container-create request and asserts that the
// body inspector (not the catch-all rule) denies it with the given substring.
func ghaBodyDenied(t *testing.T, handler http.Handler, name, body, wantSubstring string) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		t.Helper()

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(body)).WithContext(ctx)
		req.Header.Set("Content-Type", "application/json")
		handler.ServeHTTP(rec, req)

		respBody := rec.Body.String()
		if rec.Code != http.StatusForbidden {
			t.Fatalf("GHA preset: container create: status = %d, want %d (body: %s)",
				rec.Code, http.StatusForbidden, clipResponseBody(respBody))
		}
		if !strings.Contains(respBody, wantSubstring) {
			t.Fatalf("GHA preset: container create: deny body = %q, want substring %q",
				clipResponseBody(respBody), wantSubstring)
		}
	})
}

// TestGitHubActionsRunner fires a representative request matrix at a sockguard
// chain loaded from the github-actions-runner.yaml preset.
func TestGitHubActionsRunner(t *testing.T) {
	socketPath := dockerSocketForIntegration(t)
	handler := newGHAPresetHandler(t, socketPath)

	// ── Rule-layer assertions ────────────────────────────────────────────────

	ruleExpectations := []presetExpectation{
		// Allowed reads.
		{http.MethodGet, "/containers/json", true},
		{http.MethodGet, "/containers/abc/json", true},
		{http.MethodGet, "/containers/abc/logs", true},
		{http.MethodGet, "/containers/abc/stats", true},
		{http.MethodGet, "/events?until=0", true},
		// Container lifecycle — all allowed.
		{http.MethodPost, "/containers/abc/start", true},
		{http.MethodPost, "/containers/abc/stop", true},
		{http.MethodPost, "/containers/abc/kill", true},
		{http.MethodPost, "/containers/abc/wait", true},
		{http.MethodDelete, "/containers/abc", true},
		// Exec allowed for GHA runner `run:` steps.
		{http.MethodPost, "/containers/abc/exec", true},
		{http.MethodPost, "/exec/abc/start", true},
		// Image pull allowed; build denied.
		{http.MethodPost, "/images/create", true},
		{http.MethodPost, "/build", false},
		// Network lifecycle allowed.
		{http.MethodPost, "/networks/create", true},
		// Volume lifecycle allowed.
		{http.MethodPost, "/volumes/create", true},
		// Swarm denied.
		{http.MethodPost, "/swarm/init", false},
	}

	// The GHA preset declares its own explicit catch-all rule with reason
	// "not allowed by github-actions-runner preset" (configs/github-actions-runner.yaml),
	// so override the default Tecnativa-compat catch-all substring.
	for _, exp := range ruleExpectations {
		runPresetExpectationWithReason(t, handler, "github-actions-runner", exp, "not allowed by github-actions-runner preset")
	}

	// ── Body-inspection assertions ───────────────────────────────────────────

	// Privileged containers denied.
	ghaBodyDenied(t, handler,
		"privileged-container",
		`{"Image":"scratch","HostConfig":{"Privileged":true}}`,
		"privileged containers are not allowed",
	)

	// Host network denied.
	ghaBodyDenied(t, handler,
		"host-network",
		`{"Image":"scratch","HostConfig":{"NetworkMode":"host"}}`,
		"host network mode is not allowed",
	)

	// Bind mount denied (allowed_bind_mounts is empty — host paths are
	// off-limits for GHA runner workloads).
	ghaBodyDenied(t, handler,
		"bind-mount-host-etc",
		`{"Image":"scratch","HostConfig":{"Binds":["/etc:/etc"]}}`,
		"bind mount source",
	)

	// ── Compliant body → passes body inspector ───────────────────────────────
	// The GHA preset does not require read-only rootfs, memory limits, or
	// CapDrop ALL — so a simple non-privileged create with no-new-privileges
	// should pass. Non-existent image → dockerd returns 404, which is non-403
	// and therefore counts as "allowed."
	t.Run("compliant-body-allowed", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		payload := `{
			"Image": "gha-conformance-nonexistent:nosuchtag",
			"HostConfig": {
				"SecurityOpt": ["no-new-privileges:true"]
			}
		}`

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(payload)).WithContext(ctx)
		req.Header.Set("Content-Type", "application/json")
		handler.ServeHTTP(rec, req)

		deniedByCatchAll := rec.Code == http.StatusForbidden &&
			strings.Contains(rec.Body.String(), "not allowed by github-actions-runner preset")
		deniedByBodyInspector := rec.Code == http.StatusForbidden &&
			strings.Contains(rec.Body.String(), "container create denied")

		if deniedByCatchAll || deniedByBodyInspector {
			t.Fatalf("GHA preset: compliant container create was denied (status %d, body %s)",
				rec.Code, clipResponseBody(rec.Body.String()))
		}
	})
}

// ghaDaemon talks to dockerd directly, bypassing the proxy, to create the
// foreign and unlabeled resources the proxy must refuse and to inspect what the
// proxy actually did.
type ghaDaemon struct {
	t      *testing.T
	client *http.Client
	prefix string
}

func newGHADaemon(t *testing.T, socketPath string) *ghaDaemon {
	t.Helper()
	transport := dockerSocketRoundTripper(socketPath)
	t.Cleanup(transport.CloseIdleConnections)
	return &ghaDaemon{
		t:      t,
		client: &http.Client{Transport: transport, Timeout: 3 * time.Minute},
		// Distinct per run so concurrent runs against one daemon never collide.
		prefix: fmt.Sprintf("sgtest-gha-own-%d-%d", os.Getpid(), time.Now().UnixNano()%1_000_000_000),
	}
}

func (d *ghaDaemon) do(method, path, body string) (int, string) {
	d.t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, "http://docker"+path, r)
	if err != nil {
		d.t.Fatalf("new request %s %s: %v", method, path, err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := d.client.Do(req)
	if err != nil {
		d.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

func (d *ghaDaemon) name(suffix string) string { return d.prefix + "-" + suffix }

func (d *ghaDaemon) pull() {
	d.t.Helper()
	if code, body := d.do(http.MethodPost, "/images/create?fromImage="+url.QueryEscape(busyboxPinnedRef), ""); code != http.StatusOK {
		d.t.Fatalf("pull %s: %d %s", busyboxPinnedRef, code, clipResponseBody(body))
	}
}

// createContainer, createNetwork and createVolume make a resource directly on
// the daemon and register its removal. labels may be nil for an unlabeled one.
func (d *ghaDaemon) createContainer(name string, labels map[string]string) {
	d.t.Helper()
	payload, _ := json.Marshal(map[string]any{"Image": busyboxPinnedRef, "Cmd": []string{"sleep", "60"}, "Labels": labels})
	if code, body := d.do(http.MethodPost, "/containers/create?name="+url.QueryEscape(name), string(payload)); code != http.StatusCreated {
		d.t.Fatalf("direct container create %s: %d %s", name, code, clipResponseBody(body))
	}
	d.t.Cleanup(func() { d.do(http.MethodDelete, "/containers/"+url.PathEscape(name)+"?force=1", "") })
}

func (d *ghaDaemon) createNetwork(name string, labels map[string]string) {
	d.t.Helper()
	payload, _ := json.Marshal(map[string]any{"Name": name, "Labels": labels})
	if code, body := d.do(http.MethodPost, "/networks/create", string(payload)); code != http.StatusCreated {
		d.t.Fatalf("direct network create %s: %d %s", name, code, clipResponseBody(body))
	}
	d.t.Cleanup(func() { d.do(http.MethodDelete, "/networks/"+url.PathEscape(name), "") })
}

func (d *ghaDaemon) createVolume(name string, labels map[string]string) {
	d.t.Helper()
	payload, _ := json.Marshal(map[string]any{"Name": name, "Labels": labels})
	if code, body := d.do(http.MethodPost, "/volumes/create", string(payload)); code != http.StatusCreated {
		d.t.Fatalf("direct volume create %s: %d %s", name, code, clipResponseBody(body))
	}
	d.t.Cleanup(func() { d.do(http.MethodDelete, "/volumes/"+url.PathEscape(name), "") })
}

func (d *ghaDaemon) exists(kind, name string) bool {
	d.t.Helper()
	path := "/" + kind + "/" + url.PathEscape(name)
	if kind == "containers" {
		path += "/json"
	}
	code, _ := d.do(http.MethodGet, path, "")
	return code == http.StatusOK
}

// labelOf returns the owner label dockerd holds for a resource.
func (d *ghaDaemon) labelOf(kind, name, key string) string {
	d.t.Helper()
	path := "/" + kind + "/" + url.PathEscape(name)
	if kind == "containers" {
		path += "/json"
	}
	code, body := d.do(http.MethodGet, path, "")
	if code != http.StatusOK {
		d.t.Fatalf("inspect %s %s: %d %s", kind, name, code, clipResponseBody(body))
	}
	var doc struct {
		Labels map[string]string `json:"Labels"`
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		d.t.Fatalf("decode %s %s: %v", kind, name, err)
	}
	if kind == "containers" {
		return doc.Config.Labels[key]
	}
	return doc.Labels[key]
}

func ghaProxyDo(handler http.Handler, method, target, body string) *httptest.ResponseRecorder {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, r).WithContext(ctx)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func ghaProxyWant(t *testing.T, handler http.Handler, label string, want int, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := ghaProxyDo(handler, method, target, body)
	if rec.Code != want {
		t.Fatalf("%s: %s %s = %d %s, want %d", label, method, target, rec.Code, clipResponseBody(rec.Body.String()), want)
	}
	return rec
}

// TestGitHubActionsRunnerOwnershipJobFlow runs the runner's normal job flow
// (pull, per-job network, named volume, job and service containers, exec,
// logs, wait, cleanup) with the preset's ownership on, against a real dockerd,
// and checks the daemon holds the owner label on everything created.
func TestGitHubActionsRunnerOwnershipJobFlow(t *testing.T) {
	socketPath := dockerSocketForIntegration(t)
	handler := newGHAPresetHandler(t, socketPath)
	d := newGHADaemon(t, socketPath)
	cfg, err := config.Load(ghaPresetConfigPath(t))
	if err != nil {
		t.Fatalf("load GHA preset: %v", err)
	}
	owner, key := cfg.Ownership.Owner, cfg.Ownership.LabelKey
	if owner == "" || key == "" {
		t.Fatalf("preset ownership not loaded: owner=%q label_key=%q", owner, key)
	}

	netName, implicitVol, svc, job := d.name("net"), d.name("vol"), d.name("svc"), d.name("job")
	t.Cleanup(func() {
		d.do(http.MethodDelete, "/containers/"+url.PathEscape(job)+"?force=1", "")
		d.do(http.MethodDelete, "/containers/"+url.PathEscape(svc)+"?force=1", "")
		d.do(http.MethodDelete, "/networks/"+url.PathEscape(netName), "")
		d.do(http.MethodDelete, "/volumes/"+url.PathEscape(implicitVol), "")
	})

	ghaProxyWant(t, handler, "image pull", 200, http.MethodPost, "/images/create?fromImage="+url.QueryEscape(busyboxPinnedRef), "")
	ghaProxyWant(t, handler, "network create", 201, http.MethodPost, "/networks/create", `{"Name":"`+netName+`"}`)
	if got := d.labelOf("networks", netName, key); got != owner {
		t.Fatalf("network owner label = %q, want %q", got, owner)
	}
	ghaProxyWant(t, handler, "network inspect", 200, http.MethodGet, "/networks/"+netName, "")

	// The volume doesn't exist; implicit_volumes: create has sockguard create
	// it with the owner label before the container create is forwarded.
	create := func(extra string) string {
		return `{"Image":"` + busyboxPinnedRef + `","Cmd":["sleep","60"],"HostConfig":{"SecurityOpt":["no-new-privileges:true"],"NetworkMode":"` + netName + `"` + extra + `}}`
	}
	ghaProxyWant(t, handler, "service create", 201, http.MethodPost, "/containers/create?name="+svc, create(""))
	ghaProxyWant(t, handler, "job create", 201, http.MethodPost, "/containers/create?name="+job, create(`,"Binds":["`+implicitVol+`:/__w"]`))
	for _, n := range []string{svc, job} {
		if got := d.labelOf("containers", n, key); got != owner {
			t.Fatalf("container %s owner label = %q, want %q", n, got, owner)
		}
	}
	if got := d.labelOf("volumes", implicitVol, key); got != owner {
		t.Fatalf("implicit volume owner label = %q, want %q", got, owner)
	}
	ghaProxyWant(t, handler, "volume inspect", 200, http.MethodGet, "/volumes/"+implicitVol, "")

	ghaProxyWant(t, handler, "service start", 204, http.MethodPost, "/containers/"+svc+"/start", "")
	ghaProxyWant(t, handler, "job start", 204, http.MethodPost, "/containers/"+job+"/start", "")
	ghaProxyWant(t, handler, "job inspect", 200, http.MethodGet, "/containers/"+job+"/json", "")
	ghaProxyWant(t, handler, "list", 200, http.MethodGet, "/containers/json?all=1", "")

	execRec := ghaProxyWant(t, handler, "exec create", 201, http.MethodPost, "/containers/"+job+"/exec", `{"Cmd":["sh","-c","echo hi"],"AttachStdout":true}`)
	var execResp struct {
		ID string `json:"Id"`
	}
	if err := json.Unmarshal(execRec.Body.Bytes(), &execResp); err != nil || execResp.ID == "" {
		t.Fatalf("exec create response %q: %v", execRec.Body.String(), err)
	}
	ghaProxyWant(t, handler, "exec start", 200, http.MethodPost, "/exec/"+execResp.ID+"/start", `{"Detach":true}`)
	ghaProxyWant(t, handler, "logs", 200, http.MethodGet, "/containers/"+job+"/logs?stdout=1&stderr=1", "")
	ghaProxyWant(t, handler, "job stop", 204, http.MethodPost, "/containers/"+job+"/stop?t=1", "")

	// Cleanup through the proxy.
	for _, n := range []string{job, svc} {
		ghaProxyWant(t, handler, "container remove", 204, http.MethodDelete, "/containers/"+n+"?force=1", "")
	}
	ghaProxyWant(t, handler, "network remove", 204, http.MethodDelete, "/networks/"+netName, "")
	ghaProxyWant(t, handler, "volume remove", 204, http.MethodDelete, "/volumes/"+implicitVol, "")
	for _, c := range []struct{ kind, name string }{{"containers", job}, {"containers", svc}, {"networks", netName}, {"volumes", implicitVol}} {
		if d.exists(c.kind, c.name) {
			t.Errorf("%s %s still exists after proxy removal", c.kind, c.name)
		}
	}
}

// TestGitHubActionsRunnerOwnershipRefusesForeignAndUnlabeled creates foreign
// and unlabeled containers, networks and volumes directly on the daemon and
// checks the proxy refuses every route to them and leaves them in place.
func TestGitHubActionsRunnerOwnershipRefusesForeignAndUnlabeled(t *testing.T) {
	socketPath := dockerSocketForIntegration(t)
	handler := newGHAPresetHandler(t, socketPath)
	d := newGHADaemon(t, socketPath)
	cfg, err := config.Load(ghaPresetConfigPath(t))
	if err != nil {
		t.Fatalf("load GHA preset: %v", err)
	}
	key := cfg.Ownership.LabelKey
	foreign := map[string]string{key: "someone-else"}

	d.pull()
	probe := d.name("probe")
	t.Cleanup(func() { d.do(http.MethodDelete, "/containers/"+url.PathEscape(probe)+"?force=1", "") })
	type res struct{ kind, name string }
	var resources []res
	for _, spec := range []struct {
		tag    string
		labels map[string]string
	}{{"foreign", foreign}, {"bare", nil}} {
		c, n, v := d.name(spec.tag+"-c"), d.name(spec.tag+"-n"), d.name(spec.tag+"-v")
		d.createContainer(c, spec.labels)
		d.createNetwork(n, spec.labels)
		d.createVolume(v, spec.labels)
		resources = append(resources, res{"containers", c}, res{"networks", n}, res{"volumes", v})
	}

	refused := func(label, method, target, body string) {
		t.Helper()
		rec := ghaProxyDo(handler, method, target, body)
		if rec.Code < 400 {
			t.Errorf("%s: %s %s = %d %s, want a refusal", label, method, target, rec.Code, clipResponseBody(rec.Body.String()))
		}
	}
	job := func(extra string) string {
		return `{"Image":"` + busyboxPinnedRef + `","HostConfig":{"SecurityOpt":["no-new-privileges:true"]` + extra + `}}`
	}
	createProbe := "/containers/create?name=" + probe

	for _, r := range resources {
		switch r.kind {
		case "containers":
			refused(r.name+" inspect", http.MethodGet, "/containers/"+r.name+"/json", "")
			refused(r.name+" logs", http.MethodGet, "/containers/"+r.name+"/logs?stdout=1", "")
			refused(r.name+" start", http.MethodPost, "/containers/"+r.name+"/start", "")
			refused(r.name+" exec", http.MethodPost, "/containers/"+r.name+"/exec", `{"Cmd":["sh"]}`)
			refused(r.name+" kill", http.MethodPost, "/containers/"+r.name+"/kill", "")
			refused(r.name+" remove", http.MethodDelete, "/containers/"+r.name+"?force=1", "")
			refused(r.name+" volumes-from", http.MethodPost, createProbe, job(`,"VolumesFrom":["`+r.name+`"]`))
			refused(r.name+" netns", http.MethodPost, createProbe, job(`,"NetworkMode":"container:`+r.name+`"`))
		case "networks":
			refused(r.name+" inspect", http.MethodGet, "/networks/"+r.name, "")
			refused(r.name+" connect", http.MethodPost, "/networks/"+r.name+"/connect", `{"Container":"x"}`)
			refused(r.name+" remove", http.MethodDelete, "/networks/"+r.name, "")
			refused(r.name+" create-on", http.MethodPost, createProbe, job(`,"NetworkMode":"`+r.name+`"`))
		case "volumes":
			refused(r.name+" inspect", http.MethodGet, "/volumes/"+r.name, "")
			refused(r.name+" remove", http.MethodDelete, "/volumes/"+r.name, "")
			refused(r.name+" create", http.MethodPost, "/volumes/create", `{"Name":"`+r.name+`"}`)
			refused(r.name+" mount", http.MethodPost, createProbe, job(`,"Binds":["`+r.name+`:/cache"]`))
		}
	}
	refused("build", http.MethodPost, "/build?t="+d.name("build"), "")

	// Lists show only what this owner holds.
	for path, kind := range map[string]string{"/containers/json?all=1": "containers", "/networks": "networks", "/volumes": "volumes"} {
		rec := ghaProxyWant(t, handler, kind+" list", 200, http.MethodGet, path, "")
		for _, r := range resources {
			if r.kind == kind && strings.Contains(rec.Body.String(), r.name) {
				t.Errorf("%s list leaked unowned %s", kind, r.name)
			}
		}
	}

	// A refused request never reached the daemon: the probe container was
	// never created and every seeded resource survived.
	if d.exists("containers", probe) {
		t.Errorf("a refused create reached the daemon")
	}
	for _, r := range resources {
		if !d.exists(r.kind, r.name) {
			t.Errorf("%s %s was removed through the proxy", r.kind, r.name)
		}
	}
}
