package cmd

import (
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

const ghaOwner = "github-actions-runner"

// ghaChain loads the shipped github-actions-runner preset and wires it through
// the real serve chain in front of the stateful fake daemon from the GitLab
// ownership flow test.
func ghaChain(t *testing.T, d *glDaemon) http.Handler {
	t.Helper()
	socketPath := shortSocketPath(t, "gha-owner")
	startUnixHTTPUpstream(t, socketPath, d)

	cfg, err := config.Load(filepath.Join("..", "..", "configs", "github-actions-runner.yaml"))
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

func ghaJobContainer(extra string) string {
	return `{"Image":"alpine:3","HostConfig":{"SecurityOpt":["no-new-privileges:true"]` + extra + `}}`
}

// TestGitHubActionsRunnerOwnershipJobFlow walks the calls actions/runner makes
// for a container job with a service container (pull, per-job network, named
// volume, create, start, inspect, exec, logs, wait, cleanup) through the
// shipped preset with ownership wired, and checks every resource ends up
// stamped and removable.
func TestGitHubActionsRunnerOwnershipJobFlow(t *testing.T) {
	d := newGLDaemon()
	h := ghaChain(t, d)
	const key = "com.sockguard.owner"

	glWant(t, h, "ping", 200, http.MethodGet, "/_ping", "")
	glWant(t, h, "version", 200, http.MethodGet, "/v1.45/version", "")
	glWant(t, h, "info", 200, http.MethodGet, "/v1.45/info", "")
	glWant(t, h, "image pull", 200, http.MethodPost, "/v1.45/images/create?fromImage=alpine&tag=3", "")
	glWant(t, h, "image inspect", 200, http.MethodGet, "/v1.45/images/alpine:3/json", "")

	netName := "github_network_0123456789abcdef"
	glWant(t, h, "network create", 201, http.MethodPost, "/v1.45/networks/create", `{"Name":"`+netName+`","Labels":{"abc123":"runner"}}`)
	if got := d.networks[netName].Labels[key]; got != ghaOwner {
		t.Fatalf("network owner label = %q", got)
	}
	glWant(t, h, "network inspect", 200, http.MethodGet, "/v1.45/networks/"+netName, "")

	vol := "github_workspace_0123"
	glWant(t, h, "volume create", 201, http.MethodPost, "/v1.45/volumes/create", `{"Name":"`+vol+`"}`)
	if got := d.volumes[vol].Labels[key]; got != ghaOwner {
		t.Fatalf("volume owner label = %q", got)
	}
	glWant(t, h, "volume inspect", 200, http.MethodGet, "/v1.45/volumes/"+vol, "")

	svc, job := "svc0123", "job0123"
	glWant(t, h, "service create", 201, http.MethodPost, "/v1.45/containers/create?name="+svc, ghaJobContainer(`,"NetworkMode":"`+netName+`"`))
	glWant(t, h, "service start", 204, http.MethodPost, "/v1.45/containers/"+svc+"/start", "")
	glWant(t, h, "job create", 201, http.MethodPost, "/v1.45/containers/create?name="+job,
		ghaJobContainer(`,"NetworkMode":"`+netName+`","Binds":["`+vol+`:/__w"]`))
	for _, n := range []string{svc, job} {
		if got := d.containers[n].Labels[key]; got != ghaOwner {
			t.Fatalf("container %s owner label = %q", n, got)
		}
	}
	glWant(t, h, "job start", 204, http.MethodPost, "/v1.45/containers/"+job+"/start", "")
	glWant(t, h, "job inspect", 200, http.MethodGet, "/v1.45/containers/"+job+"/json", "")
	execRec := glWant(t, h, "exec create", 201, http.MethodPost, "/v1.45/containers/"+job+"/exec", `{"Cmd":["sh","-c","echo hi"],"AttachStdout":true}`)
	var execResp struct {
		ID string `json:"Id"`
	}
	_ = json.Unmarshal(execRec.Body.Bytes(), &execResp)
	glWant(t, h, "exec start", 200, http.MethodPost, "/v1.45/exec/"+execResp.ID+"/start", `{"Detach":false}`)
	glWant(t, h, "exec inspect", 200, http.MethodGet, "/v1.45/exec/"+execResp.ID+"/json", "")
	glWant(t, h, "logs", 200, http.MethodGet, "/v1.45/containers/"+job+"/logs?follow=1&stdout=1&stderr=1", "")
	glWant(t, h, "wait", 200, http.MethodPost, "/v1.45/containers/"+job+"/wait", "")
	glWant(t, h, "stop", 204, http.MethodPost, "/v1.45/containers/"+job+"/stop", "")

	// Cleanup.
	rec := glWant(t, h, "network list", 200, http.MethodGet, "/v1.45/networks", "")
	if !strings.Contains(rec.Body.String(), netName) {
		t.Fatalf("network list lost the owned network: %s", rec.Body.String())
	}
	for _, n := range []string{job, svc} {
		glWant(t, h, "container remove", 204, http.MethodDelete, "/v1.45/containers/"+n+"?force=1", "")
	}
	glWant(t, h, "network remove", 204, http.MethodDelete, "/v1.45/networks/"+netName, "")
	glWant(t, h, "volume remove", 204, http.MethodDelete, "/v1.45/volumes/"+vol, "")
}

// A job mounting a named volume that doesn't exist yet: implicit_volumes:
// create has sockguard create it with the owner label first.
func TestGitHubActionsRunnerOwnershipFirstUseVolume(t *testing.T) {
	d := newGLDaemon()
	h := ghaChain(t, d)
	glWant(t, h, "create", 201, http.MethodPost, "/v1.45/containers/create?name=job", ghaJobContainer(`,"Binds":["data:/data"]`))
	if got := d.volumes["data"]; got == nil || got.Labels["com.sockguard.owner"] != ghaOwner {
		t.Fatalf("data volume = %+v, want created with the owner label", got)
	}
	if d.count("POST /volumes/create") != 1 {
		t.Fatalf("calls = %v", d.calls)
	}
}

// Foreign and unlabeled containers, networks and volumes are refused.
func TestGitHubActionsRunnerOwnershipRefusesForeignAndUnlabeled(t *testing.T) {
	d := newGLDaemon()
	// Every seeded item carries the label the list filter asks for, so the
	// mock's own filter keeps it in a list and only sockguard's owner
	// narrowing can drop it.
	const marker = "foo"
	other := map[string]string{"com.sockguard.owner": "someone-else", marker: "bar"}
	none := map[string]string{marker: "bar"}
	d.seed("container", "foreign-c", other)
	d.seed("container", "bare-c", none)
	d.seed("network", "foreign-n", other)
	d.seed("network", "bare-n", none)
	d.seed("volume", "foreign-v", other)
	d.seed("volume", "bare-v", none)
	h := ghaChain(t, d)

	refused := func(label, method, target, body string) {
		t.Helper()
		rec := glDo(h, method, target, body)
		if rec.Code < 400 {
			t.Errorf("%s: %s %s = %d, want a refusal", label, method, target, rec.Code)
		}
	}
	for _, c := range []string{"foreign-c", "bare-c"} {
		refused(c+" inspect", http.MethodGet, "/v1.45/containers/"+c+"/json", "")
		refused(c+" attach", http.MethodPost, "/v1.45/containers/"+c+"/attach?stream=1", "")
		refused(c+" exec", http.MethodPost, "/v1.45/containers/"+c+"/exec", `{"Cmd":["sh"]}`)
		refused(c+" kill", http.MethodPost, "/v1.45/containers/"+c+"/kill", "")
		refused(c+" remove", http.MethodDelete, "/v1.45/containers/"+c+"?force=1", "")
		refused(c+" volumes-from", http.MethodPost, "/v1.45/containers/create?name=x", ghaJobContainer(`,"VolumesFrom":["`+c+`"]`))
		refused(c+" netns", http.MethodPost, "/v1.45/containers/create?name=x", ghaJobContainer(`,"NetworkMode":"container:`+c+`"`))
	}
	for _, n := range []string{"foreign-n", "bare-n"} {
		refused(n+" inspect", http.MethodGet, "/v1.45/networks/"+n, "")
		refused(n+" connect", http.MethodPost, "/v1.45/networks/"+n+"/connect", `{"Container":"x"}`)
		refused(n+" remove", http.MethodDelete, "/v1.45/networks/"+n, "")
		refused(n+" create-on", http.MethodPost, "/v1.45/containers/create?name=x", ghaJobContainer(`,"NetworkMode":"`+n+`"`))
	}
	for _, v := range []string{"foreign-v", "bare-v"} {
		refused(v+" inspect", http.MethodGet, "/v1.45/volumes/"+v, "")
		refused(v+" remove", http.MethodDelete, "/v1.45/volumes/"+v, "")
		refused(v+" create", http.MethodPost, "/v1.45/volumes/create", `{"Name":"`+v+`"}`)
		refused(v+" mount", http.MethodPost, "/v1.45/containers/create?name=x", ghaJobContainer(`,"Binds":["`+v+`:/cache"]`))
	}
	// Builds are refused under owner isolation.
	refused("build", http.MethodPost, "/v1.45/build?t=x", "")

	// Lists show only what this owner holds, with a client filter and with
	// none.
	d.seed("container", "mine-c", map[string]string{"com.sockguard.owner": ghaOwner, marker: "bar"})
	d.seed("network", "mine-n", map[string]string{"com.sockguard.owner": ghaOwner, marker: "bar"})
	d.seed("volume", "mine-v", map[string]string{"com.sockguard.owner": ghaOwner, marker: "bar"})
	markerFilter := "&filters=" + url.QueryEscape(`{"label":["`+marker+`=bar"]}`)
	lists := []struct {
		name, path, mine string
		leaked           []string
	}{
		{"container", "/v1.45/containers/json?all=1", "mine-c", []string{"foreign-c", "bare-c"}},
		{"network", "/v1.45/networks?x=1", "mine-n", []string{"foreign-n", "bare-n"}},
		{"volume", "/v1.45/volumes?x=1", "mine-v", []string{"foreign-v", "bare-v"}},
	}
	for _, l := range lists {
		for mode, suffix := range map[string]string{"client filter": markerFilter, "no filter": ""} {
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
	for _, name := range []string{"foreign-c", "bare-c"} {
		if d.containers[name] == nil {
			t.Errorf("refused remove deleted %s", name)
		}
	}
}
