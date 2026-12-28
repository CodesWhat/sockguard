package filter

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

func libpodFieldsOptions(mode string, fields ContainerFieldsMutationOptions, surfaces ...string) Options {
	if len(surfaces) == 0 {
		surfaces = []string{mutationSurfaceLibpodContainerCreate}
	}
	return Options{Mutation: MutationOptions{Rules: []MutationRuleOptions{{
		ID: "fields", Mode: mode, Surfaces: surfaces, SetContainerFields: &fields,
	}}}}
}

func applyLibpodFields(t *testing.T, fields ContainerFieldsMutationOptions, body string) (string, map[string]any, error) {
	t.Helper()
	doc, err := parseMutationDocument([]byte(body), mutationMaxNodes(len(body)))
	if err != nil {
		t.Fatalf("parse %s: %v", body, err)
	}
	outcome, err := applySetContainerFields(doc, mutationSurfaceLibpodContainerCreate, fields)
	return outcome, doc, err
}

func TestSetContainerFieldsLibpodPerField(t *testing.T) {
	user, cgroup := "1000:1000", "/agents"
	restart := func(name string, count int) ContainerFieldsMutationOptions {
		return ContainerFieldsMutationOptions{RestartPolicy: &RestartPolicyMutationOptions{Name: name, MaximumRetryCount: count}}
	}
	logs := func(driver string, config map[string]string) ContainerFieldsMutationOptions {
		return ContainerFieldsMutationOptions{LogConfig: &LogConfigMutationOptions{Type: driver, Config: config}}
	}
	network := func(mode string) ContainerFieldsMutationOptions {
		return ContainerFieldsMutationOptions{NetworkMode: &mode}
	}
	security := func(options ...string) ContainerFieldsMutationOptions {
		return ContainerFieldsMutationOptions{SecurityOpt: append([]string{}, options...)}
	}
	const clientNetworks = `"Networks":{"podman":{},"agents":{"static_ips":["10.0.0.5"],"aliases":["a"]},"Agents":{},"default":{"aliases":["d"]}},"cni_networks":["other"],"network_options":{"pasta":["-t","80"]}`

	tests := []struct {
		name   string
		fields ContainerFieldsMutationOptions
		body   string
		want   string
	}{
		{"user absent", ContainerFieldsMutationOptions{User: &user}, `{}`, `{"user":"1000:1000"}`},
		{"user other spelling", ContainerFieldsMutationOptions{User: &user}, `{"User":"0"}`, `{"user":"1000:1000"}`},
		{"cgroup_parent", ContainerFieldsMutationOptions{CgroupParent: &cgroup}, `{"CGroup_Parent":"/system"}`, `{"cgroup_parent":"/agents"}`},
		{"restart with count", restart("on-failure", 3), `{"Restart_Policy":"always","restart_tries":9}`, `{"restart_policy":"on-failure","restart_tries":3}`},
		{"restart drops a client count", restart("always", 0), `{"restart_policy":"on-failure","RESTART_TRIES":9}`, `{"restart_policy":"always"}`},
		{"restart on-failure without count", restart("on-failure", 0), `{"restart_tries":9}`, `{"restart_policy":"on-failure"}`},
		{"log config", logs("k8s-file", map[string]string{"max-size": "10m", "tag": "x"}),
			`{"Log_Configuration":{"driver":"journald","path":"/etc/shadow","size":1,"options":{"a":"b"}}}`,
			`{"log_configuration":{"driver":"k8s-file","size":10000000,"options":{"tag":"x"}}}`},
		{"log path option", logs("k8s-file", map[string]string{"path": "/var/log/c.log"}), `{}`,
			`{"log_configuration":{"driver":"k8s-file","path":"/var/log/c.log"}}`},
		{"network none", network("none"), `{"netns":{"nsmode":"host"},` + clientNetworks + `}`, `{"netns":{"nsmode":"none"},"Networks":{}}`},
		{"network host", network("host"), `{"NetNS":{"nsmode":"bridge"}}`, `{"netns":{"nsmode":"host"}}`},
		{"network private", network("private"), `{` + clientNetworks + `}`, `{"netns":{"nsmode":"private"},"Networks":{}}`},
		{"network default", network("default"), `{}`, `{"netns":{"nsmode":"private"}}`},
		{"private drops the bridge a client asked for", network("private"),
			`{"netns":{"nsmode":"bridge"},"Networks":{"default":{"static_ips":["10.88.0.9"]}}}`, `{"netns":{"nsmode":"private"},"Networks":{}}`},
		{"network bridge", network("bridge"), `{` + clientNetworks + `}`, `{"netns":{"nsmode":"bridge"},"Networks":{"default":{"aliases":["d"]}}}`},
		{"network named keeps its settings", network("agents"), `{` + clientNetworks + `}`,
			`{"netns":{"nsmode":"bridge"},"Networks":{"agents":{"static_ips":["10.0.0.5"],"aliases":["a"]}}}`},
		{"network named is joined", network("agents"), `{"netns":{"nsmode":"host"},"networks":null}`, `{"netns":{"nsmode":"bridge"},"networks":{"agents":{}}}`},
		{"network slirp options", network("slirp4netns:mtu=1500,cidr=10.0.2.0/24"), `{"network_options":{"pasta":["-t"]}}`,
			`{"netns":{"nsmode":"slirp4netns"},"network_options":{"slirp4netns":["mtu=1500","cidr=10.0.2.0/24"]}}`},
		{"network pasta", network("pasta"), `{"netns":{"nsmode":"pasta","value":"x"},"network_options":{"pasta":["-t"]}}`, `{"netns":{"nsmode":"pasta"}}`},
		{"network container", network("container:abc"), `{}`, `{"netns":{"nsmode":"container","value":"abc"}}`},
		{"network path", network("ns:/run/netns/a"), `{}`, `{"netns":{"nsmode":"path","value":"/run/netns/a"}}`},
		{"security replaces every field", security("no-new-privileges", "label=type:agent_t", "label:level:s0", "apparmor=prof", "seccomp=/p.json", "mask=/a:/b", "unmask=/c", "proc-opts=nosuid,nodev", "systempaths=unconfined"),
			`{"No_New_Privileges":false,"selinux_opts":["disable"],"label_nested":true,"apparmor_profile":"unconfined","seccomp_profile_path":"unconfined","seccomp_profile":"{}","seccomp_policy":"image","mask":["/z"],"unmask":["ALL"],"procfs_opts":["x"],"annotations":{"keep":"1"}}`,
			`{"no_new_privileges":true,"selinux_opts":["type:agent_t","level:s0"],"apparmor_profile":"prof","seccomp_profile_path":"/p.json","mask":["/a","/b"],"unmask":["/c","ALL"],"procfs_opts":["nosuid","nodev"],"annotations":{"keep":"1","io.podman.annotations.apparmor":"prof","io.podman.annotations.label":"type:agent_t,label=level:s0","io.podman.annotations.seccomp":"/p.json"}}`},
		{"empty security list clears", security(),
			`{"no_new_privileges":true,"SELinux_Opts":["disable"],"label_nested":true,"apparmor_profile":"unconfined","seccomp_profile_path":"unconfined","seccomp_profile":"{}","seccomp_policy":"image","mask":["/z"],"unmask":["ALL"],"procfs_opts":["x"],"annotations":{"io.podman.annotations.label":"disable","io.podman.annotations.seccomp":"unconfined"}}`,
			`{"annotations":{}}`},
		{"no-new-privileges false", security("no-new-privileges=false"), `{"no_new_privileges":true}`, `{"no_new_privileges":false}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			outcome, doc, err := applyLibpodFields(t, tc.fields, tc.body)
			if err != nil || outcome != mutationOutcomeApplied {
				t.Fatalf("outcome = %q, err = %v", outcome, err)
			}
			assertDocument(t, doc, tc.want)
			encoded := marshalString(t, doc)
			again, _, err := applyLibpodFields(t, tc.fields, encoded)
			if err != nil || again != mutationOutcomeNoop {
				t.Fatalf("second pass over %s = %q, err = %v", encoded, again, err)
			}
		})
	}
}

// The on-failure action "restart" and a startup probe's retry limit restart a
// container whatever its restart policy says, so a forced policy removes them.
func TestSetContainerFieldsLibpodHealthRestarts(t *testing.T) {
	forced := ContainerFieldsMutationOptions{RestartPolicy: &RestartPolicyMutationOptions{Name: "no"}}
	user := "1000"
	for _, tc := range []struct {
		name   string
		fields ContainerFieldsMutationOptions
		body   string
		want   string
	}{
		{"on-failure restart", forced,
			`{"restart_policy":"no","health_check_on_failure_action":3,"healthconfig":{"Test":["CMD","true"],"Retries":2}}`,
			`{"restart_policy":"no","healthconfig":{"Test":["CMD","true"],"Retries":2}}`},
		{"other spelling", forced,
			`{"restart_policy":"no","Health_Check_On_Failure_Action":3}`,
			`{"restart_policy":"no"}`},
		{"startup retries", forced,
			`{"restart_policy":"no","StartupHealthConfig":{"Test":["CMD","true"],"retries":2,"Successes":1}}`,
			`{"restart_policy":"no","StartupHealthConfig":{"Test":["CMD","true"],"Successes":1}}`},
		{"negative startup retries", forced,
			`{"restart_policy":"no","startupHealthConfig":{"Retries":-1}}`,
			`{"restart_policy":"no","startupHealthConfig":{}}`},
		{"other actions", forced,
			`{"restart_policy":"no","health_check_on_failure_action":4,"startupHealthConfig":{"Retries":0}}`, ""},
		{"null probe", forced, `{"restart_policy":"no","startupHealthConfig":null}`, ""},
		{"restart policy not forced", ContainerFieldsMutationOptions{User: &user},
			`{"user":"1000","health_check_on_failure_action":3,"startupHealthConfig":{"Retries":2}}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outcome, doc, err := applyLibpodFields(t, tc.fields, tc.body)
			if err != nil {
				t.Fatal(err)
			}
			want, wantOutcome := tc.want, mutationOutcomeApplied
			if want == "" {
				want, wantOutcome = tc.body, mutationOutcomeNoop
			}
			if outcome != wantOutcome {
				t.Fatalf("outcome = %q, want %q", outcome, wantOutcome)
			}
			assertDocument(t, doc, want)
		})
	}
}

// What the Podman CLI sends for a field it leaves at its default is left alone.
func TestSetContainerFieldsLibpodNoop(t *testing.T) {
	network := "bridge"
	fields := ContainerFieldsMutationOptions{
		NetworkMode:   &network,
		SecurityOpt:   []string{},
		RestartPolicy: &RestartPolicyMutationOptions{Name: "always"},
	}
	body := `{"netns":{"nsmode":"bridge"},"Networks":{"default":{}},"restart_policy":"always","restart_tries":0,"seccomp_policy":"default","no_new_privileges":false,"selinux_opts":[],"label_nested":false,"pod":""}`
	outcome, _, err := applyLibpodFields(t, fields, body)
	if err != nil || outcome != mutationOutcomeNoop {
		t.Fatalf("outcome = %q, err = %v", outcome, err)
	}
}

// encoding/json reads U+017F as s and U+212A as k. The engine refuses such a
// key before any rule runs, so it can't name a forced field a second time.
func TestSetContainerFieldsLibpodNonASCIIFolds(t *testing.T) {
	user := "1000"
	opts := libpodFieldsOptions("enforce", ContainerFieldsMutationOptions{User: &user})
	for _, key := range []string{"u\u017fer", "netn\u017f", "re\u017ftart_policy", "networ\u212as", "cni_networ\u212as"} {
		body := `{"image":"alpine","systemd":"false","` + key + `":null}`
		status, forwarded, response, _ := serveLibpodFields(t, opts, libpodCreatePath, body)
		if status != http.StatusBadRequest || forwarded != "" {
			t.Errorf("key %+q: status = %d, forwarded = %q, response = %s", key, status, forwarded, response)
		}
	}
}

func TestSetContainerFieldsLibpodUnusableShape(t *testing.T) {
	network := "agents"
	for _, tc := range []struct {
		name   string
		fields ContainerFieldsMutationOptions
		body   string
	}{
		{"networks array", ContainerFieldsMutationOptions{NetworkMode: &network}, `{"Networks":["a"]}`},
		{"startup probe array", ContainerFieldsMutationOptions{RestartPolicy: &RestartPolicyMutationOptions{Name: "no"}}, `{"startupHealthConfig":["a"]}`},
		{"annotations array", ContainerFieldsMutationOptions{SecurityOpt: []string{}}, `{"annotations":["a"]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := applyLibpodFields(t, tc.fields, tc.body); err == nil {
				t.Fatal("want an error")
			}
		})
	}
}

func TestLibpodFieldChecks(t *testing.T) {
	for _, mode := range []string{"pod", "container:", "ns:", "agents:ip=10.0.0.5", "bridge:alias=a", "a,b", "host:x"} {
		if CheckLibpodNetworkMode(mode) == nil {
			t.Errorf("network mode %q accepted", mode)
		}
	}
	for _, option := range []string{"mask=proc/kcore", "mask=/a:b", "mask=/a:", "mask=ALL", "unmask=proc/*", "unmask=/a:b", "unmask=*", "apparmor", "apparmor=", "seccomp={\"defaultAction\":\"x\"}", "label=nested", "systempaths=all", "no-new-privileges=maybe", "writable-cgroups=true", "mask"} {
		if CheckLibpodSecurityOpt(option) == nil {
			t.Errorf("security option %q accepted", option)
		}
	}
	for _, config := range []map[string]string{
		{"driver": "none"}, {"max-size": "ten"}, {"max-size": "-1"}, {"max-size": "1ki"},
		{"max-size": "1000000000000p"}, {"path": "/a", "PATH": "/b"},
	} {
		if CheckLibpodLogConfig(LogConfigMutationOptions{Type: "k8s-file", Config: config}) == nil {
			t.Errorf("log config %v accepted", config)
		}
	}
	for _, option := range []string{"mask=/a:/b", "unmask=ALL", "unmask=all", "unmask=/proc/*:/sys/fs/cgroup"} {
		if err := CheckLibpodSecurityOpt(option); err != nil {
			t.Errorf("security option %q refused: %v", option, err)
		}
	}
	for value, want := range map[string]int64{"10": 10, "10b": 10, "1.5k": 1500, "2 MiB": 2000000, "1gb": 1000000000} {
		if got, err := parseLibpodLogSize(value); err != nil || got != want {
			t.Errorf("size %q = %d, %v, want %d", value, got, err, want)
		}
	}
}

// serveLibpodFields sends body to path through the full filter handler.
func serveLibpodFields(t *testing.T, opts Options, path, body string) (int, string, string, []logging.MutationRuleOutcome) {
	t.Helper()
	var forwarded []byte
	opts.DenyResponseVerbosity = DenyResponseVerbosityVerbose
	handler := mutationMiddleware(t, opts, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	meta := &logging.RequestMeta{}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var trace []logging.MutationRuleOutcome
	if meta.Mutation != nil {
		trace = append(trace, meta.Mutation.Rules...)
	}
	return rec.Code, string(forwarded), rec.Body.String(), trace
}

const libpodCreatePath = "/v5.8.0/libpod/containers/create"

func TestSetContainerFieldsLibpodPod(t *testing.T) {
	user, network, cgroup := "1000", "agents", "/agents"
	security := ContainerFieldsMutationOptions{SecurityOpt: []string{}}
	others := ContainerFieldsMutationOptions{
		User: &user, NetworkMode: &network, CgroupParent: &cgroup,
		RestartPolicy: &RestartPolicyMutationOptions{Name: "no"},
		LogConfig:     &LogConfigMutationOptions{Type: "k8s-file"},
	}
	body := `{"image":"alpine","systemd":"false","Pod":"p1"}`

	status, forwarded, response, _ := serveLibpodFields(t, libpodFieldsOptions("enforce", security), libpodCreatePath, body)
	if status != http.StatusBadRequest || forwarded != "" || !strings.Contains(response, "a container that joins a pod would not keep") {
		t.Fatalf("status = %d, forwarded = %q, response = %s", status, forwarded, response)
	}
	for _, mode := range []string{"warn", "audit"} {
		status, forwarded, _, trace := serveLibpodFields(t, libpodFieldsOptions(mode, security), libpodCreatePath, body)
		if status != http.StatusNoContent || forwarded != body || len(trace) != 1 || trace[0].Outcome != mutationOutcomeFailed {
			t.Fatalf("%s: status = %d, forwarded = %s, trace = %+v", mode, status, forwarded, trace)
		}
	}
	// Nothing else set_container_fields writes gives way to a pod.
	status, _, response, trace := serveLibpodFields(t, libpodFieldsOptions("enforce", others), libpodCreatePath, body)
	if status != http.StatusNoContent || len(trace) != 1 || trace[0].Outcome != mutationOutcomeApplied {
		t.Fatalf("status = %d, response = %s, trace = %+v", status, response, trace)
	}
}

func TestSetContainerFieldsLibpodModes(t *testing.T) {
	const other = `{"image":"alpine","systemd":"false","User":"root"}`
	const equal = `{"image":"alpine","systemd":"false","user":"1000"}`
	user := "1000"
	fields := ContainerFieldsMutationOptions{User: &user}
	tests := []struct{ mode, body, forwarded, outcome string }{
		{"enforce", other, `{"image":"alpine","systemd":"false","user":"1000"}`, mutationOutcomeApplied},
		{"enforce", equal, equal, mutationOutcomeNoop},
		{"warn", other, other, mutationOutcomeWouldApply},
		{"audit", equal, equal, mutationOutcomeWouldNoop},
	}
	for _, tc := range tests {
		t.Run(tc.mode+" "+tc.body, func(t *testing.T) {
			status, forwarded, response, trace := serveLibpodFields(t, libpodFieldsOptions(tc.mode, fields), libpodCreatePath, tc.body)
			if status != http.StatusNoContent || forwarded != tc.forwarded {
				t.Fatalf("status = %d, forwarded = %s, response = %s", status, forwarded, response)
			}
			if len(trace) != 1 || trace[0].Outcome != tc.outcome {
				t.Fatalf("trace = %+v, want %q", trace, tc.outcome)
			}
		})
	}
}

func TestSetContainerFieldsBothSurfaces(t *testing.T) {
	user := "1000"
	opts := libpodFieldsOptions("enforce", ContainerFieldsMutationOptions{User: &user},
		mutationSurfaceContainerCreate, mutationSurfaceLibpodContainerCreate)
	for _, tc := range []struct{ path, body, want string }{
		{libpodCreatePath, `{"image":"alpine","systemd":"false"}`, `"user":"1000"`},
		{"/v1.53/containers/create", `{"Image":"alpine"}`, `"User":"1000"`},
	} {
		status, forwarded, response, _ := serveLibpodFields(t, opts, tc.path, tc.body)
		if status != http.StatusNoContent || !strings.Contains(forwarded, tc.want) {
			t.Fatalf("%s: status = %d, forwarded = %s, response = %s", tc.path, status, forwarded, response)
		}
	}
}

// A forced value passes the same checks as a client's, and only an enforce rule
// on this surface opens the cgroup parent gate.
func TestSetContainerFieldsLibpodInspected(t *testing.T) {
	cgroup, host := "/agents", "host"
	parent := ContainerFieldsMutationOptions{CgroupParent: &cgroup}
	const own = `{"image":"alpine","systemd":"false","cgroup_parent":"/agents"}`
	tests := []struct {
		name, path, body string
		opts             Options
		status           int
	}{
		{"forced parent", libpodCreatePath, `{"image":"alpine","systemd":"false","cgroup_parent":"/system"}`, libpodFieldsOptions("enforce", parent), http.StatusNoContent},
		{"warn grants nothing", libpodCreatePath, own, libpodFieldsOptions("warn", parent), http.StatusForbidden},
		{"compat rule grants nothing", libpodCreatePath, own, libpodFieldsOptions("enforce", parent, mutationSurfaceContainerCreate), http.StatusForbidden},
		{"libpod rule grants compat nothing", "/v1.53/containers/create", `{"Image":"a","HostConfig":{"CgroupParent":"/agents"}}`, libpodFieldsOptions("enforce", parent), http.StatusForbidden},
		{"forced host network", libpodCreatePath, `{"image":"alpine","systemd":"false"}`, libpodFieldsOptions("enforce", ContainerFieldsMutationOptions{NetworkMode: &host}), http.StatusForbidden},
		{"forced unconfined", libpodCreatePath, `{"image":"alpine","systemd":"false"}`, func() Options {
			opts := libpodFieldsOptions("enforce", ContainerFieldsMutationOptions{SecurityOpt: []string{"seccomp=unconfined"}})
			opts.LibpodContainerCreate.DenyUnconfinedSeccomp = true
			return opts
		}(), http.StatusForbidden},
		{"forced log path", libpodCreatePath, `{"image":"alpine","systemd":"false"}`, libpodFieldsOptions("enforce", ContainerFieldsMutationOptions{LogConfig: &LogConfigMutationOptions{Type: "k8s-file", Config: map[string]string{"path": "/etc/x"}}}), http.StatusForbidden},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if status, _, response, _ := serveLibpodFields(t, tc.opts, tc.path, tc.body); status != tc.status {
				t.Fatalf("status = %d, want %d: %s", status, tc.status, response)
			}
		})
	}
}

func marshalString(t *testing.T, doc map[string]any) string {
	t.Helper()
	got, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(got)
}
