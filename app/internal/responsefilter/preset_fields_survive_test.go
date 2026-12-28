package responsefilter

import (
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// TestLogShipperAndDashboardFieldsSurviveDefaultRedaction pins the response
// fields the CrowdSec, Glance and Vector presets rely on reading unchanged
// with all four default redactions on.
func TestLogShipperAndDashboardFieldsSurviveDefaultRedaction(t *testing.T) {
	t.Parallel()
	filter := New(defaultRedactionOptions())

	const labels = `{"crowdsec.enable":"true","crowdsec.labels.type":"nginx","glance.name":"Web"}`
	wantLabels := map[string]any{"crowdsec.enable": "true", "crowdsec.labels.type": "nginx", "glance.name": "Web"}
	check := func(field string, got, want any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %#v, want %#v", field, got, want)
		}
	}

	listResp := newResponseForTest(t, http.MethodGet, "/v1.57/containers/json", `[{
		"Id":"abc123",
		"Names":["/web"],
		"Image":"nginx:1.27",
		"State":"running",
		"Status":"Up 2 hours (healthy)",
		"Labels":`+labels+`,
		"Mounts":[{"Type":"bind","Source":"/srv/logs","Destination":"/var/log/nginx"}],
		"NetworkSettings":{"Networks":{"bridge":{"NetworkID":"net-1","IPAddress":"172.17.0.2"}}}
	}]`)
	if err := filter.ModifyResponse(listResp); err != nil {
		t.Fatalf("ModifyResponse(container list) error = %v", err)
	}
	listBody, err := io.ReadAll(listResp.Body)
	if err != nil {
		t.Fatalf("read list body: %v", err)
	}
	var list []map[string]any
	if err := json.Unmarshal(listBody, &list); err != nil {
		t.Fatalf("unmarshal list: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("list length = %d, want 1", len(list))
	}
	check("list Id", list[0]["Id"], "abc123")
	check("list Names", list[0]["Names"], []any{"/web"})
	check("list Image", list[0]["Image"], "nginx:1.27")
	check("list State", list[0]["State"], "running")
	check("list Status", list[0]["Status"], "Up 2 hours (healthy)")
	check("list Labels", list[0]["Labels"], wantLabels)

	inspectResp := newResponseForTest(t, http.MethodGet, "/v1.57/containers/abc123/json", `{
		"Id":"abc123",
		"Name":"/web",
		"Created":"2026-01-02T03:04:05.000000006Z",
		"State":{"Status":"running","Running":true},
		"Config":{"Image":"nginx:1.27","Tty":true,"Env":["API_KEY=secret"],"Labels":`+labels+`},
		"HostConfig":{"Binds":["/srv/logs:/var/log/nginx"]},
		"NetworkSettings":{"IPAddress":"172.17.0.2"}
	}`)
	if err := filter.ModifyResponse(inspectResp); err != nil {
		t.Fatalf("ModifyResponse(container inspect) error = %v", err)
	}
	inspect := decodeBodyForTest(t, inspectResp)
	config := nestedMapForTest(t, inspect, "Config")
	check("inspect Id", inspect["Id"], "abc123")
	check("inspect Name", inspect["Name"], "/web")
	check("inspect Created", inspect["Created"], "2026-01-02T03:04:05.000000006Z")
	check("inspect Config.Image", config["Image"], "nginx:1.27")
	check("inspect Config.Tty", config["Tty"], true)
	check("inspect Config.Labels", config["Labels"], wantLabels)
	check("inspect State.Running", nestedMapForTest(t, inspect, "State")["Running"], true)
	// Guard against a filter that silently did nothing.
	check("inspect Config.Env", config["Env"], []any{})

	infoResp := newResponseForTest(t, http.MethodGet, "/v1.57/info", `{
		"ID":"daemon-1",
		"Swarm":{"NodeID":"node-7","NodeAddr":"10.0.0.7","LocalNodeState":"active","ControlAvailable":true}
	}`)
	if err := filter.ModifyResponse(infoResp); err != nil {
		t.Fatalf("ModifyResponse(info) error = %v", err)
	}
	swarm := nestedMapForTest(t, decodeBodyForTest(t, infoResp), "Swarm")
	check("info Swarm.LocalNodeState", swarm["LocalNodeState"], "active")
	check("info Swarm.ControlAvailable", swarm["ControlAvailable"], true)
	check("info Swarm.NodeAddr", swarm["NodeAddr"], "<redacted>")
}

// TestTelegrafMetricFieldsSurviveDefaultRedaction pins the info and inspect
// fields Telegraf's inputs.docker reads for its metrics and tags.
func TestTelegrafMetricFieldsSurviveDefaultRedaction(t *testing.T) {
	t.Parallel()
	filter := New(defaultRedactionOptions())

	check := func(field string, got, want any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %#v, want %#v", field, got, want)
		}
	}

	infoResp := newResponseForTest(t, http.MethodGet, "/v1.57/info", `{
		"Name":"docker-host",
		"ServerVersion":"29.0.0",
		"NCPU":8,
		"MemTotal":16777216,
		"Containers":5,
		"ContainersRunning":3,
		"Images":12,
		"DriverStatus":[["Pool Name","docker-pool"],["Data Space Used","1 GB"]],
		"Swarm":{"NodeAddr":"10.0.0.7"}
	}`)
	if err := filter.ModifyResponse(infoResp); err != nil {
		t.Fatalf("ModifyResponse(info) error = %v", err)
	}
	info := decodeBodyForTest(t, infoResp)
	check("info Name", info["Name"], "docker-host")
	check("info ServerVersion", info["ServerVersion"], "29.0.0")
	check("info NCPU", info["NCPU"], float64(8))
	check("info MemTotal", info["MemTotal"], float64(16777216))
	check("info Containers", info["Containers"], float64(5))
	check("info ContainersRunning", info["ContainersRunning"], float64(3))
	check("info Images", info["Images"], float64(12))
	check("info DriverStatus", info["DriverStatus"], []any{
		[]any{"Pool Name", "docker-pool"},
		[]any{"Data Space Used", "1 GB"},
	})
	// Guard against a filter that silently did nothing.
	check("info Swarm.NodeAddr", nestedMapForTest(t, info, "Swarm")["NodeAddr"], "<redacted>")

	inspectResp := newResponseForTest(t, http.MethodGet, "/v1.57/containers/abc123/json", `{
		"Id":"abc123",
		"RestartCount":2,
		"State":{
			"Status":"running",
			"OOMKilled":true,
			"Pid":4242,
			"ExitCode":137,
			"StartedAt":"2026-01-02T03:04:05.000000006Z",
			"FinishedAt":"2026-01-02T02:04:05.000000006Z",
			"Health":{"Status":"healthy","FailingStreak":1}
		},
		"Config":{"Env":["API_KEY=secret"]}
	}`)
	if err := filter.ModifyResponse(inspectResp); err != nil {
		t.Fatalf("ModifyResponse(container inspect) error = %v", err)
	}
	inspect := decodeBodyForTest(t, inspectResp)
	state := nestedMapForTest(t, inspect, "State")
	check("inspect RestartCount", inspect["RestartCount"], float64(2))
	check("inspect State.Status", state["Status"], "running")
	check("inspect State.OOMKilled", state["OOMKilled"], true)
	check("inspect State.Pid", state["Pid"], float64(4242))
	check("inspect State.ExitCode", state["ExitCode"], float64(137))
	check("inspect State.StartedAt", state["StartedAt"], "2026-01-02T03:04:05.000000006Z")
	check("inspect State.FinishedAt", state["FinishedAt"], "2026-01-02T02:04:05.000000006Z")
	check("inspect State.Health", state["Health"], map[string]any{"Status": "healthy", "FailingStreak": float64(1)})
	check("inspect Config.Env", nestedMapForTest(t, inspect, "Config")["Env"], []any{})
}

// TestCaddyDockerProxyUpstreamFieldsSurvivePresetRedaction pins the fields
// caddy-docker-proxy builds upstreams from, with the preset's redaction
// settings, and the Swarm config data its opt-in needs.
func TestCaddyDockerProxyUpstreamFieldsSurvivePresetRedaction(t *testing.T) {
	t.Parallel()
	opts := defaultRedactionOptions()
	opts.RedactNetworkTopology = false
	filter := New(opts)

	check := func(field string, got, want any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %#v, want %#v", field, got, want)
		}
	}
	decodeList := func(f *Filter, path, body string) map[string]any {
		t.Helper()
		resp := newResponseForTest(t, http.MethodGet, path, body)
		if err := f.ModifyResponse(resp); err != nil {
			t.Fatalf("ModifyResponse(%s) error = %v", path, err)
		}
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read %s body: %v", path, err)
		}
		var list []map[string]any
		if err := json.Unmarshal(raw, &list); err != nil {
			t.Fatalf("unmarshal %s: %v", path, err)
		}
		if len(list) != 1 {
			t.Fatalf("%s length = %d, want 1", path, len(list))
		}
		return list[0]
	}

	container := decodeList(filter, "/v1.55/containers/json", `[{
		"Id":"abc123",
		"NetworkSettings":{"Networks":{"caddy":{"NetworkID":"net-1","IPAddress":"172.20.0.2"}}}
	}]`)
	bridge := nestedMapForTest(t, nestedMapForTest(t, nestedMapForTest(t, container, "NetworkSettings"), "Networks"), "caddy")
	check("list NetworkID", bridge["NetworkID"], "net-1")
	check("list IPAddress", bridge["IPAddress"], "172.20.0.2")

	inspectResp := newResponseForTest(t, http.MethodGet, "/v1.55/containers/abc123/json", `{
		"Id":"abc123",
		"Config":{"Env":["API_KEY=secret"]},
		"NetworkSettings":{"Networks":{"caddy":{"NetworkID":"net-1","IPAddress":"172.20.0.2"}}}
	}`)
	if err := filter.ModifyResponse(inspectResp); err != nil {
		t.Fatalf("ModifyResponse(container inspect) error = %v", err)
	}
	inspect := decodeBodyForTest(t, inspectResp)
	attached := nestedMapForTest(t, nestedMapForTest(t, nestedMapForTest(t, inspect, "NetworkSettings"), "Networks"), "caddy")
	check("inspect NetworkID", attached["NetworkID"], "net-1")
	// Guard against a filter that silently did nothing.
	check("inspect Config.Env", nestedMapForTest(t, inspect, "Config")["Env"], []any{})

	task := decodeList(filter, "/v1.55/tasks", `[{
		"ID":"task-1",
		"NetworksAttachments":[{"Network":{"ID":"net-1"},"Addresses":["10.0.1.5/24"]}]
	}]`)
	attachments, ok := task["NetworksAttachments"].([]any)
	if !ok || len(attachments) != 1 {
		t.Fatalf("task NetworksAttachments = %#v, want one entry", task["NetworksAttachments"])
	}
	attachment, ok := attachments[0].(map[string]any)
	if !ok {
		t.Fatalf("task attachment = %#v, want an object", attachments[0])
	}
	check("task Addresses", attachment["Addresses"], []any{"10.0.1.5/24"})
	check("task Network.ID", nestedMapForTest(t, attachment, "Network")["ID"], "net-1")

	infoResp := newResponseForTest(t, http.MethodGet, "/v1.55/info", `{"Swarm":{"LocalNodeState":"active"}}`)
	if err := filter.ModifyResponse(infoResp); err != nil {
		t.Fatalf("ModifyResponse(info) error = %v", err)
	}
	check("info Swarm.LocalNodeState", nestedMapForTest(t, decodeBodyForTest(t, infoResp), "Swarm")["LocalNodeState"], "active")

	const configData = "ZXhhbXBsZS5jb20gewp9Cg=="
	const configBody = `{"ID":"cfg-1","Spec":{"Name":"caddyfile","Data":"` + configData + `"}}`
	optedIn := opts
	optedIn.RedactSensitiveData = false
	for _, tc := range []struct {
		name   string
		filter *Filter
		kept   bool
	}{
		{"preset", filter, false},
		{"configs opt-in", New(optedIn), true},
	} {
		listed := decodeList(tc.filter, "/v1.55/configs", "["+configBody+"]")
		resp := newResponseForTest(t, http.MethodGet, "/v1.55/configs/cfg-1", configBody)
		if err := tc.filter.ModifyResponse(resp); err != nil {
			t.Fatalf("ModifyResponse(config inspect) error = %v", err)
		}
		for route, payload := range map[string]map[string]any{"list": listed, "inspect": decodeBodyForTest(t, resp)} {
			data := nestedMapForTest(t, payload, "Spec")["Data"]
			if got := data == configData; got != tc.kept {
				t.Errorf("%s config %s Spec.Data = %#v, kept = %v, want %v", tc.name, route, data, got, tc.kept)
			}
		}
	}
}

// TestWUDWatchFieldsSurviveDefaultRedaction pins the list, container inspect
// and image inspect fields WUD reads to watch containers.
func TestWUDWatchFieldsSurviveDefaultRedaction(t *testing.T) {
	t.Parallel()
	filter := New(defaultRedactionOptions())

	const labels = `{"wud.watch":"true","wud.tag.include":"^\\d+\\.\\d+$"}`
	wantLabels := map[string]any{"wud.watch": "true", "wud.tag.include": `^\d+\.\d+$`}
	check := func(field string, got, want any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %#v, want %#v", field, got, want)
		}
	}

	listResp := newResponseForTest(t, http.MethodGet, "/containers/json", `[{
		"Id":"abc123",
		"Names":["/web"],
		"Image":"nginx:1.27",
		"ImageID":"sha256:4bcff639",
		"State":"running",
		"Labels":`+labels+`
	}]`)
	if err := filter.ModifyResponse(listResp); err != nil {
		t.Fatalf("ModifyResponse(container list) error = %v", err)
	}
	listBody, err := io.ReadAll(listResp.Body)
	if err != nil {
		t.Fatalf("read list body: %v", err)
	}
	var list []map[string]any
	if err := json.Unmarshal(listBody, &list); err != nil {
		t.Fatalf("unmarshal list: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("list length = %d, want 1", len(list))
	}
	check("list Id", list[0]["Id"], "abc123")
	check("list Names", list[0]["Names"], []any{"/web"})
	check("list Image", list[0]["Image"], "nginx:1.27")
	check("list ImageID", list[0]["ImageID"], "sha256:4bcff639")
	check("list Labels", list[0]["Labels"], wantLabels)
	check("list State", list[0]["State"], "running")

	inspectResp := newResponseForTest(t, http.MethodGet, "/containers/abc123/json", `{
		"Id":"abc123",
		"Name":"/web",
		"Image":"sha256:4bcff639",
		"State":{"Status":"running"},
		"Config":{"Image":"nginx:1.27","Env":["API_KEY=secret"],"Labels":`+labels+`}
	}`)
	if err := filter.ModifyResponse(inspectResp); err != nil {
		t.Fatalf("ModifyResponse(container inspect) error = %v", err)
	}
	inspect := decodeBodyForTest(t, inspectResp)
	config := nestedMapForTest(t, inspect, "Config")
	check("inspect Id", inspect["Id"], "abc123")
	check("inspect Name", inspect["Name"], "/web")
	check("inspect Image", inspect["Image"], "sha256:4bcff639")
	check("inspect Config.Image", config["Image"], "nginx:1.27")
	check("inspect Config.Labels", config["Labels"], wantLabels)
	check("inspect State.Status", nestedMapForTest(t, inspect, "State")["Status"], "running")
	// Guard against a filter that silently did nothing.
	check("inspect Config.Env", config["Env"], []any{})

	imageResp := newResponseForTest(t, http.MethodGet, "/images/sha256:4bcff639/json", `{
		"Id":"sha256:4bcff639",
		"RepoTags":["nginx:1.27"],
		"RepoDigests":["nginx@sha256:0123abcd"],
		"Architecture":"arm64",
		"Os":"linux",
		"Variant":"v8",
		"Created":"2026-01-02T03:04:05.000000006Z",
		"Config":{"Labels":`+labels+`}
	}`)
	if err := filter.ModifyResponse(imageResp); err != nil {
		t.Fatalf("ModifyResponse(image inspect) error = %v", err)
	}
	image := decodeBodyForTest(t, imageResp)
	check("image Id", image["Id"], "sha256:4bcff639")
	check("image RepoTags", image["RepoTags"], []any{"nginx:1.27"})
	check("image RepoDigests", image["RepoDigests"], []any{"nginx@sha256:0123abcd"})
	check("image Architecture", image["Architecture"], "arm64")
	check("image Os", image["Os"], "linux")
	check("image Variant", image["Variant"], "v8")
	check("image Created", image["Created"], "2026-01-02T03:04:05.000000006Z")
	check("image Config.Labels", nestedMapForTest(t, image, "Config")["Labels"], wantLabels)
}

// TestDockerVolumeBackupServiceFieldsSurviveDefaultRedaction pins the Swarm
// service list fields docker-volume-backup reads on a manager.
func TestDockerVolumeBackupServiceFieldsSurviveDefaultRedaction(t *testing.T) {
	t.Parallel()
	filter := New(defaultRedactionOptions())

	resp := newResponseForTest(t, http.MethodGet, "/v1.57/services?status=true", `[{
		"ID":"svc-1",
		"Spec":{
			"Name":"web",
			"Labels":{"docker-volume-backup.stop-during-backup":"true"},
			"Mode":{"Replicated":{"Replicas":3}},
			"TaskTemplate":{"ContainerSpec":{"Env":["API_KEY=secret"]}}
		}
	}]`)
	if err := filter.ModifyResponse(resp); err != nil {
		t.Fatalf("ModifyResponse(service list) error = %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read service list body: %v", err)
	}
	var list []map[string]any
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("unmarshal service list: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("service list length = %d, want 1", len(list))
	}
	check := func(field string, got, want any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %#v, want %#v", field, got, want)
		}
	}
	spec := nestedMapForTest(t, list[0], "Spec")
	check("service ID", list[0]["ID"], "svc-1")
	check("service Spec.Name", spec["Name"], "web")
	check("service Spec.Labels", spec["Labels"], map[string]any{"docker-volume-backup.stop-during-backup": "true"})
	check("service Spec.Mode.Replicated.Replicas", nestedMapForTest(t, nestedMapForTest(t, spec, "Mode"), "Replicated")["Replicas"], float64(3))
	// Guard against a filter that silently did nothing.
	check("service Env", nestedMapForTest(t, nestedMapForTest(t, spec, "TaskTemplate"), "ContainerSpec")["Env"], []any{})
}

// TestTSDProxyTargetFieldsSurviveRedaction pins the fields TSDProxy builds
// proxy targets from, with default redaction and with the autodetect opt-in.
func TestTSDProxyTargetFieldsSurviveRedaction(t *testing.T) {
	t.Parallel()
	filter := New(defaultRedactionOptions())

	check := func(field string, got, want any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %#v, want %#v", field, got, want)
		}
	}
	modify := func(f *Filter, path, body string) []byte {
		t.Helper()
		resp := newResponseForTest(t, http.MethodGet, path, body)
		if err := f.ModifyResponse(resp); err != nil {
			t.Fatalf("ModifyResponse(%s) error = %v", path, err)
		}
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read %s body: %v", path, err)
		}
		return raw
	}
	object := func(raw []byte) map[string]any {
		t.Helper()
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal object: %v", err)
		}
		return out
	}
	first := func(value any) map[string]any {
		t.Helper()
		list, ok := value.([]any)
		if !ok || len(list) != 1 {
			t.Fatalf("value = %#v, want one entry", value)
		}
		entry, ok := list[0].(map[string]any)
		if !ok {
			t.Fatalf("entry = %#v, want an object", list[0])
		}
		return entry
	}

	const inspectBody = `{
		"Id":"abc123",
		"Config":{"Hostname":"web-host","Env":["API_KEY=secret"]},
		"HostConfig":{"NetworkMode":"apps","PortBindings":{"80/tcp":[{"HostIp":"192.168.1.5","HostPort":"8080"}]}},
		"NetworkSettings":{
			"Ports":{"80/tcp":[{"HostIp":"192.168.1.5","HostPort":"8080"}]},
			"Networks":{"apps":{"IPAddress":"172.20.0.2","Gateway":"172.20.0.1"}}
		}
	}`
	const networksBody = `[{
		"Name":"bridge",
		"Options":{"com.docker.network.bridge.default_bridge":"true","com.docker.network.bridge.name":"docker0"},
		"IPAM":{"Config":[{"Subnet":"172.17.0.0/16","Gateway":"172.17.0.1"}]}
	}]`
	network := func(raw []byte) map[string]any {
		t.Helper()
		var list []any
		if err := json.Unmarshal(raw, &list); err != nil {
			t.Fatalf("unmarshal network list: %v", err)
		}
		return first(list)
	}

	inspect := object(modify(filter, "/v1.54/containers/abc123/json", inspectBody))
	config := nestedMapForTest(t, inspect, "Config")
	host := nestedMapForTest(t, inspect, "HostConfig")
	settings := nestedMapForTest(t, inspect, "NetworkSettings")
	check("inspect Config.Hostname", config["Hostname"], "web-host")
	check("inspect HostConfig.NetworkMode", host["NetworkMode"], "apps")
	if _, ok := nestedMapForTest(t, host, "PortBindings")["80/tcp"]; !ok {
		t.Errorf("inspect HostConfig.PortBindings = %#v, want key 80/tcp", host["PortBindings"])
	}
	check("inspect NetworkSettings.Ports HostPort", first(nestedMapForTest(t, settings, "Ports")["80/tcp"])["HostPort"], "8080")
	if _, ok := nestedMapForTest(t, settings, "Networks")["apps"]; !ok {
		t.Errorf("inspect NetworkSettings.Networks = %#v, want key apps", settings["Networks"])
	}
	// Guard against a filter that silently did nothing.
	check("inspect Config.Env", config["Env"], []any{})

	listed := network(modify(filter, "/v1.54/networks", networksBody))
	check("network Name", listed["Name"], "bridge")
	check("network default_bridge", nestedMapForTest(t, listed, "Options")["com.docker.network.bridge.default_bridge"], "true")

	service := object(modify(filter, "/v1.54/services/svc-1?insertDefaults=false", `{
		"ID":"svc-1",
		"Endpoint":{
			"Ports":[{"Protocol":"tcp","TargetPort":80,"PublishedPort":8080}],
			"VirtualIPs":[{"NetworkID":"net-1","Addr":"10.0.0.5/24"}]
		}
	}`))
	port := first(nestedMapForTest(t, service, "Endpoint")["Ports"])
	check("service Endpoint.Ports TargetPort", port["TargetPort"], float64(80))
	check("service Endpoint.Ports PublishedPort", port["PublishedPort"], float64(8080))

	opts := defaultRedactionOptions()
	opts.RedactNetworkTopology = false
	optedIn := New(opts)

	inspect = object(modify(optedIn, "/v1.54/containers/abc123/json", inspectBody))
	attached := nestedMapForTest(t, nestedMapForTest(t, nestedMapForTest(t, inspect, "NetworkSettings"), "Networks"), "apps")
	check("opt-in inspect IPAddress", attached["IPAddress"], "172.20.0.2")
	check("opt-in inspect Gateway", attached["Gateway"], "172.20.0.1")
	listed = network(modify(optedIn, "/v1.54/networks", networksBody))
	check("opt-in network IPAM.Config[0].Gateway", first(nestedMapForTest(t, listed, "IPAM")["Config"])["Gateway"], "172.17.0.1")
}

// TestAuthentikAndNetdataEnvRedaction pins that container Env reaches authentik
// unchanged, since it compares the outpost's Env on every reconcile, and stays
// emptied under netdata's default redaction.
func TestAuthentikAndNetdataEnvRedaction(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		preset string
		want   []any
	}{
		{"authentik.yaml", []any{"AUTHENTIK_HOST=https://auth.example.com"}},
		{"netdata.yaml", []any{}},
	} {
		cfg, err := config.Load(filepath.Join("..", "..", "configs", tc.preset))
		if err != nil {
			t.Fatalf("load %s: %v", tc.preset, err)
		}
		filter := New(Options{
			RedactContainerEnv:    cfg.Response.RedactContainerEnv,
			RedactMountPaths:      cfg.Response.RedactMountPaths,
			RedactNetworkTopology: cfg.Response.RedactNetworkTopology,
			RedactSensitiveData:   cfg.Response.RedactSensitiveData,
		})
		resp := newResponseForTest(t, http.MethodGet, "/v1.55/containers/abc123/json", `{
			"Id":"abc123",
			"Name":"/ak-outpost-proxy",
			"Config":{"Env":["AUTHENTIK_HOST=https://auth.example.com"]}
		}`)
		if err := filter.ModifyResponse(resp); err != nil {
			t.Fatalf("ModifyResponse(%s) error = %v", tc.preset, err)
		}
		inspect := decodeBodyForTest(t, resp)
		if got := nestedMapForTest(t, inspect, "Config")["Env"]; !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: Config.Env = %#v, want %#v", tc.preset, got, tc.want)
		}
	}
}
