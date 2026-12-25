package responsefilter

import (
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"testing"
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
