package filter_test

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/ownership"
)

const (
	harpContainer = "/containers/nc_app_test-deploy"
	harpCreate    = "/containers/create?name=nc_app_test-deploy"

	harpCreateBody = `{"Image":"ghcr.io/nextcloud/test-deploy:release","Hostname":"test-deploy","HostConfig":{"NetworkMode":"nextcloud","Mounts":[{"Type":"volume","Source":"nc_app_test-deploy_data","Target":"/nc_app_test-deploy_data","ReadOnly":false}],"RestartPolicy":{"Name":"unless-stopped"}},"Env":["APP_ID=test-deploy"],"NetworkingConfig":{"EndpointsConfig":{"nextcloud":{"Aliases":["test-deploy"]}}}}`

	harpExecStartBody = `{"Detach":false,"Tty":false}`
	harpVolumeBody    = `{"Name":"nc_app_test-deploy_data"}`

	harpRuleDeny = "not allowed by nextcloud-harp preset"
	harpTargetID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

// harpExecCommands are the argv HaRP v0.4.8 runs to install certificates
// (haproxy_agent.py, _install_system_certificates and _install_frp_certificates).
var harpExecCommands = [][]string{
	{"cat", "/etc/os-release"},
	{"mkdir", "-p", "/usr/local/share/ca-certificates"},
	{"mkdir", "-p", "/etc/pki/ca-trust/source/anchors"},
	{"mkdir", "-p", "/certs/frp"},
	{"update-ca-certificates"},
	{"update-ca-trust", "extract"},
}

type harpCase struct {
	name        string
	method      string
	path        string
	contentType string
	body        string
	// reason is a substring of the denial reason; empty means allowed.
	reason string
}

func checkHarPCase(t *testing.T, handler http.Handler, c harpCase) {
	t.Helper()

	req := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
	if c.contentType != "" {
		req.Header.Set("Content-Type", c.contentType)
	} else if c.body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if c.reason == "" {
		if rec.Code != http.StatusOK {
			t.Errorf("%s: %s %s returned %d (body %q), want 200", c.name, c.method, c.path, rec.Code, rec.Body.String())
		}
		return
	}
	var denial filter.DenialResponse
	if rec.Code != http.StatusForbidden || json.Unmarshal(rec.Body.Bytes(), &denial) != nil || !strings.Contains(denial.Reason, c.reason) {
		t.Errorf("%s: %s %s returned %d (body %q), want 403 with reason containing %q", c.name, c.method, c.path, rec.Code, rec.Body.String(), c.reason)
	}
}

func checkHarPCasesBothPrefixes(t *testing.T, handler http.Handler, cases []harpCase) {
	t.Helper()

	// HaRP's agent sends no version prefix; AppAPI v35.0.4 sends /v1.44.
	for _, prefix := range []string{"", "/v1.44"} {
		for _, c := range cases {
			c.name = prefix + " " + c.name
			c.path = prefix + c.path
			checkHarPCase(t, handler, c)
		}
	}
}

func loadHarPConfig(t *testing.T) *config.Config {
	t.Helper()

	cfg, err := config.Load(filepath.Join("..", "..", "configs", "nextcloud-harp.yaml"))
	if err != nil {
		t.Fatalf("load preset nextcloud-harp.yaml: %v", err)
	}
	return cfg
}

// loadHarPConfigUncommented loads the preset with the named commented blocks
// uncommented, so the opt-in tests read what an operator would turn on. A block
// is the "# key" line and the comment lines that follow it at the same indent.
func loadHarPConfigUncommented(t *testing.T, keys ...string) *config.Config {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("..", "..", "configs", "nextcloud-harp.yaml"))
	if err != nil {
		t.Fatalf("read preset nextcloud-harp.yaml: %v", err)
	}
	lines := strings.Split(string(raw), "\n")
	for _, key := range keys {
		start := slices.IndexFunc(lines, func(line string) bool { return strings.TrimSpace(line) == "# "+key })
		if start < 0 {
			t.Fatalf("nextcloud-harp.yaml has no commented block %q", key)
		}
		indent := lines[start][:strings.Index(lines[start], "#")]
		for i := start; i < len(lines) && strings.HasPrefix(lines[i], indent+"# "); i++ {
			lines[i] = indent + strings.TrimPrefix(lines[i], indent+"# ")
		}
		if key == "allowed_bind_mounts:" {
			// The preset says to remove the empty list when opting in.
			lines = slices.DeleteFunc(lines, func(line string) bool { return strings.TrimSpace(line) == "allowed_bind_mounts: []" })
		}
	}

	path := filepath.Join(t.TempDir(), "nextcloud-harp.yaml")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatalf("write preset copy: %v", err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load preset with %q uncommented: %v", keys, err)
	}
	return cfg
}

// buildHarPHandler adds the resource-limit guard, which enforces
// deny_published_ports, and stubs the exec inspectors serve.go wires.
func buildHarPHandler(t *testing.T, cfg *config.Config, stored map[string]filter.ExecInspectResult) http.Handler {
	t.Helper()

	policy := cfg.RequestBody.ToFilterOptions()
	policy.DenyResponseVerbosity = filter.DenyResponseVerbosityVerbose
	guard := filter.ResourceLimitGuardWithOptions(
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		filter.ResourceLimitGuardOptions{PolicyConfig: policy},
	)
	return guard(drydockPresetHandlerFromConfig(t, cfg, func(p *filter.PolicyConfig) {
		p.Exec.InspectStart = func(_ context.Context, id string) (filter.ExecInspectResult, bool, error) {
			r, ok := stored[id]
			return r, ok, nil
		}
		p.Exec.InspectTarget = func(context.Context, string) (filter.ExecTargetInspectResult, bool, error) {
			return filter.ExecTargetInspectResult{ContainerID: harpTargetID, ConfigUser: "node"}, true, nil
		}
	}))
}

func harpExecBody(t *testing.T, fields map[string]any) string {
	t.Helper()

	body := map[string]any{"AttachStdout": true, "AttachStderr": true, "Cmd": []string{"cat", "/etc/os-release"}}
	maps.Copy(body, fields)
	out, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal exec body: %v", err)
	}
	return string(out)
}

// harpCreateWith returns HaRP's create body with HostConfig fields replaced.
func harpCreateWith(t *testing.T, hostConfig map[string]any) string {
	t.Helper()

	var body map[string]any
	if err := json.Unmarshal([]byte(harpCreateBody), &body); err != nil {
		t.Fatalf("unmarshal create body: %v", err)
	}
	hc := body["HostConfig"].(map[string]any)
	maps.Copy(hc, hostConfig)
	out, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal create body: %v", err)
	}
	return string(out)
}

func harpTar(t *testing.T, headers ...tar.Header) string {
	t.Helper()

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range headers {
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		content := ""
		if h.Typeflag == tar.TypeReg {
			content = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
		}
		h.Size = int64(len(content))
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatalf("write tar header: %v", err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatalf("write tar content: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	return buf.String()
}

// TestNextcloudHaRPPresetConformance pins nextcloud/HaRP v0.4.8 and
// nextcloud/app_api v35.0.4. HaRP's haproxy_agent.py makes the install, start,
// stop, remove and certificate calls with no version prefix. AppAPI's
// lib/DeployActions/DockerActions.php sends ping, image pull and inspect,
// container inspect and logs through HaRP with /v1.44.
func TestNextcloudHaRPPresetConformance(t *testing.T) {
	cfg := loadHarPConfig(t)
	if cfg.InsecureAllowBodyBlindWrites {
		t.Fatal("nextcloud-harp.yaml must inspect exec bodies, not acknowledge body-blind writes")
	}
	if !cfg.Response.RedactContainerEnv || !cfg.Response.RedactMountPaths || !cfg.Response.RedactNetworkTopology || !cfg.Response.RedactSensitiveData {
		t.Fatal("nextcloud-harp.yaml must keep the response redaction defaults")
	}
	// Owner isolation is an opt-in: ExApps deployed before Sockguard have no
	// label and would be refused.
	if cfg.Ownership.Owner != "" {
		t.Fatalf("ownership.owner = %q, want none by default", cfg.Ownership.Owner)
	}

	handler := buildHarPHandler(t, cfg, nil)
	certs := harpTar(t,
		tar.Header{Name: "usr/local/share/ca-certificates/custom_ca_cert_0.crt"},
		tar.Header{Name: "etc/pki/ca-trust/source/anchors/custom_ca_cert_0.crt"},
		tar.Header{Name: "certs/frp/client.key"},
	)

	cases := []harpCase{
		{name: "ping", method: http.MethodGet, path: "/_ping"},
		{name: "ping-head", method: http.MethodHead, path: "/_ping"},
		{name: "image-pull", method: http.MethodPost, path: "/images/create?fromImage=ghcr.io%2Fnextcloud%2Ftest-deploy%3Arelease"},
		{name: "image-inspect", method: http.MethodGet, path: "/images/ghcr.io/nextcloud/test-deploy:release/json"},
		{name: "image-inspect-encoded", method: http.MethodGet, path: "/images/ghcr.io%2Fnextcloud%2Ftest-deploy%3Arelease/json"},
		{name: "container-inspect", method: http.MethodGet, path: harpContainer + "/json"},
		{name: "container-logs", method: http.MethodGet, path: harpContainer + "/logs?stdout=true&stderr=true&tail=all"},
		{name: "container-create", method: http.MethodPost, path: harpCreate, body: harpCreateBody},
		{name: "container-create-resource-limits", method: http.MethodPost, path: harpCreate, body: harpCreateWith(t, map[string]any{"Memory": 536870912, "NanoCPUs": 1000000000})},
		{name: "container-create-bridge", method: http.MethodPost, path: harpCreate, body: harpCreateWith(t, map[string]any{"NetworkMode": "bridge"})},
		{name: "container-start", method: http.MethodPost, path: harpContainer + "/start"},
		{name: "container-stop", method: http.MethodPost, path: harpContainer + "/stop"},
		{name: "container-remove", method: http.MethodDelete, path: harpContainer + "?force=true"},
		{name: "archive-put", method: http.MethodPut, path: harpContainer + "/archive?path=/", contentType: "application/x-tar", body: certs},
		{name: "exec-inspect", method: http.MethodGet, path: "/exec/abc/json"},
		{name: "volume-inspect", method: http.MethodGet, path: "/volumes/nc_app_test-deploy_data"},
		{name: "volume-remove", method: http.MethodDelete, path: "/volumes/nc_app_test-deploy_data"},
		{name: "volume-create", method: http.MethodPost, path: "/volumes/create", body: harpVolumeBody},
	}
	for _, cmd := range harpExecCommands {
		cases = append(cases, harpCase{name: "exec-create " + strings.Join(cmd, " "), method: http.MethodPost, path: harpContainer + "/exec", body: harpExecBody(t, map[string]any{"Cmd": cmd})})
	}
	checkHarPCasesBothPrefixes(t, handler, cases)
}

func TestNextcloudHaRPPresetDenials(t *testing.T) {
	handler := buildHarPHandler(t, loadHarPConfig(t), nil)

	create := func(name, body, reason string) harpCase {
		return harpCase{name: name, method: http.MethodPost, path: harpCreate, body: body, reason: reason}
	}
	mount := func(mounts ...map[string]any) string {
		return harpCreateWith(t, map[string]any{"Mounts": mounts})
	}
	hostConfig := func(name string, fields map[string]any, reason string) harpCase {
		return create(name, harpCreateWith(t, fields), reason)
	}
	// HaRP spells the read-only flag of an --mount entry "Readonly".
	bind := map[string]any{"Source": "/etc", "Target": "/host-etc", "Type": "bind", "Readonly": true}
	volume := map[string]any{"Type": "volume", "Source": "nc_app_test-deploy_data", "Target": "/nc_app_test-deploy_data", "ReadOnly": false}
	exec := func(name string, fields map[string]any, reason string) harpCase {
		return harpCase{name: name, method: http.MethodPost, path: harpContainer + "/exec", body: harpExecBody(t, fields), reason: reason}
	}
	archive := func(name, target, body, reason string) harpCase {
		return harpCase{name: name, method: http.MethodPut, path: harpContainer + "/archive?path=" + target, contentType: "application/x-tar", body: body, reason: reason}
	}
	volumeCreate := func(name, body, reason string) harpCase {
		return harpCase{name: name, method: http.MethodPost, path: "/volumes/create", body: body, reason: reason}
	}
	safeTar := harpTar(t, tar.Header{Name: "certs/frp/ca.crt"})

	cases := []harpCase{
		// Names on create.
		{name: "create-no-name", method: http.MethodPost, path: "/containers/create", body: harpCreateBody, reason: harpRuleDeny},
		{name: "create-other-name", method: http.MethodPost, path: "/containers/create?name=nextcloud", body: harpCreateBody, reason: harpRuleDeny},
		{name: "create-second-name", method: http.MethodPost, path: harpCreate + "&name=nextcloud", body: harpCreateBody, reason: harpRuleDeny},
		{name: "create-first-name-other", method: http.MethodPost, path: "/containers/create?name=nextcloud&name=nc_app_test-deploy", body: harpCreateBody, reason: harpRuleDeny},
		{name: "create-cased-second-name", method: http.MethodPost, path: harpCreate + "&Name=nextcloud", body: harpCreateBody, reason: harpRuleDeny},

		// Create body.
		create("create-bind-mount", mount(bind), `bind mount source "/etc"`),
		create("create-later-bind-mount", mount(volume, bind), `bind mount source "/etc"`),
		create("create-binds", harpCreateWith(t, map[string]any{"Binds": []string{"/:/host"}}), `bind mount source "/"`),
		create("create-privileged", harpCreateWith(t, map[string]any{"Privileged": true}), "privileged"),
		create("create-cap-add", harpCreateWith(t, map[string]any{"CapAdd": []string{"SYS_ADMIN"}}), "capabilit"),
		create("create-host-network", harpCreateWith(t, map[string]any{"NetworkMode": "host"}), "host network"),
		create("create-container-network", harpCreateWith(t, map[string]any{"NetworkMode": "container:nextcloud"}), "namespace"),
		create("create-devices", harpCreateWith(t, map[string]any{"Devices": []map[string]any{{"PathOnHost": "/dev/kfd", "PathInContainer": "/dev/kfd", "CgroupPermissions": "rwm"}}}), "device"),
		create("create-device-requests", harpCreateWith(t, map[string]any{"DeviceRequests": []map[string]any{{"Driver": "nvidia", "Count": -1, "Capabilities": [][]string{{"compute", "utility"}}}}}), "device request"),
		create("create-published-port", harpCreateWith(t, map[string]any{"PortBindings": map[string]any{"80/tcp": []map[string]any{{"HostPort": "8080"}}}}), "published ports"),
		create("create-runtime", harpCreateWith(t, map[string]any{"Runtime": "nvidia"}), "runtime"),
		create("create-stock-runtime", harpCreateWith(t, map[string]any{"Runtime": "runc"}), "runtime"),

		// Pull policy.
		{name: "pull-official", method: http.MethodPost, path: "/images/create?fromImage=alpine&tag=latest", reason: `registry "docker.io"`},
		{name: "pull-docker-io", method: http.MethodPost, path: "/images/create?fromImage=docker.io%2Fnextcloud%2Ftest-deploy%3Arelease", reason: `registry "docker.io"`},
		{name: "pull-other-registry", method: http.MethodPost, path: "/images/create?fromImage=evil.example.com%2Fapp%3A1", reason: "evil.example.com"},
		{name: "pull-import", method: http.MethodPost, path: "/images/create?fromSrc=https%3A%2F%2Fevil.example.com%2Fa.tar", reason: "import"},

		// Exec create.
		exec("exec-other-command", map[string]any{"Cmd": []string{"cat", "/etc/shadow"}}, "is not allowlisted"),
		exec("exec-extra-argument", map[string]any{"Cmd": []string{"update-ca-certificates", "--fresh"}}, "is not allowlisted"),
		exec("exec-shell", map[string]any{"Cmd": []string{"sh", "-c", "id"}}, "is not allowlisted"),
		exec("exec-root-user", map[string]any{"User": "root"}, "exec user is not allowlisted"),
		exec("exec-uid-user", map[string]any{"User": "1000"}, "exec user is not allowlisted"),
		exec("exec-ld-preload", map[string]any{"Env": []string{"LD_PRELOAD=/tmp/x.so"}}, `"LD_PRELOAD" is not allowlisted`),
		exec("exec-sentinel-env", map[string]any{"Env": []string{"SOCKGUARD_NO_EXEC_ENV=1"}}, "is denylisted"),
		exec("exec-empty-env-entry", map[string]any{"Env": []string{""}}, "is not allowlisted"),
		exec("exec-privileged", map[string]any{"Privileged": true}, "privileged exec"),
		exec("exec-working-dir", map[string]any{"WorkingDir": "/tmp"}, "working directory"),

		// Confinement and drivers.
		hostConfig("create-no-readonly-paths", map[string]any{"ReadonlyPaths": []string{}}, "ReadonlyPaths"),
		hostConfig("create-no-masked-paths", map[string]any{"MaskedPaths": []string{}}, "MaskedPaths"),
		hostConfig("create-unconfined-paths", map[string]any{"SecurityOpt": []string{"systempaths=unconfined"}}, "systempaths=unconfined"),
		hostConfig("create-unconfined-apparmor", map[string]any{"SecurityOpt": []string{"apparmor=unconfined"}}, "apparmor"),
		hostConfig("create-unconfined-seccomp", map[string]any{"SecurityOpt": []string{"seccomp=unconfined"}}, "seccomp"),
		hostConfig("create-inline-seccomp", map[string]any{"SecurityOpt": []string{`seccomp={"defaultAction":"SCMP_ACT_ALLOW"}`}}, "seccomp"),
		hostConfig("create-selinux-disable", map[string]any{"SecurityOpt": []string{"label=disable"}}, "SELinux"),
		hostConfig("create-selinux-type", map[string]any{"SecurityOpt": []string{"label=type:spc_t"}}, "selinux label override"),
		hostConfig("create-volume-driver", map[string]any{"VolumeDriver": "local-persist"}, "allowed_volume_drivers"),
		hostConfig("create-mount-volume-driver", map[string]any{"Mounts": []map[string]any{{"Type": "volume", "Source": "v", "Target": "/d", "VolumeOptions": map[string]any{"DriverConfig": map[string]any{"Name": "local-persist", "Options": map[string]string{"mountpoint": "/"}}}}}}, "volume driver"),
		hostConfig("create-log-driver", map[string]any{"LogConfig": map[string]any{"Type": "syslog", "Config": map[string]string{"syslog-address": "tcp://127.0.0.1:6379"}}}, "log driver"),

		// Archive upload.
		{name: "archive-other-path", method: http.MethodPut, path: harpContainer + "/archive?path=/etc", contentType: "application/x-tar", body: safeTar, reason: harpRuleDeny},
		{name: "archive-second-path", method: http.MethodPut, path: harpContainer + "/archive?path=/&path=/etc", contentType: "application/x-tar", body: safeTar, reason: harpRuleDeny},
		{name: "archive-download", method: http.MethodGet, path: harpContainer + "/archive?path=/", reason: harpRuleDeny},
		archive("archive-setuid", "/", harpTar(t, tar.Header{Name: "usr/bin/cat", Mode: 0o4755}), "setuid"),
		archive("archive-escaping-symlink", "/", harpTar(t, tar.Header{Name: "certs/x", Typeflag: tar.TypeSymlink, Linkname: "../../etc"}), "escapes the archive"),
		archive("archive-device-node", "/", harpTar(t, tar.Header{Name: "dev/sda", Typeflag: tar.TypeBlock}), "device node"),

		// Volume create.
		volumeCreate("volume-other-name", `{"Name":"nextcloud_data"}`, harpRuleDeny),
		volumeCreate("volume-no-data-suffix", `{"Name":"nc_app_test-deploy"}`, harpRuleDeny),
		volumeCreate("volume-no-name", `{}`, harpRuleDeny),
		volumeCreate("volume-driver-bind-option", `{"Name":"nc_app_test-deploy_data","DriverOpts":{"type":"none","o":"bind","device":"/"}}`, "driver options"),
		volumeCreate("volume-custom-driver", `{"Name":"nc_app_test-deploy_data","Driver":"nfs"}`, `driver "nfs"`),

		{name: "stop-signal", method: http.MethodPost, path: harpContainer + "/stop?signal=SIGKILL", reason: "stop with a signal"},
		{name: "stop-empty-signal", method: http.MethodPost, path: harpContainer + "/stop?signal=", reason: "stop with a signal"},
		{name: "stop-cased-signal", method: http.MethodPost, path: harpContainer + "/stop?Signal=SIGKILL", reason: "stop with a signal"},
		{name: "remove-volumes", method: http.MethodDelete, path: harpContainer + "?force=true&v=true", reason: "removal"},
	}

	// Every ExApp operation against containers and volumes outside the names.
	for _, id := range []string{"nextcloud", "old_nc_app_test-deploy"} {
		container := "/containers/" + id
		for _, c := range []harpCase{
			{name: "inspect", method: http.MethodGet, path: container + "/json"},
			{name: "logs", method: http.MethodGet, path: container + "/logs?stdout=true"},
			{name: "start", method: http.MethodPost, path: container + "/start"},
			{name: "stop", method: http.MethodPost, path: container + "/stop"},
			{name: "remove", method: http.MethodDelete, path: container + "?force=true"},
			{name: "archive", method: http.MethodPut, path: container + "/archive?path=/", contentType: "application/x-tar", body: safeTar},
			{name: "exec", method: http.MethodPost, path: container + "/exec", body: harpExecBody(t, nil)},
		} {
			c.name = id + "-" + c.name
			c.reason = harpRuleDeny
			cases = append(cases, c)
		}
	}
	for _, volume := range []string{"nextcloud_data", "nc_app_test-deploy", "old_nc_app_x_data"} {
		cases = append(cases,
			harpCase{name: volume + "-inspect", method: http.MethodGet, path: "/volumes/" + volume, reason: harpRuleDeny},
			harpCase{name: volume + "-remove", method: http.MethodDelete, path: "/volumes/" + volume, reason: harpRuleDeny},
		)
	}

	// Routes HaRP does not get at all, on an ExApp name where one applies.
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, "/version"},
		{http.MethodGet, "/info"},
		{http.MethodGet, "/containers/json"},
		{http.MethodGet, "/images/json"},
		{http.MethodGet, "/networks"},
		{http.MethodGet, "/networks/nextcloud"},
		{http.MethodPost, "/networks/create"},
		{http.MethodPost, "/networks/nextcloud/connect"},
		{http.MethodGet, "/events"},
		{http.MethodPost, "/build"},
		{http.MethodDelete, "/images/ghcr.io/nextcloud/test-deploy:release"},
		{http.MethodPost, harpContainer + "/update"},
		{http.MethodPost, harpContainer + "/rename?name=x"},
		{http.MethodPost, harpContainer + "/restart"},
		{http.MethodPost, harpContainer + "/kill"},
		{http.MethodPost, harpContainer + "/attach?stream=1"},
		{http.MethodGet, harpContainer + "/attach/ws"},
		{http.MethodGet, harpContainer + "/archive?path=/etc"},
		{http.MethodHead, harpContainer + "/archive?path=/etc"},
		{http.MethodGet, harpContainer + "/export"},
		{http.MethodGet, "/volumes"},
		{http.MethodPost, "/volumes/prune"},
		{http.MethodPost, "/containers/prune"},
	} {
		cases = append(cases, harpCase{name: route.method + " " + route.path, method: route.method, path: route.path, reason: harpRuleDeny})
	}

	checkHarPCasesBothPrefixes(t, handler, cases)

	for _, c := range exfilDenialCases {
		checkPresetStatus(t, handler, c)
	}
}

// TestNextcloudHaRPPresetExecStartRecheck drives HaRP's exec start against the
// stored session, the way serve.go wires it.
func TestNextcloudHaRPPresetExecStartRecheck(t *testing.T) {
	stored := map[string]filter.ExecInspectResult{
		"other":      {ContainerID: harpTargetID, Command: []string{"cat", "/etc/shadow"}},
		"privileged": {ContainerID: harpTargetID, Command: harpExecCommands[0], Privileged: true},
		"rootuser":   {ContainerID: harpTargetID, Command: harpExecCommands[0], User: "0"},
		// Docker stores the image's USER for an exec created with none.
		"configuser": {ContainerID: harpTargetID, Command: harpExecCommands[0], User: "node"},
	}
	for _, cmd := range harpExecCommands {
		stored[strings.ReplaceAll(strings.Join(cmd, "-"), "/", "_")] = filter.ExecInspectResult{ContainerID: harpTargetID, Command: cmd}
	}
	handler := buildHarPHandler(t, loadHarPConfig(t), stored)

	var cases []harpCase
	for id := range stored {
		c := harpCase{name: id, method: http.MethodPost, path: "/exec/" + id + "/start", body: harpExecStartBody}
		switch id {
		case "other":
			c.reason = "is not allowlisted"
		case "privileged":
			c.reason = "privileged exec"
		case "rootuser":
			c.reason = "exec user is not allowlisted"
		}
		cases = append(cases, c)
	}
	checkHarPCasesBothPrefixes(t, handler, cases)
}

// TestNextcloudHaRPPresetOptIns uncomments the preset's opt-ins and sends the
// body HaRP builds for each.
func TestNextcloudHaRPPresetOptIns(t *testing.T) {
	cfg := loadHarPConfigUncommented(t, "allow_host_network: true", "allowed_device_requests:", "allowed_devices:", "allowed_bind_mounts:")
	handler := buildHarPHandler(t, cfg, nil)
	devices := []map[string]any{}
	for _, device := range []string{"/dev/kfd", "/dev/dri"} {
		devices = append(devices, map[string]any{"PathOnHost": device, "PathInContainer": device, "CgroupPermissions": "rwm"})
	}
	for name, hostConfig := range map[string]map[string]any{
		"host-network": {"NetworkMode": "host"},
		"cuda":         {"DeviceRequests": []map[string]any{{"Driver": "nvidia", "Count": -1, "Capabilities": [][]string{{"compute", "utility"}}}}},
		"rocm":         {"Devices": devices},
		"mount":        {"Mounts": []map[string]any{{"Source": "/srv/nextcloud-data", "Target": "/data", "Type": "bind", "Readonly": true}}},
	} {
		checkHarPCase(t, handler, harpCase{name: name, method: http.MethodPost, path: harpCreate, body: harpCreateWith(t, hostConfig)})
	}
}

type harpDaemon struct {
	labels map[string]map[string]string
}

// RoundTrip answers the inspects the ownership layer makes.
func (d harpDaemon) RoundTrip(r *http.Request) (*http.Response, error) {
	status, payload := http.StatusNotFound, any(map[string]string{"message": "not found"})
	if labels, ok := d.labels[r.URL.Path]; ok {
		status = http.StatusOK
		payload = map[string]any{"Id": harpTargetID, "Labels": labels, "Config": map[string]any{"Labels": labels}}
	}
	if r.URL.Path == "/exec/abc/json" {
		status, payload = http.StatusOK, map[string]any{"ContainerID": "nc_app_legacy"}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
}

// TestNextcloudHaRPPresetOwnership uncomments the preset's ownership block and
// runs its rules in front of owner isolation. Without it, names alone let a
// create mount any existing volume.
func TestNextcloudHaRPPresetOwnership(t *testing.T) {
	cfg := loadHarPConfigUncommented(t, "ownership:")
	if cfg.Ownership.Owner != "nextcloud-harp" || !cfg.Ownership.AllowUnownedImages {
		t.Fatalf("uncommented ownership = %+v, want owner nextcloud-harp with unowned images", cfg.Ownership)
	}
	owned := map[string]string{"com.sockguard.owner": "nextcloud-harp"}
	daemon := harpDaemon{labels: map[string]map[string]string{
		"/images/ghcr.io/nextcloud/test-deploy:release/json": nil,
		"/volumes/nc_app_test-deploy_data":                   owned,
		"/volumes/nextcloud_data":                            nil,
		"/volumes/nc_app_legacy_data":                        nil,
		"/networks/nextcloud":                                owned,
		"/networks/nextcloud_backend":                        nil,
		"/containers/nc_app_test-deploy/json":                owned,
		"/containers/nc_app_legacy/json":                     nil,
	}}

	var forwarded string
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			body, _ := io.ReadAll(r.Body)
			forwarded = string(body)
		}
		if r.URL.Path == "/volumes/create" {
			// The ownership layer reads the created volume back.
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"Name":"nc_app_test-deploy_data","Labels":{"com.sockguard.owner":"nextcloud-harp"}}`)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	owners := ownership.MiddlewareWithRoundTripper(daemon, logger, ownership.Options{
		Owner:              cfg.Ownership.Owner,
		LabelKey:           cfg.Ownership.LabelKey,
		AllowUnownedImages: cfg.Ownership.AllowUnownedImages,
		ImplicitVolumes:    cfg.Ownership.ImplicitVolumes,
	})
	policy := cfg.RequestBody.ToFilterOptions()
	policy.DenyResponseVerbosity = filter.DenyResponseVerbosityVerbose
	handler := filter.MiddlewareWithOptions(compileDrydockRules(t, cfg.Rules), logger, filter.Options{
		PolicyConfig:          policy,
		AllowReadExfiltration: cfg.InsecureAllowReadExfiltration,
	})(owners(upstream))

	mounting := func(volume string) string {
		return harpCreateWith(t, map[string]any{"Mounts": []map[string]any{{"Type": "volume", "Source": volume, "Target": "/data"}}})
	}
	for _, c := range []struct {
		name, method, path, body string
		want                     int
	}{
		{"create-own-volume", http.MethodPost, harpCreate, harpCreateBody, http.StatusOK},
		{"create-foreign-volume", http.MethodPost, harpCreate, mounting("nextcloud_data"), http.StatusForbidden},
		{"create-foreign-volume-bind-syntax", http.MethodPost, harpCreate, harpCreateWith(t, map[string]any{"Binds": []string{"nextcloud_data:/data"}}), http.StatusForbidden},
		{"create-unlabeled-network", http.MethodPost, harpCreate, harpCreateWith(t, map[string]any{"NetworkMode": "nextcloud_backend"}), http.StatusForbidden},
		{"own-container-start", http.MethodPost, harpContainer + "/start", "", http.StatusOK},
		{"unlabeled-container-inspect", http.MethodGet, "/containers/nc_app_legacy/json", "", http.StatusForbidden},
		{"unlabeled-container-remove", http.MethodDelete, "/containers/nc_app_legacy?force=true", "", http.StatusForbidden},
		{"unlabeled-container-exec", http.MethodPost, "/containers/nc_app_legacy/exec", harpExecBody(t, nil), http.StatusForbidden},
		{"unlabeled-container-exec-inspect", http.MethodGet, "/exec/abc/json", "", http.StatusForbidden},
		{"unlabeled-volume-remove", http.MethodDelete, "/volumes/nc_app_legacy_data", "", http.StatusForbidden},
		// HaRP creates the volume when the inspect returns 404.
		{"missing-volume-inspect", http.MethodGet, "/volumes/nc_app_new_data", "", http.StatusNotFound},
		{"volume-create", http.MethodPost, "/volumes/create", harpVolumeBody, http.StatusOK},
	} {
		forwarded = ""
		req := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s: status = %d, want %d (body %q)", c.name, rec.Code, c.want, rec.Body.String())
		}
		if c.want == http.StatusOK && c.body != "" && !strings.Contains(forwarded, `"com.sockguard.owner":"nextcloud-harp"`) {
			t.Errorf("%s: forwarded body %q lacks the owner label", c.name, forwarded)
		}
	}
}
