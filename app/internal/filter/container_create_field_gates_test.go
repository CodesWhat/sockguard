package filter

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func fieldGateCompatCreate(t *testing.T, opts ContainerCreateOptions, body string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/containers/create", bytes.NewBufferString(body))
	reason, err := newContainerCreatePolicy(opts).inspect(nil, req, "/containers/create")
	return inspectorDenyReason(t, reason, err)
}

func TestContainerCreateOomScoreAdjGate(t *testing.T) {
	on := ContainerCreateOptions{DenyNegativeOomScoreAdj: true}
	const deny = "negative OOM score adjustment is not allowed"
	tests := []struct {
		name string
		opts ContainerCreateOptions
		body string
		want string
	}{
		{"-1 denied", on, `{"HostConfig":{"OomScoreAdj":-1}}`, deny},
		{"-1000 denied", on, `{"HostConfig":{"OomScoreAdj":-1000}}`, deny},
		{"key in another case denied", on, `{"HostConfig":{"oomscoreadj":-5}}`, deny},
		{"0 allowed", on, `{"HostConfig":{"OomScoreAdj":0}}`, ""},
		{"positive allowed", on, `{"HostConfig":{"OomScoreAdj":500}}`, ""},
		{"omitted allowed", on, `{"HostConfig":{}}`, ""},
		{"negative allowed when option off", ContainerCreateOptions{}, `{"HostConfig":{"OomScoreAdj":-1000}}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertCreateReason(t, fieldGateCompatCreate(t, tt.opts, tt.body), tt.want)
		})
	}
}

func TestContainerCreateOomScoreAdjDoesNotLeakAcrossReusedRequests(t *testing.T) {
	policy := newContainerCreatePolicy(ContainerCreateOptions{DenyNegativeOomScoreAdj: true})
	for _, body := range []string{`{"HostConfig":{"OomScoreAdj":-9}}`, `{"HostConfig":{}}`} {
		req := httptest.NewRequest(http.MethodPost, "/containers/create", bytes.NewBufferString(body))
		reason, err := policy.inspect(nil, req, "/containers/create")
		got := inspectorDenyReason(t, reason, err)
		if strings.Contains(body, "-9") != (got != "") {
			t.Fatalf("body %s: reason = %q", body, got)
		}
	}
}

func TestLibpodContainerCreateOomScoreAdjGate(t *testing.T) {
	on := LibpodContainerCreateOptions{DenyNegativeOomScoreAdj: true}
	const deny = "libpod container create denied: negative OOM score adjustment is not allowed"
	tests := []struct {
		name string
		opts LibpodContainerCreateOptions
		body string
		want string
	}{
		{"-1 denied", on, `{"image":"alpine","systemd":"false","oom_score_adj":-1}`, deny},
		{"-1000 denied", on, `{"image":"alpine","systemd":"false","oom_score_adj":-1000}`, deny},
		{"key in another case denied", on, `{"image":"alpine","systemd":"false","OOM_Score_Adj":-3}`, deny},
		{"0 allowed", on, `{"image":"alpine","systemd":"false","oom_score_adj":0}`, ""},
		{"positive allowed", on, `{"image":"alpine","systemd":"false","oom_score_adj":100}`, ""},
		{"omitted allowed", on, `{"image":"alpine","systemd":"false"}`, ""},
		{"null allowed", on, `{"image":"alpine","systemd":"false","oom_score_adj":null}`, ""},
		{"negative allowed when option off", LibpodContainerCreateOptions{}, `{"image":"alpine","systemd":"false","oom_score_adj":-1000}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := inspectLibpod(t, newLibpodContainerCreatePolicy(tt.opts), []byte(tt.body))
			if tt.want == "" {
				if got != "" {
					t.Fatalf("reason = %q, want allow", got)
				}
				return
			}
			if !strings.HasPrefix(got, tt.want) {
				t.Fatalf("reason = %q, want prefix %q", got, tt.want)
			}
		})
	}
}

// Container update can't set OomScoreAdj: the Engine API update body is
// Resources plus RestartPolicy, and Podman's native update takes a runtime-spec
// LinuxResources object. A body that carries the key anyway is not read by the
// update inspector, so the create gate is the only place it needs holding.
func TestContainerUpdateHasNoOomScoreAdjField(t *testing.T) {
	for _, field := range containerUpdateResourceControlFields {
		if strings.EqualFold(field, "OomScoreAdj") {
			t.Fatalf("OomScoreAdj is now a container update field; add an update gate")
		}
	}
}

func TestContainerCreateStorageOptGate(t *testing.T) {
	deny := ContainerCreateOptions{DenyStorageOpts: true}
	const reason = "container create denied: StorageOpt is not allowed (set allow_storage_opts: true)"
	tests := []struct {
		name string
		opts ContainerCreateOptions
		body string
		want string
	}{
		{"denied when allow_storage_opts is false", deny, `{"HostConfig":{"StorageOpt":{"size":"1T"}}}`, reason},
		{"key in another case denied", deny, `{"HostConfig":{"storageopt":{"size":"1T"}}}`, reason},
		{"empty value entry denied", deny, `{"HostConfig":{"StorageOpt":{"size":""}}}`, reason},
		{"empty map allowed", deny, `{"HostConfig":{"StorageOpt":{}}}`, ""},
		{"null allowed", deny, `{"HostConfig":{"StorageOpt":null}}`, ""},
		{"omitted allowed", deny, `{"HostConfig":{}}`, ""},
		{"default allows", ContainerCreateOptions{}, `{"HostConfig":{"StorageOpt":{"size":"1T"}}}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertCreateReason(t, fieldGateCompatCreate(t, tt.opts, tt.body), tt.want)
		})
	}
}

func TestContainerCreateStorageOptDoesNotLeakAcrossReusedRequests(t *testing.T) {
	policy := newContainerCreatePolicy(ContainerCreateOptions{DenyStorageOpts: true})
	for i, body := range []string{`{"HostConfig":{"StorageOpt":{"size":"1T"}}}`, `{"HostConfig":{}}`} {
		req := httptest.NewRequest(http.MethodPost, "/containers/create", bytes.NewBufferString(body))
		reason, err := policy.inspect(nil, req, "/containers/create")
		got := inspectorDenyReason(t, reason, err)
		if (i == 0) != (got != "") {
			t.Fatalf("body %s: reason = %q", body, got)
		}
	}
}

func TestContainerCreateVolumeDriverGate(t *testing.T) {
	allow := ContainerCreateOptions{AllowedVolumeDrivers: []string{"local", "nfs-vol"}}
	const driverDeny = `container create denied: VolumeDriver "rexray" is not in allowed_volume_drivers`
	const mountDeny = `container create denied: mount volume driver "rexray" is not in allowed_volume_drivers`
	tests := []struct {
		name string
		opts ContainerCreateOptions
		body string
		want string
	}{
		{"unset list allows any driver", ContainerCreateOptions{}, `{"HostConfig":{"VolumeDriver":"rexray"}}`, ""},
		{"empty list allows any mount driver", ContainerCreateOptions{AllowedVolumeDrivers: []string{}}, `{"HostConfig":{"Mounts":[{"Type":"volume","Target":"/d","VolumeOptions":{"DriverConfig":{"Name":"rexray"}}}]}}`, ""},
		{"VolumeDriver in list", allow, `{"HostConfig":{"VolumeDriver":"nfs-vol"}}`, ""},
		{"VolumeDriver empty", allow, `{"HostConfig":{"VolumeDriver":""}}`, ""},
		{"VolumeDriver omitted", allow, `{"HostConfig":{}}`, ""},
		{"VolumeDriver not in list", allow, `{"HostConfig":{"VolumeDriver":"rexray"}}`, driverDeny},
		{"VolumeDriver match is exact", allow, `{"HostConfig":{"VolumeDriver":"Local"}}`, `container create denied: VolumeDriver "Local" is not in allowed_volume_drivers`},
		{"VolumeDriver key in another case", allow, `{"HostConfig":{"volumedriver":"rexray"}}`, driverDeny},
		{"mount driver in list", allow, `{"HostConfig":{"Mounts":[{"Type":"volume","Target":"/d","VolumeOptions":{"DriverConfig":{"Name":"local"}}}]}}`, ""},
		{"mount driver empty", allow, `{"HostConfig":{"Mounts":[{"Type":"volume","Target":"/d","VolumeOptions":{"DriverConfig":{"Name":""}}}]}}`, ""},
		{"mount without driver config", allow, `{"HostConfig":{"Mounts":[{"Type":"volume","Target":"/d","VolumeOptions":{}}]}}`, ""},
		{"mount without volume options", allow, `{"HostConfig":{"Mounts":[{"Type":"volume","Target":"/d"}]}}`, ""},
		{"mount driver not in list", allow, `{"HostConfig":{"Mounts":[{"Type":"volume","Target":"/d","VolumeOptions":{"DriverConfig":{"Name":"rexray"}}}]}}`, mountDeny},
		{"second mount driver not in list", allow, `{"HostConfig":{"Mounts":[{"Type":"volume","Target":"/a","VolumeOptions":{"DriverConfig":{"Name":"local"}}},{"Type":"volume","Target":"/b","VolumeOptions":{"DriverConfig":{"Name":"rexray"}}}]}}`, mountDeny},
		{"allowed VolumeDriver does not excuse a mount driver", allow, `{"HostConfig":{"VolumeDriver":"local","Mounts":[{"Type":"volume","Target":"/d","VolumeOptions":{"DriverConfig":{"Name":"rexray"}}}]}}`, mountDeny},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertCreateReason(t, fieldGateCompatCreate(t, tt.opts, tt.body), tt.want)
		})
	}
}

func TestServiceVolumeDriverGate(t *testing.T) {
	const body = `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Mounts":[{"Type":"volume","Source":"v","Target":"/d","VolumeOptions":{"DriverConfig":{"Name":"%s"}}}]}}}`
	tests := []struct {
		name    string
		allowed []string
		driver  string
		want    string
	}{
		{"unset list allows", nil, "rexray", ""},
		{"in list", []string{"local"}, "local", ""},
		{"empty name", []string{"local"}, "", ""},
		{"not in list", []string{"local"}, "rexray", `service denied: mount volume driver "rexray" is not in allowed_volume_drivers`},
	}
	for _, tt := range tests {
		for _, path := range []string{"/services/create", "/services/abc/update"} {
			t.Run(tt.name+" "+path, func(t *testing.T) {
				policy := newServicePolicy(ServiceOptions{AllowedRegistries: []string{"docker.io"}, AllowedVolumeDrivers: tt.allowed})
				req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(strings.Replace(body, "%s", tt.driver, 1)))
				reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
				assertCreateReason(t, inspectorDenyReason(t, reason, err), tt.want)
			})
		}
	}
}

func assertCreateReason(t *testing.T, got, want string) {
	t.Helper()
	if want == "" {
		if got != "" {
			t.Fatalf("reason = %q, want allow", got)
		}
		return
	}
	if !strings.Contains(got, want) {
		t.Fatalf("reason = %q, want it to contain %q", got, want)
	}
}
