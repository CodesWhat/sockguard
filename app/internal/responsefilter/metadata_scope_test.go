package responsefilter

import (
	"encoding/json"
	"net/http"
	"reflect"
	"testing"
)

func filterGETJSONForTest(t *testing.T, opts Options, path, body string) any {
	t.Helper()
	resp := newResponseForTest(t, http.MethodGet, path, body)
	if err := New(opts).ModifyResponse(resp); err != nil {
		t.Fatalf("ModifyResponse() error = %v", err)
	}
	var got any
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return got
}

func TestContainerInspectRedactsResolverAndHostMappingsUnderTopology(t *testing.T) {
	t.Parallel()
	const body = `{"Id":"c1","HostConfig":{"NetworkMode":"bridge","Dns":["10.0.0.2"],"DnsOptions":["ndots:2"],"DnsSearch":["corp.example"],"ExtraHosts":["db:10.0.0.9"]}}`
	for _, path := range []string{"/v1.53/containers/c1/json", "/v5.0.0/libpod/containers/c1/json"} {
		got := filterGETJSONForTest(t, Options{RedactNetworkTopology: true}, path, body).(map[string]any)["HostConfig"].(map[string]any)
		for _, key := range []string{"Dns", "DnsSearch", "ExtraHosts"} {
			if v, ok := got[key].([]any); !ok || len(v) != 0 {
				t.Errorf("%s HostConfig.%s = %v, want empty array", path, key, got[key])
			}
		}
		if !reflect.DeepEqual(got["DnsOptions"], []any{"ndots:2"}) || got["NetworkMode"] != "bridge" {
			t.Errorf("%s unrelated HostConfig fields changed: %v", path, got)
		}
		kept := filterGETJSONForTest(t, Options{RedactContainerEnv: true}, path, body).(map[string]any)["HostConfig"].(map[string]any)
		if !reflect.DeepEqual(kept["Dns"], []any{"10.0.0.2"}) {
			t.Errorf("%s Dns changed without topology redaction: %v", path, kept["Dns"])
		}
	}
}

func TestContainerInspectRejectsMalformedResolverFields(t *testing.T) {
	t.Parallel()
	resp := newResponseForTest(t, http.MethodGet, "/containers/c1/json", `{"HostConfig":{"Dns":"10.0.0.2"}}`)
	if err := New(Options{RedactNetworkTopology: true}).ModifyResponse(resp); err == nil {
		t.Fatal("ModifyResponse() succeeded on a non-array Dns field")
	}
}

func TestSwarmSpecsRedactResolverAndHostMappingsUnderTopology(t *testing.T) {
	t.Parallel()
	spec := `{"ContainerSpec":{"Image":"x","Hosts":["10.0.0.9 db"],"DNSConfig":{"Nameservers":["10.0.0.2"],"Search":["corp.example"],"Options":["ndots:2"]}}}`
	cases := map[string]string{
		"/services/s1": `{"ID":"s1","Spec":{"TaskTemplate":` + spec + `},"PreviousSpec":{"TaskTemplate":` + spec + `}}`,
		"/tasks/t1":    `{"ID":"t1","Spec":` + spec + `}`,
	}
	for path, body := range cases {
		got := filterGETJSONForTest(t, Options{RedactNetworkTopology: true}, path, body).(map[string]any)
		var specs []map[string]any
		if task, ok := got["Spec"].(map[string]any); ok {
			if tt, ok := task["TaskTemplate"].(map[string]any); ok {
				specs = append(specs, tt)
			} else {
				specs = append(specs, task)
			}
		}
		if prev, ok := got["PreviousSpec"].(map[string]any); ok {
			specs = append(specs, prev["TaskTemplate"].(map[string]any))
		}
		if len(specs) == 0 {
			t.Fatalf("%s: no specs in %v", path, got)
		}
		for _, s := range specs {
			cs := s["ContainerSpec"].(map[string]any)
			dns := cs["DNSConfig"].(map[string]any)
			if len(cs["Hosts"].([]any)) != 0 || len(dns["Nameservers"].([]any)) != 0 || len(dns["Search"].([]any)) != 0 {
				t.Errorf("%s resolver data survived: %v", path, cs)
			}
			if !reflect.DeepEqual(dns["Options"], []any{"ndots:2"}) {
				t.Errorf("%s DNS options changed: %v", path, dns)
			}
		}
	}
}

func TestSwarmSpecKeepsResolverFieldsWithoutTopologyRedaction(t *testing.T) {
	t.Parallel()
	body := `{"ID":"t1","Spec":{"ContainerSpec":{"Hosts":["10.0.0.9 db"]}}}`
	got := filterGETJSONForTest(t, Options{RedactContainerEnv: true}, "/tasks/t1", body).(map[string]any)
	hosts := got["Spec"].(map[string]any)["ContainerSpec"].(map[string]any)["Hosts"]
	if !reflect.DeepEqual(hosts, []any{"10.0.0.9 db"}) {
		t.Fatalf("Hosts = %v", hosts)
	}
}

func TestImageHistoryRedactsClassicMetadataUnderAnyShell(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"/bin/bash -c #(nop)  ENV API_KEY=abc":                 "ENV <redacted>",
		"/bin/bash -o pipefail -c #(nop)  ARG DB_PASS=hunter2": "ARG <redacted>",
		"cmd /S /C #(nop) ENV API_KEY=abc":                     "ENV <redacted>",
		"/bin/sh -c #(nop)  ENV API_KEY=abc":                   "ENV <redacted>",
		"#(nop) ENV API_KEY=abc":                               "ENV <redacted>",
		"/bin/bash -c #(nop)  LABEL a=b":                       "/bin/bash -c #(nop)  LABEL a=b",
		"/bin/bash -c #(nop)  ENVIRONMENT=x":                   "/bin/bash -c #(nop)  ENVIRONMENT=x",
		"/bin/bash -c echo hi":                                 "/bin/bash -c echo hi",
		"/bin/bash -c echo#(nop) ENV A=b":                      "/bin/bash -c echo#(nop) ENV A=b",
		"|1 API_KEY=abc /bin/bash -c #(nop)  ENV X=1":          "ENV <redacted>",
	}
	for in, want := range cases {
		if got := redactHistoryCreatedBy(in); got != want {
			t.Errorf("redactHistoryCreatedBy(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestImageInspectRedactsLegacyBuildCommand(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		cmd  string
		want any
	}{
		{"classic env", `["/bin/sh","-c","#(nop) ","ENV API_KEY=abc123"]`, []any{"ENV <redacted>"}},
		{"custom shell arg", `["/bin/bash","-c","#(nop) ","ARG DB_PASS=hunter2"]`, []any{"ARG <redacted>"}},
		{"build arg run", `["|1","API_KEY=abc","/bin/sh","-c","make"]`, []any{"<redacted>"}},
		{"benign", `["kept"]`, []any{"kept"}},
		{"label step", `["/bin/sh","-c","#(nop) ","LABEL a=b"]`, []any{"/bin/sh", "-c", "#(nop) ", "LABEL a=b"}},
	} {
		body := `{"Id":"sha256:kept","Config":{"Cmd":["/app"]},"ContainerConfig":{"Env":["A=b"],"Cmd":` + tc.cmd + `}}`
		got := filterGETJSONForTest(t, Options{RedactContainerEnv: true}, "/v1.43/images/app:1/json", body).(map[string]any)
		cc := got["ContainerConfig"].(map[string]any)
		if !reflect.DeepEqual(cc["Cmd"], tc.want) {
			t.Errorf("%s: ContainerConfig.Cmd = %v, want %v", tc.name, cc["Cmd"], tc.want)
		}
		if !reflect.DeepEqual(got["Config"].(map[string]any)["Cmd"], []any{"/app"}) {
			t.Errorf("%s: Config.Cmd changed", tc.name)
		}
	}
}

func TestImageInspectRejectsMalformedLegacyBuildCommand(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		`{"ContainerConfig":{"Cmd":"ENV A=b"}}`,
		`{"ContainerConfig":{"Cmd":["ENV A=b",1]}}`,
	} {
		resp := newResponseForTest(t, http.MethodGet, "/images/app:1/json", body)
		if err := New(Options{RedactContainerEnv: true}).ModifyResponse(resp); err == nil {
			t.Errorf("ModifyResponse(%s) succeeded", body)
		}
	}
}

func TestContainerInspectRedactsDeviceHostPaths(t *testing.T) {
	t.Parallel()
	const body = `{"Id":"c1","HostConfig":{"Devices":[{"PathOnHost":"/dev/disk/by-id/ata-SECRET","PathInContainer":"/dev/sda","CgroupPermissions":"rwm"}]}}`
	for _, path := range []string{"/v1.53/containers/c1/json", "/v5.0.0/libpod/containers/c1/json"} {
		got := filterGETJSONForTest(t, Options{RedactMountPaths: true}, path, body).(map[string]any)
		dev := got["HostConfig"].(map[string]any)["Devices"].([]any)[0].(map[string]any)
		if dev["PathOnHost"] != redactedValue || dev["PathInContainer"] != "/dev/sda" || dev["CgroupPermissions"] != "rwm" {
			t.Errorf("%s device = %v", path, dev)
		}
		kept := filterGETJSONForTest(t, Options{RedactContainerEnv: true}, path, body).(map[string]any)
		if kept["HostConfig"].(map[string]any)["Devices"].([]any)[0].(map[string]any)["PathOnHost"] != "/dev/disk/by-id/ata-SECRET" {
			t.Errorf("%s device path changed without mount-path redaction", path)
		}
	}
}

func TestVolumeReadsRedactClusterVolumeSecretReferences(t *testing.T) {
	t.Parallel()
	volume := `{"Name":"v","Driver":"csi","ClusterVolume":{"ID":"cv","Spec":{"Group":"g","Secrets":[{"Key":"password","Secret":"sec-id"}]}}}`
	for path, body := range map[string]string{
		"/volumes/v": volume,
		"/volumes":   `{"Volumes":[` + volume + `],"Warnings":null}`,
	} {
		got := filterGETJSONForTest(t, Options{RedactSensitiveData: true}, path, body).(map[string]any)
		v := got
		if list, ok := got["Volumes"].([]any); ok {
			v = list[0].(map[string]any)
		}
		spec := v["ClusterVolume"].(map[string]any)["Spec"].(map[string]any)
		secret := spec["Secrets"].([]any)[0].(map[string]any)
		if secret["Key"] != redactedValue || secret["Secret"] != redactedValue || spec["Group"] != "g" {
			t.Errorf("%s secrets = %v", path, spec)
		}
	}
	got := filterGETJSONForTest(t, Options{RedactMountPaths: true}, "/volumes/v", volume).(map[string]any)
	secret := got["ClusterVolume"].(map[string]any)["Spec"].(map[string]any)["Secrets"].([]any)[0].(map[string]any)
	if secret["Secret"] != "sec-id" {
		t.Errorf("secret reference changed without redact_sensitive_data: %v", secret)
	}
}
