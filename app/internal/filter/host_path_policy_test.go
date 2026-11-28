package filter

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestContainerCreateRequiresAnExactHostMountGrant(t *testing.T) {
	policy := newContainerCreatePolicy(ContainerCreateOptions{AllowedBindMounts: []string{"/srv/project"}})
	for _, test := range []struct {
		name string
		body string
		deny bool
	}{
		{"explicit bind", `{"HostConfig":{"Binds":["/srv/project:/project"]}}`, false},
		{"ordinary named volume", `{"HostConfig":{"Binds":["project:/project"]}}`, false},
		{"unlisted bind descendant", `{"HostConfig":{"Binds":["/srv/project/cache:/cache"]}}`, true},
		{"unlisted structured descendant", `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/srv/project/cache","Target":"/cache"}]}}`, true},
		{"noncanonical structured source", `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/srv/project/.","Target":"/project"}]}}`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(test.body))
			reason, err := policy.inspect(testLogger(), request, "/containers/create")
			if err != nil {
				t.Fatal(err)
			}
			if denied := reason != ""; denied != test.deny {
				t.Fatalf("denied = %t, want %t (reason %q)", denied, test.deny, reason)
			}
		})
	}
}

func TestLibpodInheritedMountGrants(t *testing.T) {
	for _, route := range []string{"/libpod/containers/create", "/libpod/pods/create"} {
		t.Run(route, func(t *testing.T) {
			allow, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: route, Action: ActionAllow})
			if err != nil {
				t.Fatal(err)
			}
			options := Options{PolicyConfig: PolicyConfig{
				DenyResponseVerbosity: DenyResponseVerbosityVerbose,
				LibpodContainerCreate: LibpodContainerCreateOptions{
					AllowedBindMounts: []string{"/srv/project"},
					AllowSystemdMode:  true,
				},
			}}
			handler := MiddlewareWithOptions([]*CompiledRule{allow}, testLogger(), options)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			for _, test := range []struct {
				name   string
				body   string
				status int
			}{
				{"configured mount", `{"mounts":[{"Type":"bind","Source":"/srv/project","Destination":"/project"}]}`, http.StatusNoContent},
				{"unlisted mount", `{"mounts":[{"Type":"bind","Source":"/srv/project/logs","Destination":"/logs"}]}`, http.StatusForbidden},
				{"unlisted overlay", `{"overlay_volumes":[{"source":"/srv/project/logs","destination":"/logs"}]}`, http.StatusForbidden},
				{"ordinary volume", `{"volumes":[{"Name":"cache","Dest":"/cache"}]}`, http.StatusNoContent},
				{"configured inline source", `{"volumes":[{"Name":"cache","Dest":"/cache","Options":["volume-opt=type=none","volume-opt=o=bind","volume-opt=device=/srv/project"]}]}`, http.StatusNoContent},
				{"unlisted inline source", `{"volumes":[{"Name":"cache","Dest":"/cache","Options":["volume-opt=type=none","volume-opt=o=bind","volume-opt=device=/srv/project/cache"]}]}`, http.StatusForbidden},
			} {
				t.Run(test.name, func(t *testing.T) {
					req := httptest.NewRequest(http.MethodPost, route, strings.NewReader(test.body))
					rec := httptest.NewRecorder()
					handler.ServeHTTP(rec, req)
					if rec.Code != test.status {
						t.Fatalf("status = %d, want %d: %s", rec.Code, test.status, rec.Body)
					}
				})
			}
		})
	}
}

func TestPluginMountSettingRequiresAnExplicitField(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{
		AllowedBindMounts:     []string{"/srv/project"},
		AllowedSetEnvPrefixes: []string{"PROJECT="},
	})
	for _, test := range []struct {
		name string
		body string
		deny bool
	}{
		{"exact source", `["project.source=/srv/project"]`, false},
		{"ambiguous setting", `["PROJECT=fixture-private-value"]`, true},
		{"qualified environment value", `["PROJECT.value=/srv/project"]`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := "/plugins/example/set"
			request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(test.body))
			reason, err := policy.inspect(testLogger(), request, path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(reason, "fixture-private-value") {
				t.Fatalf("denial disclosed the setting value: %q", reason)
			}
			if denied := reason != ""; denied != test.deny {
				t.Fatalf("denied = %t, want %t (reason %q)", denied, test.deny, reason)
			}
		})
	}
}

func TestLocalVolumeHostPolicyRejectsUnmodeledMountTypes(t *testing.T) {
	for _, device := range []string{"", "/srv/project"} {
		options := map[string]string{"type": "unknown-fixture-filesystem", "device": device}
		if reason := denyLocalVolumeBindDeviceReason("local", options, []string{"/srv/project"}, "volume create"); reason == "" {
			t.Fatalf("unmodeled filesystem permitted with device %q", device)
		}
	}
}

func TestPluginCreateRejectsUnmodeledMountTypes(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{AllowedBindMounts: []string{"/srv/project"}})
	config := `{"Mounts":[{"Type":"unknown-fixture-filesystem","Source":"/srv/project"}]}`
	payload := mustPluginCreateContextPayloadWithConfig(t, config, false)
	request := httptest.NewRequest(http.MethodPost, "/plugins/create", strings.NewReader(string(payload)))
	reason, err := policy.inspect(testLogger(), request, "/plugins/create")
	if err != nil || reason == "" {
		t.Fatalf("unmodeled plugin mount: denial = %q, error = %v", reason, err)
	}
}

func TestHostPathGrantAtRequestBoundary(t *testing.T) {
	grants := []string{"/srv/project"}
	rule, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/**", Action: ActionAllow})
	if err != nil {
		t.Fatal(err)
	}
	container := ContainerCreateOptions{AllowedBindMounts: grants}
	libpod := LibpodContainerCreateOptions{AllowedBindMounts: grants}
	opts := Options{PolicyConfig: PolicyConfig{
		ContainerCreate:       container,
		LibpodContainerCreate: libpod,
		Volume:                VolumeOptions{AllowDriverOpts: true, AllowedBindMounts: grants},
		LibpodVolume:          VolumeOptions{AllowDriverOpts: true, AllowedBindMounts: grants},
		Service:               ServiceOptions{AllowOfficial: true, AllowedBindMounts: grants},
		Plugin:                PluginOptions{AllowedBindMounts: grants},
	}}
	handler := MiddlewareWithOptions([]*CompiledRule{rule}, testLogger(), opts)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }),
	)
	for _, test := range []struct {
		path string
		body string
	}{
		{"/containers/create", `{"HostConfig":{"Binds":["SOURCE:/work"]}}`},
		{"/libpod/containers/create", `{"systemd":"false","mounts":[{"type":"bind","source":"SOURCE","destination":"/work"}]}`},
		{"/libpod/pods/create", `{"mounts":[{"type":"bind","source":"SOURCE","destination":"/work"}]}`},
		{"/volumes/create", `{"DriverOpts":{"type":"none","o":"bind","device":"SOURCE"}}`},
		{"/libpod/volumes/create", `{"Options":{"type":"none","o":"bind","device":"SOURCE"}}`},
		{"/services/create", `{"TaskTemplate":{"ContainerSpec":{"Image":"alpine","Mounts":[{"Type":"bind","Source":"SOURCE","Target":"/work"}]}}}`},
		{"/services/unit/update", `{"TaskTemplate":{"ContainerSpec":{"Image":"alpine","Mounts":[{"Type":"bind","Source":"SOURCE","Target":"/work"}]}}}`},
		{"/plugins/unit/set", `["project.source=SOURCE"]`},
		{"/plugins/pull", `[{"Name":"mount","Value":["SOURCE"]}]`},
		{"/plugins/unit/upgrade", `[{"Name":"mount","Value":["SOURCE"]}]`},
	} {
		t.Run(test.path, func(t *testing.T) {
			for _, source := range []struct {
				path string
				want int
			}{
				{"/srv/project", http.StatusNoContent},
				{"/srv/project/cache", http.StatusForbidden},
			} {
				request := httptest.NewRequest(http.MethodPost, test.path, strings.NewReader(strings.ReplaceAll(test.body, "SOURCE", source.path)))
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, request)
				if response.Code != source.want {
					t.Errorf("source %q: status = %d, want %d (%s)", source.path, response.Code, source.want, response.Body)
				}
			}
		})
	}
}
