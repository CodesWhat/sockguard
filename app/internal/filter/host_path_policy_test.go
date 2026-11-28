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

func TestBlockVolumeAllowsOnlyModeledMountOptions(t *testing.T) {
	allowed := []string{"/srv/project/device"}
	for _, tt := range []struct {
		name string
		opts string
		deny bool
	}{
		{"generic flags", "ro,nodev", false},
		{"unmodeled filesystem option", "ro,fixture_option=value", true},
		{"unmodeled standalone flag", "ro,fixture_flag", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			options := map[string]string{"type": "ext4", "device": "/srv/project/device", "o": tt.opts}
			reason := denyLocalVolumeBindDeviceReason("local", options, allowed, "volume create")
			if denied := reason != ""; denied != tt.deny {
				t.Fatalf("denied = %t, want %t (reason %q)", denied, tt.deny, reason)
			}
		})
	}
}

func TestLocalVolumeRemoteMountContracts(t *testing.T) {
	for _, tc := range []struct {
		name, fsType, device, opts string
		allow                      bool
	}{
		{"NFS export", "nfs", "files.example:/exports/project", "ro,vers=4.1,hard", true},
		{"NFS addr export", "nfs4", ":/exports/project", "addr=files.example,rw,nolock", true},
		{"NFS IPv6 export", "nfs", "[2001:db8::1]:/project", "proto=tcp", true},
		{"NFS address required", "nfs", ":/exports/project", "rw", false},
		{"NFS option-shaped source", "nfs", "-fixture:/project", "ro", false},
		{"NFS opaque option", "nfs", "files.example:/project", "fixture_option=on", false},
		{"NFS option with whitespace", "nfs", "files.example:/project", "ro, addr=files.example", false},
		{"SMB share", "cifs", "//files.example/project", "vers=3.1.1,username=reader,uid=1000,file_mode=0640", true},
		{"SMB guest share", "smb3", "//files.example/project", "guest,ro", true},
		{"SMB missing share", "smb3", "//files.example/", "", false},
		{"SMB opaque option", "cifs", "//files.example/project", "fixture_option=on", false},
		{"tmpfs normal", "tmpfs", "tmpfs", "size=64m,mode=1777,uid=1000,gid=1000,nodev,noexec,nosuid", true},
		{"tmpfs implicit source", "tmpfs", "", "size=25%", true},
		{"tmpfs opaque option", "tmpfs", "tmpfs", "fixture_option=on", false},
		{"tmpfs invalid size", "tmpfs", "tmpfs", "size=fixture", false},
		{"host grant does not authorize an NFS source", "nfs", "/srv/project", "ro", false},
		{"host grant does not authorize a tmpfs source", "tmpfs", "/srv/project", "ro", false},
		{"unmodeled bind operation", "none", "/srv/project", "bind,fixture_option=on", false},
		{"untyped opaque option", "", "", "fixture_option=on", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := map[string]string{"o": tc.opts}
			if tc.fsType != "" {
				options["type"] = tc.fsType
			}
			if tc.device != "" {
				options["device"] = tc.device
			}
			reason := denyLocalVolumeBindDeviceReason("local", options, []string{"/srv/project"}, "volume create")
			if allowed := reason == ""; allowed != tc.allow {
				t.Fatalf("allowed = %t, want %t: %s", allowed, tc.allow, reason)
			}
		})
	}
}

func TestLocalVolumeRequiresCanonicalMountKeys(t *testing.T) {
	for _, opts := range []map[string]string{
		{"Type": "tmpfs"},
		{"type": "nfs", "device": "storage.example:/data", " O": "rw"},
		{"type": "tmpfs", "DEVICE": "tmpfs"},
		{"type": "tmpfs", "Type": "tmpfs"},
	} {
		if got := denyLocalVolumeBindDeviceReason("", opts, nil, "volume create"); got == "" {
			t.Errorf("allowed noncanonical local mount keys %v", opts)
		}
	}
}
