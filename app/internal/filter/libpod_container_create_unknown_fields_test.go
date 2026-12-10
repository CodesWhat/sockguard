package filter

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func libpodUnknownFieldsRequest(body string) *http.Request {
	return httptest.NewRequest(http.MethodPost, "/libpod/containers/create", strings.NewReader(body))
}

func libpodUnknownFieldsInspect(t *testing.T, opts LibpodContainerCreateOptions, body string) (string, string, error) {
	t.Helper()
	logger, buf := unknownFieldsTestLogger()
	policy := newLibpodContainerCreatePolicy(opts)
	reason, err := policy.inspect(logger, libpodUnknownFieldsRequest(body), "/libpod/containers/create")
	return reason, buf.String(), err
}

// TestLibpodSpecGeneratorRootFieldsMatchSnapshot ties the Go list the walker
// is built from to the JSON snapshot the ownership drift test classifies.
func TestLibpodSpecGeneratorRootFieldsMatchSnapshot(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/podman-api/spec-generator-root-fields.json")
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	var snapshot struct {
		PodmanTag  string   `json:"podman_tag"`
		RootFields []string `json:"root_fields"`
	}
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if snapshot.PodmanTag == "" || len(snapshot.RootFields) == 0 {
		t.Fatal("snapshot records no podman_tag or no root_fields")
	}
	want := slices.Sorted(slices.Values(snapshot.RootFields))
	got := slices.Sorted(slices.Values(libpodSpecGeneratorRootFields))
	if !slices.Equal(got, want) {
		t.Fatalf("libpodSpecGeneratorRootFields differs from spec-generator-root-fields.json (%s)\nonly in the Go list: %v\nonly in the snapshot: %v\npaste the snapshot's root_fields into libpod_container_create_spec_fields.go",
			snapshot.PodmanTag, setDifference(got, want), setDifference(want, got))
	}
}

func setDifference(from, remove []string) []string {
	var out []string
	for _, name := range from {
		if !slices.Contains(remove, name) {
			out = append(out, name)
		}
	}
	return out
}

// Every field the inspector's struct reads must be known even if the snapshot
// ever lost it.
func TestLibpodKnownRootFieldsCoverTheInspectorStruct(t *testing.T) {
	known := libpodContainerCreateKnownRootFields()
	for _, name := range []string{"command", "env", "privileged", "netns", "mounts", "volumes", "devices", "healthconfig", "startupHealthConfig", "oom_score_adj", "seccomp_profile"} {
		if _, ok := known[canonicalFoldKey(name)]; !ok {
			t.Errorf("%s is not a known libpod root field", name)
		}
	}
	// The Docker names mean nothing on the SpecGenerator.
	for _, name := range []string{"HostConfig", "Cmd", "NetworkingConfig"} {
		if _, ok := known[canonicalFoldKey(name)]; ok {
			t.Errorf("%s is known on the libpod route; the Docker set must not leak in", name)
		}
	}
}

func TestLibpodContainerCreateUnknownFields(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string // nil: nothing unknown
	}{
		{"nothing unknown", `{"image":"nginx","privileged":false,"command":["a"]}`, nil},
		{"unknown root key", `{"image":"nginx","mystery":1}`, []string{"mystery"}},
		{"docker names are unknown here", `{"Image":"nginx","HostConfig":{"Privileged":true}}`, []string{"HostConfig"}},
		{"case variant of a known key", `{"IMAGE":"nginx","Cap_Add":["NET_ADMIN"],"HEALTHCONFIG":{"test":["NONE"]}}`, nil},
		{"case variant of an unknown key stays unknown", `{"MYSTERY":1}`, []string{"MYSTERY"}},
		{"mounts entry", `{"mounts":[{"type":"bind","source":"/a","destination":"/b","options":["ro"],"uidMappings":[{"containerID":0,"hostID":1,"size":1}],"gidMappings":[{"containerID":0,"hostID":1,"size":1}],"mystery":1}]}`, []string{"mounts[].mystery"}},
		{"mounts uid mapping entry", `{"mounts":[{"uidMappings":[{"containerID":0,"mystery":1}]}]}`, []string{"mounts[].uidMappings[].mystery"}},
		{"volumes entry", `{"volumes":[{"Name":"v","Dest":"/d","Options":["z"],"IsAnonymous":false,"SubPath":"s","mystery":1}]}`, []string{"volumes[].mystery"}},
		{"volumes known names fold", `{"volumes":[{"name":"v","DEST":"/d","subpath":"s"}]}`, nil},
		{"devices entry", `{"devices":[{"path":"/dev/null","type":"c","major":1,"minor":3,"fileMode":420,"uid":0,"gid":0,"mystery":1}]}`, []string{"devices[].mystery"}},
		{"host_device_list entry", `{"host_device_list":[{"path":"/dev/null","mystery":1}]}`, []string{"host_device_list[].mystery"}},
		{"healthconfig", `{"healthconfig":{"Test":["CMD"],"Interval":1,"Timeout":1,"StartPeriod":1,"StartInterval":1,"Retries":1,"mystery":1}}`, []string{"healthconfig.mystery"}},
		{"startupHealthConfig takes Successes", `{"startupHealthConfig":{"Test":["CMD"],"Successes":1,"mystery":1}}`, []string{"startupHealthConfig.mystery"}},
		{"healthconfig refuses Successes", `{"healthconfig":{"Successes":1}}`, []string{"healthconfig.Successes"}},
		{"log_configuration", `{"log_configuration":{"driver":"k8s-file","path":"/p","size":1,"labels":{"a":"b"},"options":{"a":"b"},"mystery":1}}`, []string{"log_configuration.mystery"}},
		{"idmappings", `{"idmappings":{"HostUIDMapping":true,"HostGIDMapping":true,"UIDMap":[{"container_id":0,"host_id":1,"size":1}],"GIDMap":null,"AutoUserNs":false,"AutoUserNsOpts":{"Size":1,"InitialSize":1,"PasswdFile":"","GroupFile":"","AdditionalUIDMappings":[{"container_id":0,"mystery":1}]},"mystery":1}}`, []string{"idmappings.AutoUserNsOpts.AdditionalUIDMappings[].mystery", "idmappings.mystery"}},
		{"idmappings UIDMap entry", `{"idmappings":{"UIDMap":[{"container_id":0,"mystery":1}]}}`, []string{"idmappings.UIDMap[].mystery"}},
		{"body not an object", `[1]`, nil},
		{"malformed", `{`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, field := range libpodContainerCreateSchema.unknownFields([]byte(tt.body)) {
				got = append(got, field.path)
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("unknown fields = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestLibpodContainerCreateDenyUnknownFields(t *testing.T) {
	deny := LibpodContainerCreateOptions{DenyUnknownFields: true}

	t.Run("non-zero unknown root key is denied", func(t *testing.T) {
		reason, _, err := libpodUnknownFieldsInspect(t, deny, `{"image":"nginx","mystery":"x"}`)
		if reason != "" {
			t.Fatalf("reason = %q, want a rejection error", reason)
		}
		rejection, ok := requestRejectionFromError(err)
		if !ok {
			t.Fatalf("error = %v, want a request rejection", err)
		}
		if rejection.status != http.StatusForbidden || rejection.reasonCode != reasonCodeContainerCreateUnknownField {
			t.Fatalf("rejection = %d %q, want 403 %q", rejection.status, rejection.reasonCode, reasonCodeContainerCreateUnknownField)
		}
		for _, want := range []string{"libpod container create denied", `"mystery"`, "libpod_container_create.unknown_fields"} {
			if !strings.Contains(rejection.reason, want) {
				t.Fatalf("reason = %q, want it to contain %q", rejection.reason, want)
			}
		}
	})

	t.Run("nested unknown key is denied", func(t *testing.T) {
		_, _, err := libpodUnknownFieldsInspect(t, deny, `{"image":"nginx","log_configuration":{"driver":"k8s-file","mystery":1}}`)
		rejection, ok := requestRejectionFromError(err)
		if !ok || !strings.Contains(rejection.reason, `"log_configuration.mystery"`) {
			t.Fatalf("error = %v, want a rejection naming log_configuration.mystery", err)
		}
	})

	for name, body := range map[string]string{
		"null":         `{"image":"nginx","mystery":null}`,
		"false":        `{"image":"nginx","mystery":false}`,
		"zero":         `{"image":"nginx","mystery":0}`,
		"empty string": `{"image":"nginx","mystery":""}`,
		"empty array":  `{"image":"nginx","mystery":[]}`,
		"empty object": `{"image":"nginx","mystery":{}}`,
		"nested zero":  `{"image":"nginx","healthconfig":{"mystery":0},"mounts":[{"mystery":null}]}`,
	} {
		t.Run("zero-valued unknown passes: "+name, func(t *testing.T) {
			// Judged by the unknown-field check alone: other gates refuse
			// some of these bodies for their own reasons.
			if err := newLibpodContainerCreatePolicy(deny).denyUnknownFields([]byte(body)); err != nil {
				t.Fatalf("denyUnknownFields() = %v; want the body to pass", err)
			}
		})
	}

	t.Run("a zero-valued unknown passes the whole inspector", func(t *testing.T) {
		reason, _, err := libpodUnknownFieldsInspect(t, deny, `{"image":"nginx","systemd":"false","mystery":0}`)
		if reason != "" || err != nil {
			t.Fatalf("inspect() = %q, %v; want allow", reason, err)
		}
	})

	t.Run("quotes the refused key", func(t *testing.T) {
		_, _, err := libpodUnknownFieldsInspect(t, deny, `{"image":"nginx","x\nlevel=ERROR":1}`)
		rejection, ok := requestRejectionFromError(err)
		if !ok || strings.Contains(rejection.reason, "\n") || !strings.Contains(rejection.reason, `\n`) {
			t.Fatalf("reason = %q, want the newline escaped", rejection.reason)
		}
	})

	t.Run("a repeated key yields to the ambiguity refusal", func(t *testing.T) {
		_, _, err := libpodUnknownFieldsInspect(t, deny, `{"image":"nginx","mystery":1,"MYSTERY":0}`)
		rejection, ok := requestRejectionFromError(err)
		if !ok || rejection.reasonCode != reasonCodeRequestBodyAmbiguous {
			t.Fatalf("error = %v, want the %s refusal", err, reasonCodeRequestBodyAmbiguous)
		}
	})
}

func TestLibpodContainerCreateWarnLogsAndAllows(t *testing.T) {
	body := `{"image":"nginx","systemd":"false","zeta":1,"alpha":true,"zero":0}`
	reason, logged, err := libpodUnknownFieldsInspect(t, LibpodContainerCreateOptions{WarnUnknownFields: true}, body)
	if reason != "" || err != nil {
		t.Fatalf("inspect() = %q, %v; warn must allow", reason, err)
	}
	lines := strings.Split(strings.TrimSpace(logged), "\n")
	if len(lines) != 1 {
		t.Fatalf("logged %d lines, want one:\n%s", len(lines), logged)
	}
	for _, want := range []string{"level=WARN", "libpod container create request body carries fields", `unknown_fields="\"alpha\", \"zero\", \"zeta\""`, "unknown_field_count=3", "zero_valued_unknown_field_count=1", "path=/libpod/containers/create"} {
		if !strings.Contains(lines[0], want) {
			t.Fatalf("log line = %s\nwant it to contain %s", lines[0], want)
		}
	}

	if _, quiet, _ := libpodUnknownFieldsInspect(t, LibpodContainerCreateOptions{WarnUnknownFields: true}, `{"image":"nginx","systemd":"false","cap_add":["CHOWN"]}`); quiet != "" {
		t.Fatalf("a known body logged: %s", quiet)
	}
}

func TestLibpodContainerCreateAllowModeDoesNoWork(t *testing.T) {
	body := `{"image":"nginx","systemd":"false","zeta":1,"healthconfig":{"mystery":1}}`
	reason, logged, err := libpodUnknownFieldsInspect(t, LibpodContainerCreateOptions{}, body)
	if reason != "" || err != nil || logged != "" {
		t.Fatalf("allow mode = %q, %v, log %q; want allow and silence", reason, err, logged)
	}

	policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{})
	logger, _ := unknownFieldsTestLogger()
	req := libpodUnknownFieldsRequest(body)
	raw := []byte(body)
	if allocs := testing.AllocsPerRun(100, func() {
		policy.reportUnknownFields(logger, req, raw)
		_ = policy.denyUnknownFields(raw)
	}); allocs != 0 {
		t.Fatalf("allow mode allocated %v times per call, want 0", allocs)
	}
	warn := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{WarnUnknownFields: true})
	if allocs := testing.AllocsPerRun(10, func() { warn.reportUnknownFields(logger, req, raw) }); allocs == 0 {
		t.Fatal("warn mode allocated nothing, so the zero-allocation check above proves nothing")
	}
}

// Every captured podman-remote create body, and every specgen fixture, carries
// only names the libpod walker knows.
func TestLibpodCreateFixturesPassUnknownFieldsDeny(t *testing.T) {
	var files []string
	for _, pattern := range []string{"testdata/libpod/*.json", "testdata/libpod/specgen/*.json"} {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatalf("glob %s: %v", pattern, err)
		}
		files = append(files, matches...)
	}
	if len(files) == 0 {
		t.Fatal("no libpod create fixtures found")
	}
	for _, file := range files {
		t.Run(file, func(t *testing.T) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if unknown := libpodContainerCreateSchema.unknownFields(raw); len(unknown) != 0 {
				t.Fatalf("fixture carries fields the libpod walker does not know: %+v", unknown)
			}
			reason, _, inspectErr := libpodUnknownFieldsInspect(t, LibpodContainerCreateOptions{DenyUnknownFields: true}, string(raw))
			if rejection, ok := requestRejectionFromError(inspectErr); ok && rejection.reasonCode == reasonCodeContainerCreateUnknownField {
				t.Fatalf("fixture refused by unknown_fields: deny: %q", rejection.reason)
			}
			_ = reason // other gates may refuse a fixture meant to trip them
		})
	}
}
