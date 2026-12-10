package filter

import (
	"strconv"
	"strings"
	"testing"
)

func denyUnknownFieldsInspect(t *testing.T, body string) (string, error) {
	t.Helper()
	policy := newContainerCreatePolicy(ContainerCreateOptions{DenyUnknownFields: true})
	logger, _ := unknownFieldsTestLogger()
	return policy.inspect(logger, unknownFieldsTestRequest(t, body), "/containers/create")
}

func TestContainerCreateDenyUnknownFields(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		wantPath string // empty means the body must pass
	}{
		{"non-zero HostConfig key", `{"Image":"nginx","HostConfig":{"Mystery":"x"}}`, `"HostConfig.Mystery"`},
		{"non-zero root key", `{"Image":"nginx","Mystery":1}`, `"Mystery"`},
		{"null passes", `{"Image":"nginx","HostConfig":{"Mystery":null}}`, ""},
		{"zero number passes", `{"Image":"nginx","HostConfig":{"Mystery":0}}`, ""},
		{"zero float passes", `{"Image":"nginx","HostConfig":{"Mystery":0.0}}`, ""},
		{"empty string passes", `{"Image":"nginx","HostConfig":{"Mystery":""}}`, ""},
		{"empty array passes", `{"Image":"nginx","HostConfig":{"Mystery":[]}}`, ""},
		{"spaced empty array passes", `{"Image":"nginx","HostConfig":{"Mystery":[ ]}}`, ""},
		{"empty object passes", `{"Image":"nginx","HostConfig":{"Mystery":{}}}`, ""},
		{"false passes", `{"Image":"nginx","HostConfig":{"Mystery":false}}`, ""},
		{"true is refused", `{"Image":"nginx","HostConfig":{"Mystery":true}}`, `"HostConfig.Mystery"`},
		{"non-zero number is refused", `{"Image":"nginx","HostConfig":{"Mystery":0.5}}`, `"HostConfig.Mystery"`},
		{"array of zeros is refused", `{"Image":"nginx","HostConfig":{"Mystery":[0]}}`, `"HostConfig.Mystery"`},
		{"object with a key is refused", `{"Image":"nginx","HostConfig":{"Mystery":{"a":null}}}`, `"HostConfig.Mystery"`},
		{"case variant of a known key passes", `{"image":"nginx","hostconfig":{"DNS":["1.1.1.1"],"networkmode":"bridge"}}`, ""},
		{"legacy KernelMemory passes", `{"Image":"nginx","HostConfig":{"KernelMemory":1048576,"kernelmemorytcp":1}}`, ""},
		{"case variant of a struct key passes", `{"Image":"nginx","HostConfig":{"MEMORY":0,"privileged":false}}`, ""},
		{"first in sorted order is named", `{"Zeta":1,"HostConfig":{"Beta":1,"Alpha":0},"Alpha2":1}`, `"Alpha2"`},
		{"zero entries do not shadow a later non-zero one", `{"Aaa":0,"Bbb":1}`, `"Bbb"`},

		{"Mounts entry", `{"HostConfig":{"Mounts":[{"Type":"bind","Foo":1}]}}`, `"HostConfig.Mounts[].Foo"`},
		{"Mounts BindOptions", `{"HostConfig":{"Mounts":[{"Type":"bind","BindOptions":{"Foo":1}}]}}`, `"HostConfig.Mounts[].BindOptions.Foo"`},
		{"Mounts VolumeOptions", `{"HostConfig":{"Mounts":[{"Type":"volume","VolumeOptions":{"Foo":1}}]}}`, `"HostConfig.Mounts[].VolumeOptions.Foo"`},
		{"Mounts VolumeOptions DriverConfig", `{"HostConfig":{"Mounts":[{"Type":"volume","VolumeOptions":{"DriverConfig":{"Foo":1}}}]}}`, `"HostConfig.Mounts[].VolumeOptions.DriverConfig.Foo"`},
		{"Mounts ImageOptions", `{"HostConfig":{"Mounts":[{"Type":"image","ImageOptions":{"Foo":1}}]}}`, `"HostConfig.Mounts[].ImageOptions.Foo"`},
		{"Mounts TmpfsOptions", `{"HostConfig":{"Mounts":[{"Type":"tmpfs","TmpfsOptions":{"Foo":1}}]}}`, `"HostConfig.Mounts[].TmpfsOptions.Foo"`},
		{"LogConfig", `{"HostConfig":{"LogConfig":{"Type":"json-file","Foo":1}}}`, `"HostConfig.LogConfig.Foo"`},
		{"Healthcheck", `{"Healthcheck":{"Test":["NONE"],"Foo":1}}`, `"Healthcheck.Foo"`},
		{"NetworkingConfig", `{"NetworkingConfig":{"Foo":1}}`, `"NetworkingConfig.Foo"`},
		{"EndpointsConfig entry", `{"NetworkingConfig":{"EndpointsConfig":{"app-net":{"Foo":1}}}}`, `"NetworkingConfig.EndpointsConfig.*.Foo"`},
		{"EndpointsConfig IPAMConfig", `{"NetworkingConfig":{"EndpointsConfig":{"app-net":{"IPAMConfig":{"Foo":1}}}}}`, `"NetworkingConfig.EndpointsConfig.*.IPAMConfig.Foo"`},
		{"nested key in the second Mounts entry", `{"HostConfig":{"Mounts":[{"Type":"volume"},{"Type":"volume","VolumeOptions":{"Foo":1}}]}}`, `"HostConfig.Mounts[].VolumeOptions.Foo"`},
		{"nested zero values pass", `{"HostConfig":{"LogConfig":{"Foo":null},"Mounts":[{"Type":"bind","BindOptions":{"Foo":0}}]},"Healthcheck":{"Foo":""},"NetworkingConfig":{"EndpointsConfig":{"n":{"Foo":[],"IPAMConfig":{"Foo":false}}}}}`, ""},
		{"known nested names pass", `{"HostConfig":{"LogConfig":{"Type":"json-file","Config":{"a":"b"}},"Mounts":[{"Type":"bind","Source":"/a","Target":"/b","ReadOnly":true,"BindOptions":{"Propagation":"rprivate","NonRecursive":true,"CreateMountpoint":true,"ReadOnlyNonRecursive":true,"ReadOnlyForceRecursive":true}},{"Type":"volume","VolumeOptions":{"NoCopy":true,"Labels":{"a":"b"},"Subpath":"x","DriverConfig":{"Name":"local","Options":{"a":"b"}}}},{"Type":"tmpfs","TmpfsOptions":{"SizeBytes":1,"Mode":1,"Options":[["exec"]]}},{"Type":"image","ImageOptions":{"Subpath":"x"}}]},"Healthcheck":{"Test":["NONE"],"Interval":1,"Timeout":1,"Retries":1,"StartPeriod":1,"StartInterval":1},"NetworkingConfig":{"EndpointsConfig":{"n":{"IPAMConfig":{"IPv4Address":"1.1.1.1","IPv6Address":"::1","LinkLocalIPs":["a"]},"Links":["a"],"Aliases":["a"],"MacAddress":"m","DriverOpts":{"a":"b"},"GwPriority":1,"NetworkID":"n","EndpointID":"e","Gateway":"g","IPAddress":"i","IPPrefixLen":1,"IPv6Gateway":"g","GlobalIPv6Address":"a","GlobalIPv6PrefixLen":1,"DNSNames":["a"]}}}}`, ""},
		{"case variants of nested known names pass", `{"hostconfig":{"logconfig":{"TYPE":"x"},"MOUNTS":[{"bindoptions":{"PROPAGATION":"x"}}]},"networkingconfig":{"endpointsconfig":{"n":{"DNSNAMES":["a"],"ipamconfig":{"ipv4address":"1.1.1.1"}}}}}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.wantPath == "" {
				// Judged by the unknown-field check alone: some of these bodies
				// carry mounts the bind and mount-type gates refuse for their own
				// reasons.
				policy := newContainerCreatePolicy(ContainerCreateOptions{DenyUnknownFields: true})
				if err := policy.denyUnknownFields([]byte(tt.body)); err != nil {
					t.Fatalf("denyUnknownFields() = %v; want the body to pass", err)
				}
				return
			}
			reason, err := denyUnknownFieldsInspect(t, tt.body)
			if reason != "" {
				t.Fatalf("inspect() reason = %q, want a rejection error", reason)
			}
			rejection, ok := requestRejectionFromError(err)
			if !ok {
				t.Fatalf("inspect() error = %v, want a request rejection", err)
			}
			if rejection.reasonCode != reasonCodeContainerCreateUnknownField {
				t.Fatalf("reason code = %q, want %q", rejection.reasonCode, reasonCodeContainerCreateUnknownField)
			}
			if rejection.status != 403 {
				t.Fatalf("status = %d, want 403", rejection.status)
			}
			if !strings.Contains(rejection.reason, tt.wantPath) {
				t.Fatalf("reason = %q, want it to name %s", rejection.reason, tt.wantPath)
			}
		})
	}
}

func TestContainerCreateDenyOffAndWarnForwardNonZeroUnknownFields(t *testing.T) {
	body := `{"Image":"nginx","Mystery":1,"HostConfig":{"Foo":"x"}}`
	for _, opts := range []ContainerCreateOptions{{}, {WarnUnknownFields: true}} {
		policy := newContainerCreatePolicy(opts)
		logger, _ := unknownFieldsTestLogger()
		if reason, err := policy.inspect(logger, unknownFieldsTestRequest(t, body), "/containers/create"); err != nil || reason != "" {
			t.Fatalf("opts %+v: inspect() = %q, %v; want allow", opts, reason, err)
		}
	}
}

func TestContainerCreateDenyQuotesTheRefusedKey(t *testing.T) {
	key := "x\nlevel=ERROR\u202e" + strings.Repeat("k", 200)
	body := `{"Image":"nginx","HostConfig":{` + strconv.Quote(key) + `:1}}`
	_, err := denyUnknownFieldsInspect(t, body)
	rejection, ok := requestRejectionFromError(err)
	if !ok {
		t.Fatalf("inspect() error = %v, want a request rejection", err)
	}
	if strings.ContainsAny(rejection.reason, "\n\u202e") {
		t.Fatalf("reason carries a raw control character: %q", rejection.reason)
	}
	if strings.Contains(rejection.reason, strings.Repeat("k", 100)) {
		t.Fatalf("reason was not cut at the echo limit: %q", rejection.reason)
	}
	if !strings.Contains(rejection.reason, `\n`) || !strings.Contains(rejection.reason, `\u202e`) {
		t.Fatalf("reason = %q, want the key escaped the way json_key_parity quotes it", rejection.reason)
	}
}

// A repeated key is the shape that would hide an unknown key from a last-wins
// decode. json_key_parity refuses it inside readBoundedBody, before the walk
// runs, so the verdict is the ambiguity code and not unknown_field.
func TestContainerCreateDenyYieldsToTheRepeatedKeyRefusal(t *testing.T) {
	bodies := map[string]string{
		"repeated HostConfig":    `{"Image":"nginx","HostConfig":{"Mystery":1},"HostConfig":{}}`,
		"case variant repeat":    `{"Image":"nginx","HostConfig":{"Mystery":1},"hostconfig":{}}`,
		"repeated unknown key":   `{"Image":"nginx","Mystery":1,"Mystery":0}`,
		"repeated nested option": `{"HostConfig":{"LogConfig":{"Type":"a","Type":"b"},"Mystery":1}}`,
		"dotted capital I key":   "{\"HostConfig\":{\"Mystery\":1,\"Priv\u0130leged\":true}}",
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			reason, err := denyUnknownFieldsInspect(t, body)
			if reason != "" {
				t.Fatalf("inspect() reason = %q, want a rejection error", reason)
			}
			rejection, ok := requestRejectionFromError(err)
			if !ok {
				t.Fatalf("inspect() error = %v, want a request rejection", err)
			}
			if rejection.reasonCode != reasonCodeRequestBodyAmbiguous {
				t.Fatalf("reason code = %q, want %q (json_key_parity must win); reason %q", rejection.reasonCode, reasonCodeRequestBodyAmbiguous, rejection.reason)
			}
		})
	}
}

func TestContainerCreateWarnCountsZeroValuedUnknownFields(t *testing.T) {
	policy := newContainerCreatePolicy(ContainerCreateOptions{WarnUnknownFields: true})
	logger, buf := unknownFieldsTestLogger()
	body := `{"Image":"nginx","A":null,"B":0,"C":1,"HostConfig":{"D":[]}}`
	if reason, err := policy.inspect(logger, unknownFieldsTestRequest(t, body), "/containers/create"); err != nil || reason != "" {
		t.Fatalf("inspect() = %q, %v", reason, err)
	}
	line := buf.String()
	if !strings.Contains(line, "unknown_field_count=4") || !strings.Contains(line, "zero_valued_unknown_field_count=3") {
		t.Fatalf("log line = %s, want unknown_field_count=4 and zero_valued_unknown_field_count=3", line)
	}
}
