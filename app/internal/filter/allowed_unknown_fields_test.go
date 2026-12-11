package filter

import (
	"strings"
	"testing"
)

func TestContainerCreateAllowedUnknownFieldsDeny(t *testing.T) {
	allowed := []string{
		"HostConfig.NewFutureField",
		"HostConfig.Mounts[].BindOptions.Foo",
		"NetworkingConfig.EndpointsConfig.*.Foo",
	}
	tests := []struct {
		name     string
		body     string
		wantPath string // empty means the body must pass
	}{
		{"allowed HostConfig path with a value", `{"HostConfig":{"NewFutureField":"x"}}`, ""},
		{"allowed nested array path", `{"HostConfig":{"Mounts":[{"Type":"bind","BindOptions":{"Foo":1}}]}}`, ""},
		{"allowed map path", `{"NetworkingConfig":{"EndpointsConfig":{"app-net":{"Foo":true}}}}`, ""},
		{"case variant of the allowed path", `{"HostConfig":{"NEWFUTUREFIELD":"x"}}`, ""},
		{"case variant of the schema segments", `{"hostconfig":{"mounts":[{"bindoptions":{"foo":1}}],"newfuturefield":1}}`, ""},
		{"different unknown path is still denied", `{"HostConfig":{"NewFutureField":"x","Other":1}}`, `"HostConfig.Other"`},
		{"same name under another object is still denied", `{"HostConfig":{"Mounts":[{"VolumeOptions":{"Foo":1}}]}}`, `"HostConfig.Mounts[].VolumeOptions.Foo"`},
		{"same name at the root is still denied", `{"NewFutureField":1}`, `"NewFutureField"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := newContainerCreatePolicy(ContainerCreateOptions{DenyUnknownFields: true, AllowedUnknownFields: allowed})
			err := policy.denyUnknownFields([]byte(tt.body))
			if tt.wantPath == "" {
				if err != nil {
					t.Fatalf("denyUnknownFields() = %v; want the body to pass", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantPath) {
				t.Fatalf("denyUnknownFields() = %v; want a refusal naming %s", err, tt.wantPath)
			}
		})
	}
}

func TestContainerCreateAllowedUnknownFieldsWarn(t *testing.T) {
	policy := newContainerCreatePolicy(ContainerCreateOptions{WarnUnknownFields: true, AllowedUnknownFields: []string{"HostConfig.NewFutureField"}})

	logger, buf := unknownFieldsTestLogger()
	req := unknownFieldsTestRequest(t, `{}`)
	policy.reportUnknownFields(logger, req, []byte(`{"HostConfig":{"NewFutureField":"x"}}`))
	if buf.Len() != 0 {
		t.Fatalf("an allowed path logged: %s", buf.String())
	}

	logger, buf = unknownFieldsTestLogger()
	policy.reportUnknownFields(logger, req, []byte(`{"HostConfig":{"NewFutureField":"x","Other":1}}`))
	line := buf.String()
	if !strings.Contains(line, "HostConfig.Other") || strings.Contains(line, "NewFutureField") || !strings.Contains(line, "unknown_field_count=1") {
		t.Fatalf("warn line = %q, want only HostConfig.Other", line)
	}
}

func TestLibpodContainerCreateAllowedUnknownFields(t *testing.T) {
	allowed := []string{"mystery", "mounts[].future"}
	tests := []struct {
		name     string
		body     string
		wantPath string
	}{
		{"allowed root path", `{"image":"nginx","mystery":1}`, ""},
		{"case variant", `{"image":"nginx","MYSTERY":1}`, ""},
		{"allowed nested path", `{"image":"nginx","mounts":[{"type":"bind","future":1}]}`, ""},
		{"different unknown path is denied", `{"image":"nginx","mystery":1,"other":1}`, `"other"`},
		{"same name under another array is denied", `{"image":"nginx","volumes":[{"future":1}]}`, `"volumes[].future"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{DenyUnknownFields: true, AllowedUnknownFields: allowed})
			err := policy.denyUnknownFields([]byte(tt.body))
			if tt.wantPath == "" {
				if err != nil {
					t.Fatalf("denyUnknownFields() = %v; want the body to pass", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantPath) {
				t.Fatalf("denyUnknownFields() = %v; want a refusal naming %s", err, tt.wantPath)
			}
		})
	}

	t.Run("warn does not log an allowed path", func(t *testing.T) {
		policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{WarnUnknownFields: true, AllowedUnknownFields: allowed})
		logger, buf := unknownFieldsTestLogger()
		policy.reportUnknownFields(logger, libpodUnknownFieldsRequest(`{}`), []byte(`{"image":"nginx","mystery":1}`))
		if buf.Len() != 0 {
			t.Fatalf("an allowed path logged: %s", buf.String())
		}
	})
}

func TestCheckAllowedUnknownField(t *testing.T) {
	tests := []struct {
		name    string
		libpod  bool
		path    string
		wantErr string // empty means valid
	}{
		{"HostConfig key", false, "HostConfig.NewFutureField", ""},
		{"case variant of schema segments", false, "hostconfig.mounts[].bindoptions.Foo", ""},
		{"array nested key", false, "HostConfig.Mounts[].BindOptions.Foo", ""},
		{"map entry key", false, "NetworkingConfig.EndpointsConfig.*.Foo", ""},
		{"map entry nested object", false, "NetworkingConfig.EndpointsConfig.*.IPAMConfig.Foo", ""},
		{"root key", false, "NewRoot", ""},
		{"libpod root key", true, "mystery", ""},
		{"libpod array key", true, "mounts[].future", ""},
		{"libpod nested object key", true, "healthconfig.future", ""},

		{"known gated field", false, "HostConfig.Privileged", "already known; remove it"},
		{"known inert field in another case", false, "HostConfig.DNS", "already known; remove it"},
		{"known root field", false, "Image", "already known; remove it"},
		{"known nested field", false, "HostConfig.Mounts[].BindOptions.Propagation", "already known; remove it"},
		{"known libpod field", true, "privileged", "already known; remove it"},
		{"known object name as the last segment", false, "HostConfig.Mounts", "already known; remove it"},
		{"docker name on libpod", true, "HostConfig.Foo", "not an object this build walks"},

		{"empty", false, "", "non-empty dotted path"},
		{"padded", false, " HostConfig.Foo", "without surrounding whitespace"},
		{"empty segment", false, "HostConfig..Foo", "empty path segment"},
		{"trailing dot", false, "HostConfig.", "empty path segment"},
		{"unwalked parent", false, "HostConfig.Nope.Foo", "not an object this build walks"},
		{"array written without brackets", false, "HostConfig.Mounts.BindOptions.Foo", "not an object this build walks"},
		{"brackets on an object", false, "HostConfig[].Foo", "not an array of objects this build walks"},
		{"map without the star", false, "NetworkingConfig.EndpointsConfig.Foo", "is a map"},
		{"map with a name instead of the star", false, "NetworkingConfig.EndpointsConfig.app-net.Foo", "is a map"},
		{"star on a non-map", false, "HostConfig.*.Foo", "not an object this build walks"},
		{"last segment is an array marker", false, "HostConfig.Mounts[]", "plain field name"},
		{"last segment is a star", false, "NetworkingConfig.EndpointsConfig.*", "is a map"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			check := CheckContainerCreateAllowedUnknownField
			if tt.libpod {
				check = CheckLibpodContainerCreateAllowedUnknownField
			}
			err := check(tt.path)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("check(%q) = %v; want valid", tt.path, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("check(%q) = %v; want an error containing %q", tt.path, err, tt.wantErr)
			}
		})
	}
}
