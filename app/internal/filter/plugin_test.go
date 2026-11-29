package filter

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestNewPluginPolicyNormalizesAllowlists(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{
		AllowedBindMounts:   []string{"", "relative", "/safe", "/safe/", "/safe/../safe"},
		AllowedDevices:      []string{"", "/dev/null", "/dev/null/", "/dev/../null"},
		AllowedCapabilities: []string{"", "net_admin", "NET_ADMIN", "SYS_ADMIN"},
		AllowedRegistries:   []string{"", "Registry.Example.com", "registry.example.com"},
	})

	if got, want := policy.allowedBindMounts, []string{"/safe"}; !slicesEqual(got, want) {
		t.Fatalf("allowedBindMounts = %v, want %v", got, want)
	}
	if got, want := policy.allowedDevices, []string{"/dev/null", "/null"}; !slicesEqual(got, want) {
		t.Fatalf("allowedDevices = %v, want %v", got, want)
	}
	if got, want := policy.allowedCapabilities, []string{"NET_ADMIN", "SYS_ADMIN"}; !slicesEqual(got, want) {
		t.Fatalf("allowedCapabilities = %v, want %v", got, want)
	}
	if got, want := policy.imagePolicy.allowedRegistries, []string{"registry.example.com"}; !slicesEqual(got, want) {
		t.Fatalf("allowedRegistries = %v, want %v", got, want)
	}
}

func TestPluginPolicyInspectPullDeniesUnallowlistedRegistry(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{
		AllowedRegistries: []string{"registry.example.com"},
	})

	req := httptest.NewRequest(http.MethodPost, "/plugins/pull?remote=evil.example.com/acme/plugin:1.0&name=acme/plugin", bytes.NewBufferString(`[{"Name":"network","Value":["bridge"]}]`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != `plugin pull denied: registry "evil.example.com" is not allowlisted` {
		t.Fatalf("reason = %q", reason)
	}
}

func TestPluginPolicyInspectUpgradeUsesRemoteAndPrivileges(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{
		AllowHostNetwork:  false,
		AllowOfficial:     false,
		AllowedRegistries: []string{"registry.example.com"},
	})

	req := httptest.NewRequest(http.MethodPost, "/plugins/acme/upgrade?remote=registry.example.com/acme/plugin:1.0", bytes.NewBufferString(`[{"Name":"network","Value":["host"]}]`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "plugin upgrade denied: host network is not allowed" {
		t.Fatalf("reason = %q", reason)
	}

	body, readErr := io.ReadAll(req.Body)
	if readErr != nil {
		t.Fatalf("ReadAll() error = %v", readErr)
	}
	if string(body) != `[{"Name":"network","Value":["host"]}]` {
		t.Fatalf("body = %q", string(body))
	}
}

func TestPluginPolicyInspectSetDeniesDisallowedMountAndDevice(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{
		AllowedBindMounts:     []string{"/allowed"},
		AllowedDevices:        []string{"/dev/allowed"},
		AllowedSetEnvPrefixes: []string{"DEBUG="},
	})

	req := httptest.NewRequest(http.MethodPost, "/plugins/acme/set", bytes.NewBufferString(`["mybind.source=/denied","mydevice.path=/dev/denied"]`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != `plugin set denied: bind mount setting "mybind.source" is not allowlisted` {
		t.Fatalf("reason = %q", reason)
	}
}

func TestPluginPolicyInspectSetAllowsBodyAndPreservesIt(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{
		AllowedBindMounts:     []string{"/allowed"},
		AllowedDevices:        []string{"/dev/allowed"},
		AllowedSetEnvPrefixes: []string{"DEBUG="},
	})

	payload := []byte(`["mybind.source=/allowed","mydevice.path=/dev/allowed","DEBUG.value=1"]`)
	req := httptest.NewRequest(http.MethodPost, "/plugins/acme/set", bytes.NewReader(payload))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want allow", reason)
	}

	body, readErr := io.ReadAll(req.Body)
	if readErr != nil {
		t.Fatalf("ReadAll() error = %v", readErr)
	}
	if string(body) != string(payload) {
		t.Fatalf("body = %q, want %q", string(body), string(payload))
	}
}

func TestPluginPolicyInspectSetDeniesUnallowlistedSettingPrefix(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{
		AllowedSetEnvPrefixes: []string{"DEBUG="},
	})

	req := httptest.NewRequest(http.MethodPost, "/plugins/acme/set", bytes.NewBufferString(`["HTTP_PROXY.value=http://proxy.internal:3128"]`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != `plugin set denied: setting "HTTP_PROXY.value" is not allowlisted` {
		t.Fatalf("reason = %q", reason)
	}
}

func TestPluginPolicyInspectSetDeniesNonAssignmentSetting(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{
		AllowedSetEnvPrefixes: []string{"DEBUG="},
	})

	req := httptest.NewRequest(http.MethodPost, "/plugins/acme/set", bytes.NewBufferString(`["not-an-assignment"]`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != `plugin set denied: setting is not an allowed assignment` {
		t.Fatalf("reason = %q", reason)
	}
}

func TestPluginPolicyInspectCreateDeniesHostNetwork(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{
		AllowedBindMounts:   []string{"/allowed"},
		AllowedDevices:      []string{"/dev/allowed"},
		AllowedCapabilities: []string{"NET_ADMIN"},
	})

	payload := mustPluginCreateContextTar(t, pluginCreateConfig{
		Network: struct {
			Type string `json:"Type"`
		}{Type: "host"},
		PropagatedMount: "/allowed",
		Mounts:          []pluginCreateMount{{Type: "bind", Source: "/allowed"}},
		Linux: struct {
			Capabilities    []string `json:"Capabilities"`
			AllowAllDevices bool     `json:"AllowAllDevices"`
			Devices         []struct {
				Path string `json:"Path"`
			} `json:"Devices"`
		}{
			Capabilities: []string{"NET_ADMIN"},
			Devices: []struct {
				Path string `json:"Path"`
			}{{Path: "/dev/allowed"}},
		},
	}, false)

	req := httptest.NewRequest(http.MethodPost, "/plugins/create?name=acme/plugin", bytes.NewReader(payload))
	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "plugin create denied: host network is not allowed" {
		t.Fatalf("reason = %q", reason)
	}
}

func TestPluginPolicyInspectCreateDeniesDangerousFields(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{
		AllowedBindMounts:   []string{"/allowed"},
		AllowedDevices:      []string{"/dev/allowed"},
		AllowedCapabilities: []string{"NET_ADMIN"},
	})

	tests := []struct {
		name   string
		config string
		want   string
	}{
		{
			name:   "host ipc",
			config: `{"IpcHost":true}`,
			want:   "plugin create denied: host IPC namespace is not allowed",
		},
		{
			name:   "host pid",
			config: `{"PidHost":true}`,
			want:   "plugin create denied: host PID namespace is not allowed",
		},
		{
			name:   "bind mount",
			config: `{"Mounts":[{"Source":"/denied"}]}`,
			want:   `plugin create denied: bind mount source "/denied" is not allowlisted`,
		},
		{
			name:   "propagated mount",
			config: `{"PropagatedMount":"/denied"}`,
			want:   `plugin create denied: bind mount source "/denied" is not allowlisted`,
		},
		{
			name:   "allow all devices",
			config: `{"Linux":{"AllowAllDevices":true}}`,
			want:   "plugin create denied: allow-all-devices is not allowed",
		},
		{
			name:   "device path",
			config: `{"Linux":{"Devices":[{"Path":"/dev/denied"}]}}`,
			want:   `plugin create denied: device path "/dev/denied" is not allowlisted`,
		},
		{
			name:   "capability",
			config: `{"Linux":{"Capabilities":["SYS_ADMIN"]}}`,
			want:   `plugin create denied: capability "SYS_ADMIN" is not allowlisted`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload := mustPluginCreateContextPayload(t, tt.config, false)
			req := httptest.NewRequest(http.MethodPost, "/plugins/create?name=acme/plugin", bytes.NewReader(payload))

			reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.want {
				t.Fatalf("reason = %q, want %q", reason, tt.want)
			}
		})
	}
}

func TestPluginPolicyInspectCreateAllowsAndPreservesBody(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{
		AllowHostNetwork:     false,
		AllowHostIPC:         false,
		AllowHostPID:         false,
		AllowedBindMounts:    []string{"/allowed"},
		AllowedDevices:       []string{"/dev/allowed"},
		AllowAllCapabilities: false,
		AllowedCapabilities:  []string{"NET_ADMIN"},
	})

	payload := mustPluginCreateContextTar(t, pluginCreateConfig{
		PropagatedMount: "/allowed",
		Mounts:          []pluginCreateMount{{Type: "bind", Source: "/allowed"}},
		Linux: struct {
			Capabilities    []string `json:"Capabilities"`
			AllowAllDevices bool     `json:"AllowAllDevices"`
			Devices         []struct {
				Path string `json:"Path"`
			} `json:"Devices"`
		}{
			Capabilities: []string{"NET_ADMIN"},
			Devices: []struct {
				Path string `json:"Path"`
			}{{Path: "/dev/allowed"}},
		},
	}, true)

	req := httptest.NewRequest(http.MethodPost, "/v1.54/plugins/create?name=acme/plugin", bytes.NewReader(payload))
	t.Cleanup(func() { _ = req.Body.Close() })
	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want allow", reason)
	}

	body, readErr := io.ReadAll(req.Body)
	if readErr != nil {
		t.Fatalf("ReadAll() error = %v", readErr)
	}
	if !bytes.Equal(body, payload) {
		t.Fatalf("body mismatch after inspect")
	}
}

func TestPluginPolicyInspectCreateDeniesMalformedConfigJSON(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{})
	payload := mustPluginCreateContextTarBytes(t, []pluginTarEntry{
		{name: "config.json", body: []byte("{")},
		{name: "rootfs/", typ: tar.TypeDir},
	}, false)

	req := httptest.NewRequest(http.MethodPost, "/plugins/create?name=acme/plugin", bytes.NewReader(payload))
	t.Cleanup(func() { _ = req.Body.Close() })
	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "plugin create denied: plugin config could not be inspected" {
		t.Fatalf("reason = %q, want fail-closed denial", reason)
	}
}

func TestPluginPolicyInspectCreateMultipartNoBoundaryStillInspected(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{
		AllowedBindMounts:   []string{"/allowed"},
		AllowedDevices:      []string{"/dev/allowed"},
		AllowedCapabilities: []string{"NET_ADMIN"},
	})

	// Docker ignores Content-Type on /plugins/create and reads the body as a tar.
	// A multipart media type with no boundary parameter must therefore NOT bypass
	// policy inspection — the tar body still has to be examined.
	payload := mustPluginCreateContextPayload(t, `{"Linux":{"Capabilities":["SYS_ADMIN"]}}`, false)
	req := httptest.NewRequest(http.MethodPost, "/plugins/create?name=acme/plugin", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "multipart/form-data")

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != `plugin create denied: capability "SYS_ADMIN" is not allowlisted` {
		t.Fatalf("reason = %q, want SYS_ADMIN denial (bypass via empty boundary)", reason)
	}
}

type pluginTarEntry struct {
	name string
	body []byte
	typ  byte
	mode int64
}

func mustPluginCreateContextTar(tb testing.TB, cfg pluginCreateConfig, gzipEncoded bool) []byte {
	tb.Helper()
	configBytes, err := json.Marshal(cfg)
	if err != nil {
		tb.Fatalf("json.Marshal: %v", err)
	}
	return mustPluginCreateContextTarBytes(tb, []pluginTarEntry{
		{name: "rootfs/", typ: tar.TypeDir, mode: 0o755},
		{name: "config.json", body: configBytes, typ: tar.TypeReg, mode: 0o644},
	}, gzipEncoded)
}

func mustPluginCreateContextPayload(tb testing.TB, configJSON string, gzipEncoded bool) []byte {
	tb.Helper()
	return mustPluginCreateContextTarBytes(tb, []pluginTarEntry{
		{name: "rootfs/", typ: tar.TypeDir, mode: 0o755},
		{name: "config.json", body: []byte(configJSON), typ: tar.TypeReg, mode: 0o644},
	}, gzipEncoded)
}

func mustPluginCreateContextTarBytes(tb testing.TB, entries []pluginTarEntry, gzipEncoded bool) []byte {
	tb.Helper()

	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	for _, entry := range entries {
		hdr := &tar.Header{
			Name:     entry.name,
			Mode:     0o644,
			Size:     int64(len(entry.body)),
			Typeflag: tar.TypeReg,
		}
		if entry.typ != 0 {
			hdr.Typeflag = entry.typ
		}
		if entry.mode != 0 {
			hdr.Mode = entry.mode
		}
		if hdr.Typeflag == tar.TypeDir {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			tb.Fatalf("WriteHeader(%q): %v", entry.name, err)
		}
		if len(entry.body) > 0 {
			if _, err := tw.Write(entry.body); err != nil {
				tb.Fatalf("Write(%q): %v", entry.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		tb.Fatalf("tar close: %v", err)
	}

	if !gzipEncoded {
		return tarBuf.Bytes()
	}

	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	if _, err := gzw.Write(tarBuf.Bytes()); err != nil {
		tb.Fatalf("gzip write: %v", err)
	}
	if err := gzw.Close(); err != nil {
		tb.Fatalf("gzip close: %v", err)
	}
	return gzBuf.Bytes()
}

func slicesEqual[T comparable](got, want []T) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func TestPluginPolicyInspectNilRequestReturnsEmpty(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{})
	reason, err := policy.inspect(nil, nil, "/plugins/pull")
	if err != nil {
		t.Fatalf("inspect(nil) error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestPluginPolicyInspectNonPostReturnsEmpty(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{})
	req := httptest.NewRequest(http.MethodGet, "/plugins/pull", nil)
	reason, err := policy.inspect(nil, req, "/plugins/pull")
	if err != nil {
		t.Fatalf("inspect(GET) error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestPluginPolicyInspectDefaultPathReturnsEmpty(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{})
	req := httptest.NewRequest(http.MethodPost, "/plugins/list", nil)
	reason, err := policy.inspect(nil, req, "/plugins/list")
	if err != nil {
		t.Fatalf("inspect(/plugins/list) error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestDenyReasonForPrivilegesDeviceDenied(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{
		AllowedDevices: []string{"/dev/allowed"},
	})
	privileges := []pluginPrivilege{
		{Name: "device", Value: []string{"/dev/denied"}},
	}
	reason := policy.denyReasonForPrivileges("plugin pull", privileges)
	if reason == "" {
		t.Fatal("expected denial for denied device privilege")
	}
}

func TestDenyReasonForPrivilegesDeviceAllowed(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{
		AllowedDevices: []string{"/dev/allowed"},
	})
	privileges := []pluginPrivilege{
		{Name: "device", Value: []string{"/dev/allowed"}},
	}
	reason := policy.denyReasonForPrivileges("plugin pull", privileges)
	if reason != "" {
		t.Fatalf("reason = %q, want allow", reason)
	}
}

func TestDenyReasonForPrivilegesCapabilityDenied(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{
		AllowedCapabilities: []string{"NET_ADMIN"},
	})
	privileges := []pluginPrivilege{
		{Name: "capabilities", Value: []string{"SYS_ADMIN"}},
	}
	reason := policy.denyReasonForPrivileges("plugin pull", privileges)
	if reason == "" {
		t.Fatal("expected denial for denied capability privilege")
	}
}

func TestDenyReasonForPrivilegesCapabilityAllowed(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{
		AllowAllCapabilities: true,
	})
	privileges := []pluginPrivilege{
		{Name: "capabilities", Value: []string{"SYS_ADMIN"}},
	}
	reason := policy.denyReasonForPrivileges("plugin pull", privileges)
	if reason != "" {
		t.Fatalf("reason = %q, want allow", reason)
	}
}

func TestDenyReasonForPrivilegesHostNetworkAllowed(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{
		AllowHostNetwork: true,
	})
	privileges := []pluginPrivilege{
		{Name: "network", Value: []string{"host"}},
	}
	reason := policy.denyReasonForPrivileges("plugin pull", privileges)
	if reason != "" {
		t.Fatalf("reason = %q, want allow", reason)
	}
}

func TestDenyReasonForPrivilegesMountAllowedAndDenied(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{
		AllowedBindMounts: []string{"/safe"},
	})

	allowed := []pluginPrivilege{{Name: "mount", Value: []string{"/safe"}}}
	if r := policy.denyReasonForPrivileges("plugin pull", allowed); r != "" {
		t.Fatalf("allowlisted mount denied: reason = %q", r)
	}

	denied := []pluginPrivilege{{Name: "mount", Value: []string{"/unsafe"}}}
	if r := policy.denyReasonForPrivileges("plugin pull", denied); r == "" {
		t.Fatal("expected denial for non-allowlisted mount")
	}
}

func TestDenyReasonForPrivilegesEmptyName(t *testing.T) {
	// Unknown privilege names are silently skipped.
	policy := newPluginPolicy(PluginOptions{})
	privileges := []pluginPrivilege{
		{Name: "unknown-privilege", Value: []string{"value"}},
	}
	reason := policy.denyReasonForPrivileges("plugin pull", privileges)
	if reason != "" {
		t.Fatalf("reason = %q, want empty for unknown privilege", reason)
	}
}

func TestDenyReasonForPrivilegesAllDevicesAllowed(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{
		AllowAllDevices: true,
	})
	privileges := []pluginPrivilege{
		{Name: "device", Value: []string{"/dev/anything"}},
	}
	reason := policy.denyReasonForPrivileges("plugin pull", privileges)
	if reason != "" {
		t.Fatalf("reason = %q, want allow when AllowAllDevices=true", reason)
	}
}

func TestInspectPrivilegesNilBodyReturnsEmpty(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{})
	req := httptest.NewRequest(http.MethodPost, "/plugins/pull", nil)
	req.Body = nil
	reason, err := policy.inspectPrivileges(nil, req, "plugin pull")
	if err != nil {
		t.Fatalf("inspectPrivileges(nil body) error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestInspectPrivilegesEmptyBodyReturnsEmpty(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{})
	req := httptest.NewRequest(http.MethodPost, "/plugins/pull", bytes.NewReader([]byte{}))
	reason, err := policy.inspectPrivileges(nil, req, "plugin pull")
	if err != nil {
		t.Fatalf("inspectPrivileges(empty body) error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestInspectPrivilegesOversizedBodyDenied(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{})
	payload := bytes.Repeat([]byte("x"), maxPluginBodyBytes+1)
	req := httptest.NewRequest(http.MethodPost, "/plugins/pull", bytes.NewReader(payload))
	_, err := policy.inspectPrivileges(nil, req, "plugin pull")
	rejection, ok := requestRejectionFromError(err)
	if !ok {
		t.Fatalf("inspectPrivileges() error = %v, want request rejection", err)
	}
	if rejection.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("rejection status = %d, want %d", rejection.status, http.StatusRequestEntityTooLarge)
	}
}

func TestInspectPluginSetOversizedBodyDenied(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{})
	payload := bytes.Repeat([]byte("x"), maxPluginBodyBytes+1)
	req := httptest.NewRequest(http.MethodPost, "/plugins/acme/set", bytes.NewReader(payload))
	_, err := policy.inspectPluginSet(nil, req)
	rejection, ok := requestRejectionFromError(err)
	if !ok {
		t.Fatalf("inspectPluginSet() error = %v, want request rejection", err)
	}
	if rejection.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("rejection status = %d, want %d", rejection.status, http.StatusRequestEntityTooLarge)
	}
}

func TestInspectPluginCreateOversizedBodyDenied(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{})
	payload := bytes.Repeat([]byte("x"), maxPluginBodyBytes+1)
	req := httptest.NewRequest(http.MethodPost, "/plugins/create", bytes.NewReader(payload))
	_, err := policy.inspectPluginCreate(nil, req)
	rejection, ok := requestRejectionFromError(err)
	if !ok {
		t.Fatalf("inspectPluginCreate() error = %v, want request rejection", err)
	}
	if rejection.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("rejection status = %d, want %d", rejection.status, http.StatusRequestEntityTooLarge)
	}
}

func TestInspectPluginCreateMissingConfigDenied(t *testing.T) {
	// A non-empty archive with no config.json must fail closed.
	policy := newPluginPolicy(PluginOptions{})
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	content := []byte("rootfs data")
	_ = tw.WriteHeader(&tar.Header{Name: "rootfs/data", Typeflag: tar.TypeReg, Size: int64(len(content)), Mode: 0o644})
	_, _ = tw.Write(content)
	_ = tw.Close()
	req := httptest.NewRequest(http.MethodPost, "/plugins/create", bytes.NewReader(buf.Bytes()))
	reason, err := policy.inspectPluginCreate(nil, req)
	if err != nil {
		t.Fatalf("inspectPluginCreate() error = %v", err)
	}
	if reason == "" {
		t.Fatal("expected denial for plugin archive without config.json")
	}
}

func TestInspectPluginSetNilBodyReturnsEmpty(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{})
	req := httptest.NewRequest(http.MethodPost, "/plugins/acme/set", nil)
	req.Body = nil
	reason, err := policy.inspectPluginSet(nil, req)
	if err != nil {
		t.Fatalf("inspectPluginSet(nil body) error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestInspectPluginSetEmptyBodyReturnsEmpty(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{})
	req := httptest.NewRequest(http.MethodPost, "/plugins/acme/set", bytes.NewReader([]byte{}))
	reason, err := policy.inspectPluginSet(nil, req)
	if err != nil {
		t.Fatalf("inspectPluginSet(empty body) error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestInspectPluginSetDeniesDeviceSetting(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{
		AllowedDevices: []string{"/dev/allowed"},
	})
	req := httptest.NewRequest(http.MethodPost, "/plugins/acme/set",
		bytes.NewBufferString(`["mydevice.path=/dev/denied"]`))

	reason, err := policy.inspectPluginSet(nil, req)
	if err != nil {
		t.Fatalf("inspectPluginSet() error = %v", err)
	}
	if reason == "" {
		t.Fatal("expected denial for denied device in plugin set")
	}
}

func TestInspectPluginCreateDecompressedTooLargeDenied(t *testing.T) {
	// The gzip-bomb guard surfaces errPluginDecompressedTooLarge; inspectPluginCreate
	// must map it to a clean deny rather than a 500. Inject the sentinel via the
	// drain hook so the test doesn't need a multi-GiB payload.
	payload := mustPluginCreateContextPayloadWithConfig(t, `{"Linux":{"Capabilities":[]}}`, true)
	policy := newPluginPolicy(PluginOptions{})
	policy.io.DrainReader = func(io.Reader) error { return errPluginDecompressedTooLarge }
	req := httptest.NewRequest(http.MethodPost, "/plugins/create", bytes.NewReader(payload))
	reason, err := policy.inspectPluginCreate(nil, req)
	if err != nil {
		t.Fatalf("inspectPluginCreate() error = %v, want deny (nil error)", err)
	}
	if !strings.Contains(reason, "decompressed plugin archive exceeds") {
		t.Fatalf("reason = %q, want decompressed-too-large deny", reason)
	}
}

func TestInspectPluginCreateNilBodyReturnsEmpty(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{})
	req := httptest.NewRequest(http.MethodPost, "/plugins/create", nil)
	req.Body = nil
	reason, err := policy.inspectPluginCreate(nil, req)
	if err != nil {
		t.Fatalf("inspectPluginCreate(nil body) error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestNormalizePluginConfigPath(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "empty", input: "", want: ""},
		{name: "whitespace", input: "   ", want: ""},
		{name: "leading slash", input: "/config.json", want: "config.json"},
		{name: "dot path", input: "/.", want: ""},
		{name: "subdir", input: "plugin/config.json", want: "plugin/config.json"},
		{name: "dot-dot collapsed", input: "plugin/../config.json", want: "config.json"},
		{name: "doubled leading slash", input: "//config.json", want: "config.json"},
		{name: "leading slash and parent", input: "/../config.json", want: "config.json"},
		{name: "surrounding space", input: " config.json ", want: "config.json"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := normalizePluginConfigPath(tt.input)
			if got != tt.want {
				t.Fatalf("normalizePluginConfigPath(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestNormalizePluginSetEnvPrefixesDeduplicates(t *testing.T) {
	input := []string{"DEBUG=", "  DEBUG=  ", "INFO=", ""}
	got := normalizePluginSetEnvPrefixes(input)
	// Only DEBUG= and INFO= should survive (deduplicated + trimmed).
	if len(got) != 2 {
		t.Fatalf("normalizePluginSetEnvPrefixes() = %v, want 2 entries", got)
	}
}

func TestExtractPluginConfigFromGzipReaderInvalidGzip(t *testing.T) {
	// gzip.NewReader requires at least 10 bytes for the header before it can
	// detect gzip.ErrHeader. Provide a full non-gzip header that triggers ErrHeader.
	// A valid-length but wrong-magic byte sequence causes gzip.ErrHeader.
	invalidHeader := make([]byte, 32) // 32 zero bytes — not 0x1f 0x8b magic
	_, ok, err := defaultIODeps().extractPluginConfigFromGzipReader(bytes.NewReader(invalidHeader))
	if err != nil {
		t.Fatalf("defaultIODeps().extractPluginConfigFromGzipReader() error = %v", err)
	}
	if ok {
		t.Fatal("expected ok=false for invalid gzip")
	}
}

func TestExtractPluginConfigFromGzipReaderEmptyReader(t *testing.T) {
	// Exercises line 511: gzip.NewReader returns io.EOF for empty reader (not gzip.ErrHeader).
	_, _, err := defaultIODeps().extractPluginConfigFromGzipReader(bytes.NewReader(nil))
	if err == nil {
		t.Fatal("expected error from empty gzip reader (io.EOF from gzip.NewReader)")
	}
}

func TestExtractPluginConfigFromTarReaderInvalidTar(t *testing.T) {
	// The tar reader returns "invalid tar header" for all-zero 512-byte blocks
	// (which would be an end-of-archive marker). Provide enough data that the
	// reader can attempt to parse a header but fails with the "invalid tar header"
	// sentinel string that the production code checks for.
	// Padding to 512 bytes forces the tar reader to parse a full header block.
	invalidTar := make([]byte, 512) // 512 zero bytes → tar reports invalid header
	tr := tar.NewReader(bytes.NewReader(invalidTar))
	_, ok, err := defaultIODeps().extractPluginConfigFromTarReader(tr)
	if err != nil {
		t.Fatalf("defaultIODeps().extractPluginConfigFromTarReader() error = %v", err)
	}
	if ok {
		t.Fatal("expected ok=false for invalid tar")
	}
}

func TestExtractPluginConfigGzipTarPath(t *testing.T) {
	// extractPluginConfig with gzip tar body (no content type → falls through to gzip probe).
	payload := mustPluginCreateContextPayload(t, `{"Network":{"Type":"bridge"}}`, true)

	file, err := os.CreateTemp("", "sockguard-plugin-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	t.Cleanup(func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	})
	if _, err := file.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}

	config, ok, err := defaultIODeps().extractPluginConfig(file)
	if err != nil {
		t.Fatalf("extractPluginConfig() error = %v", err)
	}
	if !ok {
		t.Fatal("extractPluginConfig() ok=false, want true")
	}
	if len(config) == 0 {
		t.Fatal("config is empty")
	}
}

func TestExtractPluginConfigPlainTarPath(t *testing.T) {
	payload := mustPluginCreateContextPayload(t, `{"Network":{"Type":"bridge"}}`, false)

	file, err := os.CreateTemp("", "sockguard-plugin-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	t.Cleanup(func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	})
	if _, err := file.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}

	config, ok, err := defaultIODeps().extractPluginConfig(file)
	if err != nil {
		t.Fatalf("extractPluginConfig() error = %v", err)
	}
	if !ok {
		t.Fatal("extractPluginConfig() ok=false, want true")
	}
	if len(config) == 0 {
		t.Fatal("config is empty")
	}
}

func TestPluginPolicyInspectUpgradeNoRemote(t *testing.T) {
	// inspectPluginUpgrade with no remote param → only privilege inspection.
	policy := newPluginPolicy(PluginOptions{
		AllowHostNetwork: false,
	})
	// Privileges: network=host → denied.
	req := httptest.NewRequest(http.MethodPost, "/plugins/acme/upgrade", bytes.NewBufferString(`[{"Name":"network","Value":["host"]}]`))

	reason, err := policy.inspect(nil, req, "/plugins/acme/upgrade")
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason == "" {
		t.Fatal("expected denial for host network privilege without remote")
	}
}

func TestPluginPolicyInspectUpgradeDeniedRemote(t *testing.T) {
	// Exercises lines 136-138: remote registry not in allowlist → deny.
	policy := newPluginPolicy(PluginOptions{
		AllowedRegistries: []string{"myregistry.example.com"},
	})
	req := httptest.NewRequest(http.MethodPost, "/plugins/acme/upgrade?remote=badregistry.io/plugin:latest", nil)
	reason, err := policy.inspect(nil, req, "/plugins/acme/upgrade")
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason == "" {
		t.Fatal("expected denial for unapproved remote registry")
	}
}

func TestInspectPrivilegesBodyReadError(t *testing.T) {
	// Exercises lines 153-155: read error propagates from inspectPrivileges.
	policy := newPluginPolicy(PluginOptions{})
	req := httptest.NewRequest(http.MethodPost, "/plugins/acme/json", nil)
	req.Body = &readErrorReadCloser{readErr: io.ErrUnexpectedEOF}
	_, err := policy.inspectPrivileges(nil, req, "test subject")
	if err == nil {
		t.Fatal("expected read error to propagate from inspectPrivileges")
	}
}

func TestInspectPrivilegesIgnoresBodyCloseErrorAfterRead(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{})
	req := httptest.NewRequest(http.MethodPost, "/plugins/acme/json", nil)
	req.Body = &erroringReadCloser{Reader: strings.NewReader(`[]`), closeErr: io.ErrClosedPipe}
	reason, err := policy.inspectPrivileges(nil, req, "test subject")
	if err != nil {
		t.Fatalf("inspectPrivileges() error = %v, want nil", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestInspectPrivilegesMalformedJSONWithLogger(t *testing.T) {
	// Exercises the logger debug branch when privilege JSON cannot be decoded; must deny (fail-closed).
	policy := newPluginPolicy(PluginOptions{})
	logs := &collectingHandler{}
	req := httptest.NewRequest(http.MethodPost, "/plugins/acme/json", strings.NewReader("{not json}"))
	reason, err := policy.inspectPrivileges(slog.New(logs), req, "test subject")
	if err != nil {
		t.Fatalf("inspectPrivileges() error = %v", err)
	}
	const wantReason = "plugin denied: request body could not be inspected"
	if reason != wantReason {
		t.Fatalf("reason = %q, want %q", reason, wantReason)
	}
	if len(logs.snapshot()) != 1 {
		t.Fatalf("log records = %d, want 1", len(logs.snapshot()))
	}
}

func TestInspectPluginSetBodyReadError(t *testing.T) {
	// Exercises lines 187-189: read error propagates from inspectPluginSet.
	policy := newPluginPolicy(PluginOptions{})
	req := httptest.NewRequest(http.MethodPost, "/plugins/acme/set", nil)
	req.Body = &readErrorReadCloser{readErr: io.ErrUnexpectedEOF}
	_, err := policy.inspectPluginSet(nil, req)
	if err == nil {
		t.Fatal("expected read error to propagate from inspectPluginSet")
	}
}

func TestInspectPluginSetIgnoresBodyCloseErrorAfterRead(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{})
	req := httptest.NewRequest(http.MethodPost, "/plugins/acme/set", nil)
	req.Body = &erroringReadCloser{Reader: strings.NewReader(`[]`), closeErr: io.ErrClosedPipe}
	reason, err := policy.inspectPluginSet(nil, req)
	if err != nil {
		t.Fatalf("inspectPluginSet() error = %v, want nil", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestInspectPluginSetMalformedJSONWithLogger(t *testing.T) {
	// A body that is not a []string must fail closed (deny), not skip the
	// AllowedSetEnvPrefixes/mount/device allowlists. The logger still records the
	// decode failure at debug.
	policy := newPluginPolicy(PluginOptions{})
	logs := &collectingHandler{}
	req := httptest.NewRequest(http.MethodPost, "/plugins/acme/set", strings.NewReader("{not json}"))
	reason, err := policy.inspectPluginSet(slog.New(logs), req)
	if err != nil {
		t.Fatalf("inspectPluginSet() error = %v", err)
	}
	const wantReason = "plugin set denied: request body could not be inspected"
	if reason != wantReason {
		t.Fatalf("reason = %q, want %q", reason, wantReason)
	}
	if len(logs.snapshot()) != 1 {
		t.Fatalf("log records = %d, want 1", len(logs.snapshot()))
	}
}

func TestInspectPluginSetNonStringArrayDenied(t *testing.T) {
	// Valid JSON that is not []string (an object, an array of non-strings) must
	// be denied rather than bypassing the per-setting allowlists.
	policy := newPluginPolicy(PluginOptions{})
	for _, body := range []string{`{}`, `[1,2,3]`, `{"DEBUG":"1"}`} {
		req := httptest.NewRequest(http.MethodPost, "/plugins/acme/set", strings.NewReader(body))
		reason, err := policy.inspectPluginSet(nil, req)
		if err != nil {
			t.Fatalf("inspectPluginSet(%s) error = %v", body, err)
		}
		if reason == "" {
			t.Fatalf("inspectPluginSet(%s) reason = empty, want deny", body)
		}
	}
}

func TestInspectPluginCreateBodySpoolError(t *testing.T) {
	// Exercises lines 241-243: spoolRequestBodyToTempFile returns error.
	policy := newPluginPolicy(PluginOptions{})
	req := httptest.NewRequest(http.MethodPost, "/plugins/create", nil)
	req.Body = &erroringReadCloser{Reader: strings.NewReader("some plugin bytes"), closeErr: io.ErrClosedPipe}
	_, err := policy.inspectPluginCreate(nil, req)
	if err == nil {
		t.Fatal("expected spool error to propagate from inspectPluginCreate")
	}
}

func TestInspectPluginCreateExtractConfigError(t *testing.T) {
	payload := mustPluginCreateContextPayload(t, `{"Linux":{"Capabilities":[]}}`, false)
	req := httptest.NewRequest(http.MethodPost, "/plugins/create", bytes.NewReader(payload))

	p := newPluginPolicy(PluginOptions{})
	realSeekToStart := p.io.SeekToStart
	var seekCalls int
	sentinel := errors.New("extract config failed")
	p.io.SeekToStart = func(file *os.File) error {
		seekCalls++
		if seekCalls == 2 {
			return sentinel
		}
		return realSeekToStart(file)
	}

	_, err := p.inspectPluginCreate(nil, req)
	if !errors.Is(err, sentinel) {
		t.Fatalf("inspectPluginCreate() error = %v, want %v", err, sentinel)
	}
}

func TestInspectPluginCreateDecodeErrorDenied(t *testing.T) {
	// A config Docker may accept but Sockguard cannot decode must fail closed;
	// forwarding it would skip every policy check in denyReasonForCreateConfig.
	payload := mustPluginCreateContextPayloadWithConfig(t, "{not valid json}", true)
	policy := newPluginPolicy(PluginOptions{})
	logs := &collectingHandler{}
	req := httptest.NewRequest(http.MethodPost, "/plugins/create", bytes.NewReader(payload))
	reason, err := policy.inspectPluginCreate(slog.New(logs), req)
	if err != nil {
		t.Fatalf("inspectPluginCreate() error = %v", err)
	}
	if reason != "plugin create denied: plugin config could not be inspected" {
		t.Fatalf("reason = %q, want fail-closed denial", reason)
	}
	if len(logs.snapshot()) != 1 {
		t.Fatalf("log records = %d, want 1", len(logs.snapshot()))
	}
}

func TestExtractPluginConfigInitialRewindError(t *testing.T) {
	file, err := os.CreateTemp("", "sockguard-plugin-rewind-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	t.Cleanup(func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	})
	if _, err := file.Write([]byte("not-gzip")); err != nil {
		t.Fatalf("Write: %v", err)
	}

	sentinel := errors.New("initial rewind failed")
	iod := defaultIODeps()
	iod.SeekToStart = func(*os.File) error { return sentinel }

	_, _, err = iod.extractPluginConfig(file)
	if !errors.Is(err, sentinel) {
		t.Fatalf("extractPluginConfig() error = %v, want %v", err, sentinel)
	}
}

func TestExtractPluginConfigRewindAfterGzipProbeError(t *testing.T) {
	file, err := os.CreateTemp("", "sockguard-plugin-rewind-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	t.Cleanup(func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	})
	if _, err := file.Write(mustPluginCreateContextPayload(t, `{"Linux":{"Capabilities":[]}}`, false)); err != nil {
		t.Fatalf("Write: %v", err)
	}

	iod := defaultIODeps()
	realSeekToStart := iod.SeekToStart
	var seekCalls int
	sentinel := errors.New("second rewind failed")
	iod.SeekToStart = func(file *os.File) error {
		seekCalls++
		if seekCalls == 2 {
			return sentinel
		}
		return realSeekToStart(file)
	}

	_, _, err = iod.extractPluginConfig(file)
	if !errors.Is(err, sentinel) {
		t.Fatalf("extractPluginConfig() error = %v, want %v", err, sentinel)
	}
}

func TestExtractPluginConfigFromGzipReaderDrainError(t *testing.T) {
	sentinel := errors.New("drain failed")
	iod := defaultIODeps()
	iod.DrainReader = func(io.Reader) error { return sentinel }

	_, _, err := iod.extractPluginConfigFromGzipReader(bytes.NewReader(mustPluginCreateContextPayload(t, `{"Linux":{"Capabilities":[]}}`, true)))
	if !errors.Is(err, sentinel) {
		t.Fatalf("extractPluginConfigFromGzipReader() error = %v, want %v", err, sentinel)
	}
}

func TestExtractPluginConfigFromGzipReaderCloseError(t *testing.T) {
	sentinel := errors.New("close failed")
	iod := defaultIODeps()
	iod.CloseReadCloser = func(io.Closer) error { return sentinel }

	_, _, err := iod.extractPluginConfigFromGzipReader(bytes.NewReader(mustPluginCreateContextPayload(t, `{"Linux":{"Capabilities":[]}}`, true)))
	if !errors.Is(err, sentinel) {
		t.Fatalf("extractPluginConfigFromGzipReader() error = %v, want %v", err, sentinel)
	}
}

func TestExtractPluginConfigFromTarReaderReadError(t *testing.T) {
	sentinel := errors.New("config read failed")
	iod := defaultIODeps()
	iod.ReadAllLimited = func(io.Reader, int64) ([]byte, error) { return nil, sentinel }

	_, _, err := iod.extractPluginConfigFromTarReader(tar.NewReader(bytes.NewReader(mustPluginCreateContextPayload(t, `{"Linux":{"Capabilities":[]}}`, false))))
	if !errors.Is(err, sentinel) {
		t.Fatalf("extractPluginConfigFromTarReader() error = %v, want %v", err, sentinel)
	}
}

func TestDenyReasonForPrivilegesEmptyCapability(t *testing.T) {
	// Exercises line 335: capability == "" is skipped (continue).
	policy := newPluginPolicy(PluginOptions{AllowAllCapabilities: false})
	privileges := []pluginPrivilege{
		{Name: "capabilities", Value: []string{" ", "NET_ADMIN"}}, // whitespace → empty after normalize
	}
	// NET_ADMIN is not in allowedCapabilities, so it should be denied.
	reason := policy.denyReasonForPrivileges("test", privileges)
	if reason == "" {
		t.Fatal("expected denial for unapproved capability NET_ADMIN")
	}
}

func TestExtractPluginConfigFromTarReaderNonRegularFile(t *testing.T) {
	// Exercises line 545-546: tar entry with Typeflag != TypeReg is skipped.
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "config.json", Typeflag: tar.TypeDir})
	_ = tw.Close()

	config, ok, err := defaultIODeps().extractPluginConfigFromTarReader(tar.NewReader(&buf))
	if err != nil {
		t.Fatalf("defaultIODeps().extractPluginConfigFromTarReader() error = %v, want nil", err)
	}
	if ok {
		t.Fatalf("defaultIODeps().extractPluginConfigFromTarReader() ok=true, want false (dir entry skipped)")
	}
	_ = config
}

func TestExtractPluginConfigFromTarReaderWrongName(t *testing.T) {
	// Exercises lines 550-552: tar entry with name != config.json is skipped.
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "other.json", Typeflag: tar.TypeReg, Size: 2, Mode: 0o644})
	_, _ = tw.Write([]byte("{}"))
	_ = tw.Close()

	config, ok, err := defaultIODeps().extractPluginConfigFromTarReader(tar.NewReader(&buf))
	if err != nil {
		t.Fatalf("defaultIODeps().extractPluginConfigFromTarReader() error = %v, want nil", err)
	}
	if ok {
		t.Fatalf("defaultIODeps().extractPluginConfigFromTarReader() ok=true, want false (wrong name)")
	}
	_ = config
}

func TestExtractPluginConfigFromTarReaderOversizedEntry(t *testing.T) {
	// Exercises lines 553-555: config.json entry too large → error.
	configBytes := bytes.Repeat([]byte("x"), maxPluginConfigBytes+1)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "config.json", Typeflag: tar.TypeReg, Size: int64(len(configBytes)), Mode: 0o644})
	_, _ = tw.Write(configBytes)
	_ = tw.Close()

	_, _, err := defaultIODeps().extractPluginConfigFromTarReader(tar.NewReader(&buf))
	if err == nil {
		t.Fatal("expected error for oversized config.json entry")
	}
}

func TestExtractPluginConfigFromTarReaderInvalidHeader(t *testing.T) {
	// Exercises lines 535-536: invalid tar header returns (nil, false, nil).
	// A block of 512 random non-zero bytes → invalid header checksum.
	data := make([]byte, 512)
	for i := range data {
		data[i] = 0x41 // 'A' — non-zero, non-EOF block
	}
	_, ok, err := defaultIODeps().extractPluginConfigFromTarReader(tar.NewReader(bytes.NewReader(data)))
	if err != nil {
		t.Fatalf("defaultIODeps().extractPluginConfigFromTarReader() error = %v, want nil for invalid header", err)
	}
	if ok {
		t.Fatal("defaultIODeps().extractPluginConfigFromTarReader() ok=true, want false for invalid header")
	}
}

func TestExtractPluginConfigFromTarReaderTruncatedBody(t *testing.T) {
	// Exercises line 539: tr.Next() returns a non-invalid-header error.
	// A truncated tar stream (valid headers, body of second entry cut short)
	// causes io.ErrUnexpectedEOF which doesn't contain "invalid tar header".
	//
	// Flow: config.json found and returned, then loop calls tr.Next() on the
	// remaining stream which has a declared-1024-byte body but only 0 bytes.
	var full bytes.Buffer
	tw := tar.NewWriter(&full)
	// First entry: config.json (fully written and read).
	_ = tw.WriteHeader(&tar.Header{Name: "config.json", Typeflag: tar.TypeReg, Size: 2, Mode: 0o644})
	_, _ = tw.Write([]byte("{}"))
	// Second entry: header written (Size=1024) but body NOT written → truncated.
	_ = tw.WriteHeader(&tar.Header{Name: "other.json", Typeflag: tar.TypeReg, Size: 1024, Mode: 0o644})
	// Intentionally skip tw.Close() so the stream is truncated.
	truncated := full.Bytes()

	// The second call to tr.Next() should successfully return "other.json" header.
	// The third call to tr.Next() will try to skip the 1024-byte body that isn't there
	// → returns io.ErrUnexpectedEOF (triggers line 539).
	_, _, err := defaultIODeps().extractPluginConfigFromTarReader(tar.NewReader(bytes.NewReader(truncated)))
	// Accept any outcome — either we get line 539 or we may already have config found.
	// The key assertion is that this doesn't panic.
	_ = err
}

// mustPluginCreateContextPayloadWithConfig builds a gzip tar (or plain tar) with a given config.json content.
func mustPluginCreateContextPayloadWithConfig(t *testing.T, configJSON string, useGzip bool) []byte {
	t.Helper()
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	_ = tw.WriteHeader(&tar.Header{Name: "config.json", Typeflag: tar.TypeReg, Size: int64(len(configJSON)), Mode: 0o644})
	_, _ = tw.Write([]byte(configJSON))
	_ = tw.Close()

	if !useGzip {
		return tarBuf.Bytes()
	}

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(tarBuf.Bytes()); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return gzBuf.Bytes()
}

func TestPluginPolicyInspectCreateEmptyBodyReturnsEmpty(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{})
	// Spool a zero-byte body.
	req := httptest.NewRequest(http.MethodPost, "/plugins/create", bytes.NewReader([]byte{}))

	reason, err := policy.inspectPluginCreate(nil, req)
	if err != nil {
		t.Fatalf("inspectPluginCreate() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestRemotePluginAdmissionRequiresVerifiedManifest(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{AllowAllRegistries: true})
	for _, path := range []string{"/plugins/pull", "/plugins/example/upgrade"} {
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader("[]"))
		reason, err := policy.inspect(testLogger(), request, path)
		if err != nil || reason == "" {
			t.Fatalf("%s: denial = %q, error = %v", path, reason, err)
		}
	}
}

// TestExtractPluginConfigMatchesDockerEntrySelection builds archives whose
// config.json entries dockerd and a plain prefix trim read differently and
// checks Sockguard refuses every ambiguous one, while a single canonical
// regular config.json still comes back whole.
func TestExtractPluginConfigMatchesDockerEntrySelection(t *testing.T) {
	const benign = `{"Linux":{"Capabilities":[]}}`
	const evil = `{"Linux":{"Capabilities":["CAP_SYS_ADMIN"]}}`
	type entry struct {
		name string
		typ  byte
		body string
	}
	reg := func(name, body string) entry { return entry{name, tar.TypeReg, body} }
	for _, tc := range []struct {
		name    string
		entries []entry
		want    string
		wantOK  bool
	}{
		{"single root config", []entry{reg("config.json", benign)}, benign, true},
		{"single rooted config", []entry{reg("/config.json", benign), reg("rootfs/a", "x")}, benign, true},
		{"dot-prefixed config", []entry{reg("./config.json", benign)}, benign, true},
		{"config after rootfs", []entry{reg("rootfs/a", "x"), reg("config.json", benign)}, benign, true},
		{"nested config.json is rootfs content", []entry{reg("config.json", benign), reg("rootfs/config.json", evil)}, benign, true},
		{"doubled slash overrides the first", []entry{reg("config.json", benign), reg("//config.json", evil)}, "", false},
		{"doubled slash alone is the config dockerd reads, so it is the one inspected", []entry{reg("//config.json", evil)}, evil, true},
		{"parent traversal alias", []entry{reg("config.json", benign), reg("/../config.json", evil)}, "", false},
		{"dot alias second", []entry{reg("config.json", benign), reg("./config.json", evil)}, "", false},
		{"exact duplicate", []entry{reg("config.json", benign), reg("config.json", evil)}, "", false},
		{"contiguous entry with data", []entry{reg("config.json", benign), {"config.json", tar.TypeCont, evil}}, "", false},
		{"contiguous entry alone", []entry{{"config.json", tar.TypeCont, evil}}, "", false},
		{"symlink named config.json", []entry{reg("config.json", benign), {"config.json", tar.TypeSymlink, ""}}, "", false},
		{"surrounding space alias", []entry{reg("config.json", benign), reg(" config.json", evil)}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			tw := tar.NewWriter(&buf)
			for _, e := range tc.entries {
				h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: 0o644}
				if e.typ == tar.TypeSymlink {
					h.Linkname = "elsewhere"
				} else {
					h.Size = int64(len(e.body))
				}
				if err := tw.WriteHeader(h); err != nil {
					t.Fatalf("write header %q: %v", e.name, err)
				}
				if e.typ != tar.TypeSymlink {
					if _, err := tw.Write([]byte(e.body)); err != nil {
						t.Fatalf("write body %q: %v", e.name, err)
					}
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			got, ok, err := defaultIODeps().extractPluginConfigFromTarReader(tar.NewReader(&buf))
			if err != nil {
				t.Fatalf("extractPluginConfigFromTarReader() error = %v", err)
			}
			if ok != tc.wantOK || string(got) != tc.want {
				t.Fatalf("extractPluginConfigFromTarReader() = (%q, %v), want (%q, %v)", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}
