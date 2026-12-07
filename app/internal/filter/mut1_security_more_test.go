package filter

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A plugin setting with no name before its field ("=.source") has no setting
// to attribute the field to; the proxy refuses it instead of reading the field
// alone, even when the value is an allowlisted path.
func TestPluginSetRefusesSettingWithEmptyName(t *testing.T) {
	t.Parallel()
	policy := newPluginPolicy(PluginOptions{AllowedBindMounts: []string{"/allowed"}})
	req := httptest.NewRequest(http.MethodPost, "/plugins/acme/set", bytes.NewBufferString(`[".source=/allowed"]`))
	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if !strings.Contains(reason, "needs an explicit .source, .path, or .value field") {
		t.Fatalf("reason = %q, want the explicit-field refusal", reason)
	}
}

// Network identity: two resolved networks are the same when their IDs match,
// and fall back to the name only when either side has no ID.
func TestSameNetworkIdentity(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		a, b NetworkInspectResult
		want bool
	}{
		{"same id, different names", NetworkInspectResult{ID: "n1", Name: "a"}, NetworkInspectResult{ID: "n1", Name: "b"}, true},
		{"different ids, same name", NetworkInspectResult{ID: "n1", Name: "a"}, NetworkInspectResult{ID: "n2", Name: "a"}, false},
		{"left id missing, same name", NetworkInspectResult{Name: "a"}, NetworkInspectResult{ID: "n2", Name: "a"}, true},
		{"right id missing, same name", NetworkInspectResult{ID: "n1", Name: "a"}, NetworkInspectResult{Name: "a"}, true},
		{"left id missing, different name", NetworkInspectResult{Name: "a"}, NetworkInspectResult{ID: "n2", Name: "b"}, false},
		{"both ids missing, same name", NetworkInspectResult{Name: "a"}, NetworkInspectResult{Name: "a"}, true},
	} {
		if got := sameNetwork(tt.a, tt.b); got != tt.want {
			t.Errorf("%s: sameNetwork = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// A libpod mount is a host bind when its options carry bind or rbind, whatever
// its type says.
func TestLibpodMountIsBindFromOptions(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		mount map[string]any
		want  bool
	}{
		{"bind option", map[string]any{"type": "volume", "options": []any{"bind"}}, true},
		{"rbind option", map[string]any{"type": "volume", "options": []any{"rbind"}}, true},
		{"mixed case key", map[string]any{"Options": []any{"ro", "rbind"}}, true},
		{"bind type", map[string]any{"type": "bind"}, true},
		{"unrelated options", map[string]any{"type": "volume", "options": []any{"ro", "nosuid"}}, false},
		{"no options", map[string]any{"type": "volume"}, false},
	} {
		if got := libpodMountIsBind(tt.mount); got != tt.want {
			t.Errorf("%s: libpodMountIsBind = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// remap_bind_source refuses any control character in a matching source, and
// only those: a space and "~" are ordinary path bytes.
func TestRemapBindSourcePathControlCharacterBounds(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		source  string
		wantErr bool
	}{
		{"space is a path byte", "/builds/my project", false},
		{"tilde is a path byte", "/builds/~x", false},
		{"unit separator", "/builds/a\x1fb", true},
		{"nul", "/builds/a\x00b", true},
		{"del", "/builds/a\x7fb", true},
	} {
		got, remapped, err := remapBindSourcePath(tt.source, "/builds", "/host/builds")
		if (err != nil) != tt.wantErr {
			t.Errorf("%s: err = %v, wantErr %v", tt.name, err, tt.wantErr)
			continue
		}
		if !tt.wantErr && (!remapped || !strings.HasPrefix(got, "/host/builds/")) {
			t.Errorf("%s: got %q remapped=%v, want a remap under /host/builds", tt.name, got, remapped)
		}
	}
}

// A local-volume NFS server is a name of at most 254 bytes, a bracketed IPv6
// literal, or an IP address.
func TestValidVolumeServerLengthBound(t *testing.T) {
	t.Parallel()
	label := func(n int) string { return strings.Repeat("a", n) }
	at := strings.Join([]string{label(63), label(63), label(63), label(62)}, ".")
	if len(at) != 254 {
		t.Fatalf("test host is %d bytes, want 254", len(at))
	}
	if !validVolumeServer(at) {
		t.Error("254-byte host refused, want it accepted")
	}
	over := strings.Join([]string{label(63), label(63), label(63), label(63)}, ".")
	if validVolumeServer(over) {
		t.Error("255-byte host accepted, want it refused")
	}
	for host, want := range map[string]bool{
		"[::1]":       true,
		"[]":          false,
		"[fe80::1%x]": false,
		"10.0.0.1":    true,
		"nfs.local":   true,
	} {
		if got := validVolumeServer(host); got != want {
			t.Errorf("validVolumeServer(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestValidVolumeNumberDigitAndLengthBounds(t *testing.T) {
	t.Parallel()
	r := volumeValueRange{min: 0, max: 99999999999}
	for value, want := range map[string]bool{
		"0":           true,
		"9":           true,
		"1234567890":  true,
		"12345678901": false, // more than ten digits
		"":            false,
		"/":           false,
		":":           false,
		"1a":          false,
	} {
		if got := validVolumeNumber(value, r); got != want {
			t.Errorf("validVolumeNumber(%q) = %v, want %v", value, got, want)
		}
	}
}
