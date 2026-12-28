package filter

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/imagetrust"
)

// libpod_container_create_test.go tests the POST /libpod/containers/create
// inspector (#148 PR2). Gate coverage tables are driven off the golden
// fixtures in testdata/libpod/*.json wherever a fixture exists for the
// scenario (see that directory's README for capture provenance) — per the
// design doc's C4 decision, hand-written JSON bodies are only used for
// combinatorial variations of an already-confirmed-real field/value that
// don't warrant a dedicated capture (e.g. a synthetic "systemd":"false"
// body built from the confirmed field name and a value Podman's own docs
// define).
//
// IMPORTANT: every captured fixture's "systemd" field defaults to "true"
// (SpecGenerator's own default — see basic_create.json — sent even when
// --systemd was never passed on the CLI), which the systemd-mode gate
// denies by default (see denySystemdModeReason). So any test that expects a
// fixture-driven body to be ALLOWED must set AllowSystemdMode: true in its
// policy, or the assertion fails for the wrong reason. Tests that expect a
// DENY from a gate that runs BEFORE the systemd check in inspect()'s order
// (privileged, host namespaces, namespace sharing, bind mounts, devices,
// capabilities, seccomp/apparmor/selinux, non-root user, read-only rootfs,
// resource limits, sysctls) do not need it — the earlier gate short-circuits
// first regardless.

// loadLibpodFixture reads a captured request body from testdata/libpod.
func loadLibpodFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "libpod", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return data
}

// makeLibpodInspectRequest builds a POST /libpod/containers/create request
// carrying body, the libpod-path counterpart of makeInspectRequest
// (container_create_test.go), which hardcodes the Docker path.
func makeLibpodInspectRequest(t *testing.T, body []byte) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/libpod/containers/create", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return req
}

// inspectLibpod runs policy.inspect against a fresh request built from body
// and fails the test on an unexpected error.
func inspectLibpod(t *testing.T, policy libpodContainerCreatePolicy, body []byte) string {
	t.Helper()
	reason, err := policy.inspect(nil, makeLibpodInspectRequest(t, body), "/libpod/containers/create")
	return inspectorDenyReason(t, reason, err)
}

// inspectorDenyReason is what the middleware makes of an inspector's result:
// the reason it returned, or the one a request rejection carries.
func inspectorDenyReason(t *testing.T, reason string, err error) string {
	t.Helper()
	if rejection, ok := requestRejectionFromError(err); ok {
		return rejection.reason
	}
	if err != nil {
		t.Fatalf("inspect() unexpected error: %v", err)
	}
	return reason
}

func TestNewLibpodContainerCreatePolicyKeepsExactAllowedBindMounts(t *testing.T) {
	policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{
		AllowedBindMounts: []string{"", "relative", "/safe", "/safe/", "/safe/../safe", "/other/../allowed"},
	})
	want := []string{"/safe"}
	if len(policy.allowedBindMounts) != len(want) {
		t.Fatalf("allowedBindMounts = %v, want %v", policy.allowedBindMounts, want)
	}
	for i, w := range want {
		if policy.allowedBindMounts[i] != w {
			t.Fatalf("allowedBindMounts[%d] = %q, want %q", i, policy.allowedBindMounts[i], w)
		}
	}
}

// TestInspectorRoutingIsPathExclusive is the #148 design doc's single most
// important test (design doc "Agreed core" item 2): fail-open body-shape
// confusion between the Docker and libpod inspector families is the #1 risk
// this split guards against. One body carries BOTH a Docker-shaped dangerous
// value (HostConfig.Privileged) and a libpod-shaped safe value (top-level
// "privileged"), and vice versa in a second body — a wrong-shape read would
// flip the verdict. Also asserts each inspect() is a structural no-op
// (neither reads nor errors) when called against the OTHER family's path,
// proving routing is done by path predicate, not body sniffing. Both bodies
// carry "systemd":"false" purely so the libpod policy's other default-deny
// gates (see file doc comment) don't mask the privileged-field assertion.
func TestInspectorRoutingIsPathExclusive(t *testing.T) {
	dockerDangerousLibpodSafe := []byte(`{"Image":"x","HostConfig":{"Privileged":true},"privileged":false,"systemd":"false"}`)
	dockerSafeLibpodDangerous := []byte(`{"Image":"x","HostConfig":{"Privileged":false},"privileged":true,"systemd":"false"}`)

	dockerPolicy := newContainerCreatePolicy(ContainerCreateOptions{})
	libpodPolicy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{})

	t.Run("docker inspector reads only HostConfig.Privileged", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/containers/create", bytes.NewReader(dockerDangerousLibpodSafe))
		reason, err := dockerPolicy.inspect(nil, req, "/containers/create")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if reason == "" {
			t.Fatal("want deny: HostConfig.Privileged=true, got allow — Docker inspector ignored its own shape")
		}

		req2 := httptest.NewRequest(http.MethodPost, "/containers/create", bytes.NewReader(dockerSafeLibpodDangerous))
		reason2, err := dockerPolicy.inspect(nil, req2, "/containers/create")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		// Docker 24-26 read a top-level "privileged" as HostConfig.Privileged,
		// so the Docker inspector refuses the root-level spelling outright.
		// What it must not do is read it as the privileged gate.
		if reason2 != "" && !strings.HasPrefix(reason2, "container create denied: HostConfig field ") {
			t.Fatalf("want allow or the root-level HostConfig refusal (HostConfig.Privileged=false): got deny %q — Docker inspector leaked the libpod \"privileged\" field", reason2)
		}
	})

	t.Run("libpod inspector reads only top-level privileged", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/libpod/containers/create", bytes.NewReader(dockerDangerousLibpodSafe))
		reason, err := libpodPolicy.inspect(nil, req, "/libpod/containers/create")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if reason != "" {
			t.Fatalf("want allow (privileged=false): got deny %q — libpod inspector leaked HostConfig.Privileged", reason)
		}

		req2 := httptest.NewRequest(http.MethodPost, "/libpod/containers/create", bytes.NewReader(dockerSafeLibpodDangerous))
		reason2, err := libpodPolicy.inspect(nil, req2, "/libpod/containers/create")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if reason2 == "" {
			t.Fatal("want deny: privileged=true, got allow — libpod inspector ignored its own shape")
		}
	})

	t.Run("docker inspector is a structural no-op on the libpod path", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/libpod/containers/create", bytes.NewReader(dockerSafeLibpodDangerous))
		reason, err := dockerPolicy.inspect(nil, req, "/libpod/containers/create")
		if err != nil || reason != "" {
			t.Fatalf("inspect() = (%q, %v), want (\"\", nil) — Docker inspector must never fire on a libpod path", reason, err)
		}
	})

	t.Run("libpod inspector is a structural no-op on the docker path", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/containers/create", bytes.NewReader(dockerDangerousLibpodSafe))
		reason, err := libpodPolicy.inspect(nil, req, "/containers/create")
		if err != nil || reason != "" {
			t.Fatalf("inspect() = (%q, %v), want (\"\", nil) — libpod inspector must never fire on the Docker path", reason, err)
		}
	})
}

func TestLibpodContainerCreatePrivilegedGate(t *testing.T) {
	deny := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{})
	if reason := inspectLibpod(t, deny, loadLibpodFixture(t, "privileged.json")); reason == "" {
		t.Fatal("want deny: privileged=true with default policy")
	}

	permissive := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true})
	if reason := inspectLibpod(t, permissive, loadLibpodFixture(t, "basic_create.json")); reason != "" {
		t.Fatalf("want allow: basic create, got deny %q", reason)
	}

	allow := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowPrivileged: true, AllowSystemdMode: true})
	if reason := inspectLibpod(t, allow, loadLibpodFixture(t, "privileged.json")); reason != "" {
		t.Fatalf("want allow: AllowPrivileged=true, got deny %q", reason)
	}
}

func TestLibpodContainerCreateHostNamespaceGates(t *testing.T) {
	tests := []struct {
		name    string
		fixture string
		allow   LibpodContainerCreateOptions
	}{
		{"host network", "host_network.json", LibpodContainerCreateOptions{AllowHostNetwork: true}},
		{"host pid", "host_pid.json", LibpodContainerCreateOptions{AllowHostPID: true}},
		{"host ipc", "host_ipc.json", LibpodContainerCreateOptions{AllowHostIPC: true}},
		{"host userns", "host_userns.json", LibpodContainerCreateOptions{AllowHostUserNS: true}},
		{"host uts", "host_uts.json", LibpodContainerCreateOptions{AllowHostUTS: true}},
		{"host cgroupns", "host_cgroupns.json", LibpodContainerCreateOptions{AllowHostCgroupNS: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := loadLibpodFixture(t, tt.fixture)
			deny := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{})
			if reason := inspectLibpod(t, deny, body); reason == "" {
				t.Fatalf("want deny with default policy for %s", tt.fixture)
			}
			allowOpts := tt.allow
			allowOpts.AllowSystemdMode = true
			allow := newLibpodContainerCreatePolicy(allowOpts)
			if reason := inspectLibpod(t, allow, body); reason != "" {
				t.Fatalf("want allow with matching opt-in, got deny %q", reason)
			}
		})
	}
}

func TestLibpodContainerCreateNamespaceSharingGate(t *testing.T) {
	body := loadLibpodFixture(t, "namespace_share_container_ref.json")

	t.Run("default pass-through", func(t *testing.T) {
		policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true})
		if reason := inspectLibpod(t, policy, body); reason != "" {
			t.Fatalf("want allow (restrict_namespace_sharing default false): got deny %q", reason)
		}
	})

	t.Run("restricted with empty allowlist denies", func(t *testing.T) {
		policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{RestrictNamespaceSharing: true})
		if reason := inspectLibpod(t, policy, body); reason == "" {
			t.Fatal("want deny: restrict_namespace_sharing=true, empty allowlist")
		}
	})

	t.Run("restricted with matching allowlist entry allows", func(t *testing.T) {
		policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{
			RestrictNamespaceSharing:          true,
			AllowedNamespaceSharingContainers: []string{"sg-nsshare-target"},
			AllowSystemdMode:                  true,
		})
		if reason := inspectLibpod(t, policy, body); reason != "" {
			t.Fatalf("want allow: target in allowlist, got deny %q", reason)
		}
	})

	t.Run("restricted with non-matching allowlist entry denies", func(t *testing.T) {
		policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{
			RestrictNamespaceSharing:          true,
			AllowedNamespaceSharingContainers: []string{"someone-else"},
		})
		if reason := inspectLibpod(t, policy, body); reason == "" {
			t.Fatal("want deny: target not in allowlist")
		}
	})
}

func TestLibpodContainerCreateBindMountGate(t *testing.T) {
	body := loadLibpodFixture(t, "mounts_bind_tmpfs.json")

	deny := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{})
	if reason := inspectLibpod(t, deny, body); reason == "" {
		t.Fatal("want deny: bind source not allowlisted")
	}

	// The fixture's tmpfs mount carries no options, which the tmpfs gate
	// refuses on its own; allow_tmpfs_privileged_options keeps this test on
	// the bind source.
	allow := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowedBindMounts: []string{"/tmp/bindsrc"}, AllowSystemdMode: true, AllowTmpfsPrivilegedOptions: true})
	if reason := inspectLibpod(t, allow, body); reason != "" {
		t.Fatalf("want allow: bind source allowlisted, got deny %q", reason)
	}

	other := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowedBindMounts: []string{"/other"}})
	if reason := inspectLibpod(t, other, body); reason == "" {
		t.Fatal("want deny: bind source not in allowlist")
	}
}

// TestLibpodContainerCreateNamedVolumesNeverGatedAsBindMounts confirms the
// "volumes" array (named-volume mounts) is never routed through the bind-mount
// allowlist — it references a volume by name, not a host path, and has a
// different (capitalized) field shape than "mounts". A restrictive bind-mount
// policy must not accidentally deny it.
func TestLibpodContainerCreateNamedVolumesNeverGatedAsBindMounts(t *testing.T) {
	body := loadLibpodFixture(t, "volumes_named.json")
	policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true}) // no allowed_bind_mounts at all
	if reason := inspectLibpod(t, policy, body); reason != "" {
		t.Fatalf("want allow: named volume mount is not a bind mount, got deny %q", reason)
	}
}

func TestLibpodContainerCreateDeviceGate(t *testing.T) {
	body := loadLibpodFixture(t, "devices.json") // path "/dev/null:/dev/xnull"

	deny := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{})
	if reason := inspectLibpod(t, deny, body); reason == "" {
		t.Fatal("want deny: device not allowlisted")
	}

	allowAll := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowAllDevices: true, AllowSystemdMode: true})
	if reason := inspectLibpod(t, allowAll, body); reason != "" {
		t.Fatalf("want allow: allow_all_devices, got deny %q", reason)
	}

	allowed := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowedDevices: []string{"/dev/null"}, AllowSystemdMode: true})
	if reason := inspectLibpod(t, allowed, body); reason != "" {
		t.Fatalf("want allow: host device path allowlisted, got deny %q", reason)
	}

	wrong := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowedDevices: []string{"/dev/other"}})
	if reason := inspectLibpod(t, wrong, body); reason == "" {
		t.Fatal("want deny: device not in allowlist")
	}
}

func TestSplitLibpodDevicePath(t *testing.T) {
	tests := []struct {
		raw      string
		wantHost string
		wantOK   bool
	}{
		{"/dev/null:/dev/xnull", "/dev/null", true},
		{"/dev/null:/dev/xnull:rwm", "/dev/null", true},
		{"/dev/fuse", "/dev/fuse", true},
		{"", "", false},
		// A leading ':' puts the separator at index 0 — the
		// idx >= 0 boundary in splitLibpodDevicePath (idx must include
		// zero, not just strictly-positive indices) must still split, not
		// fall through to treating the whole raw string as an unsplit
		// single-argument host path.
		{":leading", "", true},
	}
	for _, tt := range tests {
		host, ok := splitLibpodDevicePath(tt.raw)
		if host != tt.wantHost || ok != tt.wantOK {
			t.Errorf("splitLibpodDevicePath(%q) = (%q, %v), want (%q, %v)", tt.raw, host, ok, tt.wantHost, tt.wantOK)
		}
	}
}

// TestLibpodNamespaceContainerRef covers libpodNamespace.containerRef
// (libpod_container_create_types.go line 84), including its ref == ""
// boundary at line 89: a "container:" nsmode with an empty or
// whitespace-only value must report ok=false, not a spurious ref.
func TestLibpodNamespaceContainerRef(t *testing.T) {
	tests := []struct {
		name    string
		ns      libpodNamespace
		wantRef string
		wantOK  bool
	}{
		{name: "joins another container", ns: libpodNamespace{NSMode: "container", Value: "abc123"}, wantRef: "abc123", wantOK: true},
		{name: "trims surrounding whitespace", ns: libpodNamespace{NSMode: "container", Value: "  abc123  "}, wantRef: "abc123", wantOK: true},
		{name: "empty value is not a ref", ns: libpodNamespace{NSMode: "container", Value: ""}, wantRef: "", wantOK: false},
		{name: "whitespace-only value is not a ref", ns: libpodNamespace{NSMode: "container", Value: "   "}, wantRef: "", wantOK: false},
		{name: "non-container nsmode is never a ref", ns: libpodNamespace{NSMode: "host", Value: "abc123"}, wantRef: "", wantOK: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ref, ok := tt.ns.containerRef()
			if ref != tt.wantRef || ok != tt.wantOK {
				t.Errorf("containerRef() = (%q, %v), want (%q, %v)", ref, ok, tt.wantRef, tt.wantOK)
			}
		})
	}
}

func TestLibpodContainerCreateCapabilitiesGate(t *testing.T) {
	body := loadLibpodFixture(t, "capabilities.json") // cap_add: [SYS_ADMIN]

	deny := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{})
	if reason := inspectLibpod(t, deny, body); reason == "" {
		t.Fatal("want deny: SYS_ADMIN not allowlisted")
	}

	allowAll := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowAllCapabilities: true, AllowSystemdMode: true})
	if reason := inspectLibpod(t, allowAll, body); reason != "" {
		t.Fatalf("want allow: allow_all_capabilities, got deny %q", reason)
	}

	allowed := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowedCapabilities: []string{"SYS_ADMIN"}, AllowSystemdMode: true})
	if reason := inspectLibpod(t, allowed, body); reason != "" {
		t.Fatalf("want allow: SYS_ADMIN allowlisted, got deny %q", reason)
	}

	wrong := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowedCapabilities: []string{"NET_ADMIN"}})
	if reason := inspectLibpod(t, wrong, body); reason == "" {
		t.Fatal("want deny: SYS_ADMIN not in allowlist")
	}
}

func TestLibpodContainerCreateSeccompGate(t *testing.T) {
	body := loadLibpodFixture(t, "security_opts_seccomp_apparmor_selinux.json") // seccomp_profile_path: unconfined

	permissive := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true})
	if reason := inspectLibpod(t, permissive, body); reason != "" {
		t.Fatalf("want allow: no seccomp gate configured, got deny %q", reason)
	}

	denyUnconfined := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{DenyUnconfinedSeccomp: true})
	if reason := inspectLibpod(t, denyUnconfined, body); reason == "" {
		t.Fatal("want deny: deny_unconfined_seccomp with unconfined profile")
	}

	allowedMismatch := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowedSeccompProfiles: []string{"default"}})
	if reason := inspectLibpod(t, allowedMismatch, body); reason == "" {
		t.Fatal("want deny: unconfined not in allowed_seccomp_profiles")
	}

	allowedMatch := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowedSeccompProfiles: []string{"unconfined"}, AllowSystemdMode: true})
	if reason := inspectLibpod(t, allowedMatch, body); reason != "" {
		t.Fatalf("want allow: unconfined allowlisted, got deny %q", reason)
	}

	// basic_create.json has no explicit seccomp profile path (empty string,
	// SpecGenerator's "default" sentinel) — must satisfy an allowlist
	// containing "default".
	defaultBody := loadLibpodFixture(t, "basic_create.json")
	allowedDefault := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowedSeccompProfiles: []string{"default"}, AllowSystemdMode: true})
	if reason := inspectLibpod(t, allowedDefault, defaultBody); reason != "" {
		t.Fatalf("want allow: empty seccomp profile path maps to \"default\", got deny %q", reason)
	}
}

func TestLibpodContainerCreateAppArmorGate(t *testing.T) {
	body := loadLibpodFixture(t, "security_opts_seccomp_apparmor_selinux.json") // apparmor_profile: unconfined

	permissive := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true})
	if reason := inspectLibpod(t, permissive, body); reason != "" {
		t.Fatalf("want allow: no apparmor gate configured, got deny %q", reason)
	}

	denyUnconfined := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{DenyUnconfinedAppArmor: true})
	if reason := inspectLibpod(t, denyUnconfined, body); reason == "" {
		t.Fatal("want deny: deny_unconfined_apparmor with unconfined profile")
	}

	allowedMismatch := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowedAppArmorProfiles: []string{"default"}})
	if reason := inspectLibpod(t, allowedMismatch, body); reason == "" {
		t.Fatal("want deny: unconfined not in allowed_apparmor_profiles")
	}

	allowedMatch := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowedAppArmorProfiles: []string{"unconfined"}, AllowSystemdMode: true})
	if reason := inspectLibpod(t, allowedMatch, body); reason != "" {
		t.Fatalf("want allow: unconfined allowlisted, got deny %q", reason)
	}
}

func TestLibpodContainerCreateSelinuxDisableGate(t *testing.T) {
	body := loadLibpodFixture(t, "security_opts_seccomp_apparmor_selinux.json") // selinux_opts: [disable]

	permissive := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true})
	if reason := inspectLibpod(t, permissive, body); reason != "" {
		t.Fatalf("want allow: deny_selinux_disable not set, got deny %q", reason)
	}

	strict := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{DenySelinuxDisable: true})
	if reason := inspectLibpod(t, strict, body); reason == "" {
		t.Fatal("want deny: deny_selinux_disable with selinux_opts=[disable]")
	}
}

func TestLibpodContainerCreateNonRootUserGate(t *testing.T) {
	nonRootBody := loadLibpodFixture(t, "user.json")      // user: "1000:1000"
	rootBody := loadLibpodFixture(t, "basic_create.json") // no user field -> empty

	require := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{RequireNonRootUser: true, AllowSystemdMode: true})
	if reason := inspectLibpod(t, require, nonRootBody); reason != "" {
		t.Fatalf("want allow: non-root user, got deny %q", reason)
	}
	if reason := inspectLibpod(t, require, rootBody); reason == "" {
		t.Fatal("want deny: empty user field with require_non_root_user")
	}

	permissive := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true})
	if reason := inspectLibpod(t, permissive, rootBody); reason != "" {
		t.Fatalf("want allow: require_non_root_user not set, got deny %q", reason)
	}
}

func TestLibpodContainerCreateDeniesSignedRootUser(t *testing.T) {
	require := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{RequireNonRootUser: true, AllowSystemdMode: true})
	for _, user := range []string{"+0", "-0", "+00", "+0:0"} {
		body := []byte(`{"image":"alpine","user":"` + user + `"}`)
		if reason := inspectLibpod(t, require, body); reason == "" {
			t.Fatalf("want deny: user %q is UID 0 with require_non_root_user", user)
		}
	}
	if reason := inspectLibpod(t, require, []byte(`{"image":"alpine","user":"+1000"}`)); reason != "" {
		t.Fatalf("want allow: +1000 is non-root, got deny %q", reason)
	}
}

func TestLibpodContainerCreateResourceLimitGates(t *testing.T) {
	full := loadLibpodFixture(t, "resource_limits.json")                  // memory+cpu(quota/period)+pids
	sharesOnly := loadLibpodFixture(t, "resource_limits_cpu_shares.json") // cpu.shares only
	none := loadLibpodFixture(t, "basic_create.json")                     // no resource_limits at all

	t.Run("require memory limit", func(t *testing.T) {
		policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{RequireMemoryLimit: true, AllowSystemdMode: true})
		if reason := inspectLibpod(t, policy, full); reason != "" {
			t.Fatalf("want allow: memory.limit set, got deny %q", reason)
		}
		if reason := inspectLibpod(t, policy, none); reason == "" {
			t.Fatal("want deny: no resource_limits at all")
		}
	})

	t.Run("require cpu limit accepts shares alone", func(t *testing.T) {
		policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{RequireCPULimit: true, AllowSystemdMode: true})
		if reason := inspectLibpod(t, policy, full); reason != "" {
			t.Fatalf("want allow: cpu.quota/period set, got deny %q", reason)
		}
		if reason := inspectLibpod(t, policy, sharesOnly); reason != "" {
			t.Fatalf("want allow: cpu.shares counts as evidence of intent, got deny %q", reason)
		}
		if reason := inspectLibpod(t, policy, none); reason == "" {
			t.Fatal("want deny: no CPU limit at all")
		}
	})

	t.Run("require hard cpu limit rejects shares-only", func(t *testing.T) {
		policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{RequireCPULimitHard: true, AllowSystemdMode: true})
		if reason := inspectLibpod(t, policy, full); reason != "" {
			t.Fatalf("want allow: cpu.quota is a genuine hard cap, got deny %q", reason)
		}
		if reason := inspectLibpod(t, policy, sharesOnly); reason == "" {
			t.Fatal("want deny: shares alone is not a hard cap")
		}
	})

	t.Run("require pids limit", func(t *testing.T) {
		policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{RequirePidsLimit: true, AllowSystemdMode: true})
		if reason := inspectLibpod(t, policy, full); reason != "" {
			t.Fatalf("want allow: pids.limit set, got deny %q", reason)
		}
		if reason := inspectLibpod(t, policy, none); reason == "" {
			t.Fatal("want deny: no pids limit")
		}
	})
}

func TestLibpodContainerCreateSysctlsGate(t *testing.T) {
	body := loadLibpodFixture(t, "sysctls.json")

	deny := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{})
	if reason := inspectLibpod(t, deny, body); reason == "" {
		t.Fatal("want deny: sysctls set without allow_sysctls")
	}

	allow := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSysctls: true, AllowSystemdMode: true})
	if reason := inspectLibpod(t, allow, body); reason != "" {
		t.Fatalf("want allow: allow_sysctls=true, got deny %q", reason)
	}
}

func TestLibpodContainerCreateReadOnlyRootfsGate(t *testing.T) {
	readOnly := loadLibpodFixture(t, "read_only_filesystem.json")
	readWrite := loadLibpodFixture(t, "basic_create.json")

	policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{RequireReadonlyRootfs: true, AllowSystemdMode: true})
	if reason := inspectLibpod(t, policy, readOnly); reason != "" {
		t.Fatalf("want allow: read_only_filesystem=true, got deny %q", reason)
	}
	if reason := inspectLibpod(t, policy, readWrite); reason == "" {
		t.Fatal("want deny: read_only_filesystem=false with require_readonly_rootfs")
	}
}

func TestLibpodContainerCreateSystemdModeGate(t *testing.T) {
	// SpecGenerator's own default (even with --systemd never passed) is
	// "true" — see basic_create.json — so the default policy denies the
	// common case, the intended deliberately-strict posture.
	defaultBody := loadLibpodFixture(t, "basic_create.json") // systemd: "true"
	alwaysBody := loadLibpodFixture(t, "systemd_mode.json")  // systemd: "always"

	deny := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{})
	if reason := inspectLibpod(t, deny, defaultBody); reason == "" {
		t.Fatal("want deny: systemd=true denied by default")
	}
	if reason := inspectLibpod(t, deny, alwaysBody); reason == "" {
		t.Fatal("want deny: systemd=always denied by default")
	}

	allow := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true})
	if reason := inspectLibpod(t, allow, defaultBody); reason != "" {
		t.Fatalf("want allow: allow_systemd_mode=true, got deny %q", reason)
	}

	// systemd=false is always exempt — built from the field name/value
	// confirmed by basic_create.json's "systemd" key and Podman's documented
	// tri-state values, not a dedicated capture (see file doc comment).
	falseBody := []byte(`{"name":"sg-systemd-false","image":"alpine:latest","systemd":"false"}`)
	if reason := inspectLibpod(t, deny, falseBody); reason != "" {
		t.Fatalf("want allow: systemd=false is always exempt, got deny %q", reason)
	}
}

func TestLibpodContainerCreateIDMappingsGate(t *testing.T) {
	custom := loadLibpodFixture(t, "idmappings.json")
	defaultBody := loadLibpodFixture(t, "basic_create.json")

	// AllowSystemdMode is set on every policy in this test so the systemd
	// gate (which runs before idmappings — see inspect()'s order) never
	// masks the idmappings assertion itself.
	base := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true})
	if reason := inspectLibpod(t, base, custom); reason == "" {
		t.Fatal("want deny: custom UID/GID mapping without allow_custom_id_mappings")
	}
	if reason := inspectLibpod(t, base, defaultBody); reason != "" {
		t.Fatalf("want allow: default idmappings, got deny %q", reason)
	}

	allow := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowCustomIDMappings: true, AllowSystemdMode: true})
	if reason := inspectLibpod(t, allow, custom); reason != "" {
		t.Fatalf("want allow: allow_custom_id_mappings=true, got deny %q", reason)
	}

	// --userns host must not also require allow_custom_id_mappings: the
	// fixture's idmappings stay at their non-custom default even though
	// userns.nsmode=host.
	hostUserns := loadLibpodFixture(t, "host_userns.json")
	hostAllow := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowHostUserNS: true, AllowSystemdMode: true})
	if reason := inspectLibpod(t, hostAllow, hostUserns); reason != "" {
		t.Fatalf("want allow: host userns doesn't imply custom id mappings, got deny %q", reason)
	}
}

// --- Fail-closed decode / body-handling tests ---

func TestLibpodContainerCreateMalformedJSONDenied(t *testing.T) {
	policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{})
	reason := inspectLibpod(t, policy, []byte(`{"image":`))
	if reason == "" {
		t.Fatal("want deny: malformed JSON")
	}
	if !containsSubstring(reason, "malformed JSON") {
		t.Fatalf("deny reason %q does not mention malformed JSON", reason)
	}
}

func TestLibpodContainerCreateOversizedBodyRejected(t *testing.T) {
	policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{})
	body := bytes.Repeat([]byte("a"), maxContainerCreateBodyBytes+1)
	req := makeLibpodInspectRequest(t, body)
	_, err := policy.inspect(nil, req, "/libpod/containers/create")
	if err == nil {
		t.Fatal("want a request-rejection error for oversized body")
	}
	var rejErr *requestRejectionError
	if !errors.As(err, &rejErr) {
		t.Fatalf("error = %v, want *requestRejectionError", err)
	}
	if rejErr.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", rejErr.status, http.StatusRequestEntityTooLarge)
	}
}

func TestLibpodContainerCreateEmptyBodyAllowed(t *testing.T) {
	policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{})
	reason := inspectLibpod(t, policy, []byte{})
	if reason != "" {
		t.Fatalf("want allow: empty body passes through (matches container_create.go's own posture), got deny %q", reason)
	}
}

func TestLibpodContainerCreateInspectNoopCases(t *testing.T) {
	policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{})

	t.Run("nil request", func(t *testing.T) {
		reason, err := policy.inspect(nil, nil, "/libpod/containers/create")
		if reason != "" || err != nil {
			t.Fatalf("inspect(nil request) = (%q, %v), want (\"\", nil)", reason, err)
		}
	})

	t.Run("wrong method", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/libpod/containers/create", nil)
		reason, err := policy.inspect(nil, req, "/libpod/containers/create")
		if reason != "" || err != nil {
			t.Fatalf("inspect(GET) = (%q, %v), want (\"\", nil)", reason, err)
		}
	})

	t.Run("wrong path", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/libpod/pods/create", bytes.NewReader(loadLibpodFixture(t, "privileged.json")))
		reason, err := policy.inspect(nil, req, "/libpod/pods/create")
		if reason != "" || err != nil {
			t.Fatalf("inspect(wrong path) = (%q, %v), want (\"\", nil)", reason, err)
		}
	})

	t.Run("nil body", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/libpod/containers/create", nil)
		req.Body = nil
		reason, err := policy.inspect(nil, req, "/libpod/containers/create")
		if reason != "" || err != nil {
			t.Fatalf("inspect(nil body) = (%q, %v), want (\"\", nil)", reason, err)
		}
	})
}

// --- Image trust ---

func TestLibpodImageTrustInitErrFailsClosed(t *testing.T) {
	opts := LibpodContainerCreateOptions{
		ImageTrust: ImageTrustOptions{
			Mode:               "enforce",
			AllowedSigningKeys: []SigningKeyOptions{{PEM: "not-a-valid-pem"}},
		},
	}
	policy := newLibpodContainerCreatePolicy(opts)
	if policy.imageTrustInitErr == nil {
		t.Fatal("expected imageTrustInitErr for invalid PEM, got nil")
	}
	// The init-error check runs before any other gate (including systemd),
	// so this fixture's default systemd="true" cannot mask the assertion.
	reason := inspectLibpod(t, policy, loadLibpodFixture(t, "basic_create.json"))
	if !containsSubstring(reason, "image trust policy initialization error") {
		t.Fatalf("deny reason = %q, want mention of image trust init error", reason)
	}
}

func TestLibpodImageTrustNilVerifierPassesThrough(t *testing.T) {
	policy := libpodContainerCreatePolicy{allowSystemdMode: true}
	reason := inspectLibpod(t, policy, []byte(`{"image":"docker.io/library/alpine:3.21"}`))
	if reason != "" {
		t.Fatalf("expected empty deny reason, got %q", reason)
	}
}

func TestLibpodImageTrustEnforceDeniesOnVerifierError(t *testing.T) {
	mv := &mockImageVerifier{err: errors.New("no valid signature found")}
	policy := libpodContainerCreatePolicy{
		allowPrivileged:       true,
		allowHostNetwork:      true,
		allowHostPID:          true,
		allowHostIPC:          true,
		allowHostUserNS:       true,
		allowAllDevices:       true,
		allowAllCapabilities:  true,
		allowSystemdMode:      true,
		allowCustomIDMappings: true,
		imageTrustVerifier:    mv,
		imageTrustRegistry:    allowAllRegistryPolicy(),
		imageFetcher:          oneCandidateFetcher(),
		imageTrustCfg:         imagetrust.Config{Mode: imagetrust.ModeEnforce},
	}
	body := []byte(`{"image":"registry.example.com/unsigned:latest"}`)
	reason := inspectLibpod(t, policy, body)
	if reason == "" {
		t.Fatal("expected a deny reason, got empty string")
	}
	if !containsSubstring(reason, "image trust verification failed") {
		t.Fatalf("deny reason %q missing expected substring", reason)
	}
}

func TestLibpodImageTrustEmptyImageDeniedWhenConfigured(t *testing.T) {
	mv := &mockImageVerifier{err: errors.New("should not be called")}
	policy := libpodContainerCreatePolicy{
		allowPrivileged:       true,
		allowHostNetwork:      true,
		allowHostPID:          true,
		allowHostIPC:          true,
		allowHostUserNS:       true,
		allowAllDevices:       true,
		allowAllCapabilities:  true,
		allowSystemdMode:      true,
		allowCustomIDMappings: true,
		imageTrustVerifier:    mv,
		imageTrustRegistry:    allowAllRegistryPolicy(),
		imageFetcher:          oneCandidateFetcher(),
		imageTrustCfg:         imagetrust.Config{Mode: imagetrust.ModeEnforce},
	}
	reason := inspectLibpod(t, policy, []byte(`{"image":""}`))
	const want = "libpod container create denied: image field is required when image trust is configured"
	if reason != want {
		t.Fatalf("reason = %q, want %q", reason, want)
	}
	if mv.lastCalled != "" {
		t.Fatalf("verifier should not have been called, lastCalled = %q", mv.lastCalled)
	}
}

func TestLibpodImageTrustEnforcePinsVerifiedDigest(t *testing.T) {
	const digest = "sha256:" + "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" + "cc"
	policy := libpodContainerCreatePolicy{
		allowPrivileged:       true,
		allowHostNetwork:      true,
		allowHostPID:          true,
		allowHostIPC:          true,
		allowHostUserNS:       true,
		allowAllDevices:       true,
		allowAllCapabilities:  true,
		allowSystemdMode:      true,
		allowCustomIDMappings: true,
		imageTrustVerifier:    &mockImageVerifier{},
		imageTrustRegistry:    allowAllRegistryPolicy(),
		imageFetcher:          &mockSignatureFetcher{candidates: []imagetrust.Candidate{{DigestHex: "00", ImageDigest: digest}}},
		imageTrustCfg:         imagetrust.Config{Mode: imagetrust.ModeEnforce},
	}
	body := []byte(`{"image":"registry.example.com/app:v1","privileged":false}`)
	req := makeLibpodInspectRequest(t, body)
	reason, err := policy.inspect(nil, req, "/libpod/containers/create")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if reason != "" {
		t.Fatalf("inspect() reason = %q, want allow", reason)
	}
	got := new(bytes.Buffer)
	if _, err := got.ReadFrom(req.Body); err != nil {
		t.Fatalf("read rewritten body: %v", err)
	}
	if !bytes.Contains(got.Bytes(), []byte("registry.example.com/app@"+digest)) {
		t.Fatalf("rewritten body = %s, want pinned digest reference", got.String())
	}
	if bytes.Contains(got.Bytes(), []byte(`"registry.example.com/app:v1"`)) {
		t.Fatalf("rewritten body still contains the mutable tag: %s", got.String())
	}
}

// --- rewriteLibpodJSONImageField / duplicate-key handling ---

func TestRewriteLibpodJSONImageFieldCollapsesToCanonicalKey(t *testing.T) {
	body := []byte(`{"image":"old:tag","privileged":false}`)
	result, err := rewriteLibpodJSONImageField(body, "pinned@sha256:deadbeef")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Contains(result, []byte(`"image":"pinned@sha256:deadbeef"`)) {
		t.Fatalf("result = %s, want pinned image field", result)
	}
}

func TestRewriteLibpodJSONImageFieldRejectsDuplicateCaseVariantKeys(t *testing.T) {
	body := []byte(`{"image":"a","Image":"b"}`)
	_, err := rewriteLibpodJSONImageField(body, "pinned")
	if err == nil {
		t.Fatal("want error for duplicate case-variant top-level keys, got nil")
	}
}

// TestLibpodContainerCreateHostPathGatesLeaveFixturesAllowed decodes every
// captured top-level POST /libpod/containers/create body and asserts the new
// host-path gate (rootfs, overlay_volumes, the overlay directories in a
// volume's options, init_path, conmon_pid_file, log_configuration.path,
// healthLogDestination) refuses none of them, under the strictest posture: a
// policy with no allowlisted bind mount and allow_log_path off. No
// default-client fixture carries any of those fields, apart from the empty
// log_configuration and the "local" healthLogDestination podman-remote always
// sends, so a fixture that started failing here would mean a real
// podman-remote body hit the gate. The two bodies captured with a log flag
// set are the exception, and each has to be refused for its own reason.
// denyHostPathReason is checked in isolation on purpose: the full inspect()
// still refuses fixtures that trip other, pre-existing gates (privileged,
// host namespaces, devices, sysctls), which this change doesn't touch.
func TestLibpodContainerCreateHostPathGatesLeaveFixturesAllowed(t *testing.T) {
	entries, err := os.ReadDir(filepath.Join("testdata", "libpod"))
	if err != nil {
		t.Fatalf("read fixture dir: %v", err)
	}
	policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowTmpfsPrivilegedOptions: true})
	anyPath := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowedBindMounts: []string{"/tmp/bindsrc"}, AllowTmpfsPrivilegedOptions: true})
	wantRefused := map[string]string{
		"log_path.json":               "libpod container create denied: setting log_configuration.path is not allowed (set allow_log_path: true)",
		"health_log_destination.json": `libpod container create denied: setting healthLogDestination to a host directory is not allowed (set allow_log_path: true, or use "local" or "events_logger")`,
	}
	seen := 0
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		seen++
		t.Run(entry.Name(), func(t *testing.T) {
			var req libpodContainerCreateRequest
			if err := json.Unmarshal(loadLibpodFixture(t, entry.Name()), &req); err != nil {
				t.Fatalf("decode fixture %s: %v", entry.Name(), err)
			}
			if reason := policy.denyHostPathReason(req); reason != wantRefused[entry.Name()] {
				t.Fatalf("fixture %s: host-path gates gave %q, want %q", entry.Name(), reason, wantRefused[entry.Name()])
			}
			// The bind-source gate refuses a source that isn't an absolute
			// path. With every path allowlisted that's the only way it can
			// refuse, so a fixture failing here would mean podman-remote sent
			// a relative bind source, or that a tmpfs mount's "tmpfs" source
			// was read as a path.
			if reason := anyPath.denyBindMountReason(req.Mounts); reason != "" {
				t.Fatalf("fixture %s newly refused by the bind-source gate: %q", entry.Name(), reason)
			}
		})
	}
	if seen == 0 {
		t.Fatal("no fixtures replayed")
	}
}

// TestLibpodContainerCreateRootfsGate holds rootfs to allowed_bind_mounts: a
// create with rootfs set is refused with no allowlist entry and allowed with a
// covering one, while a relative or malformed rootfs fails closed.
func TestLibpodContainerCreateRootfsGate(t *testing.T) {
	deny := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true})
	if reason := inspectLibpod(t, deny, []byte(`{"systemd":"false","rootfs":"/"}`)); reason == "" {
		t.Fatal("want deny: rootfs / with no allowlisted bind mount")
	}

	allow := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true, AllowedBindMounts: []string{"/srv/roots/app"}})
	if reason := inspectLibpod(t, allow, []byte(`{"systemd":"false","rootfs":"/srv/roots/app"}`)); reason != "" {
		t.Fatalf("want allow: rootfs with an exact grant, got %q", reason)
	}
	if reason := inspectLibpod(t, allow, []byte(`{"systemd":"false","rootfs":"/etc"}`)); reason == "" {
		t.Fatal("want deny: rootfs without an exact grant")
	}
	if reason := inspectLibpod(t, allow, []byte(`{"systemd":"false","rootfs":"roots/app"}`)); reason == "" {
		t.Fatal("want deny: a relative rootfs never normalizes to an allowlisted absolute path")
	}
	if reason := inspectLibpod(t, allow, []byte(`{"systemd":"false","rootfs":{"path":"/"}}`)); reason != "libpod container create denied: malformed JSON request body" {
		t.Fatalf("want malformed-body deny for a non-string rootfs, got %q", reason)
	}
	if reason := inspectLibpod(t, deny, []byte(`{"systemd":"false","image":"alpine"}`)); reason != "" {
		t.Fatalf("want allow: an image create carries no rootfs, got %q", reason)
	}
}

// TestLibpodContainerCreateOverlayVolumeGate holds every overlay_volumes source
// to allowed_bind_mounts.
func TestLibpodContainerCreateOverlayVolumeGate(t *testing.T) {
	allow := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true, AllowedBindMounts: []string{"/srv/roots/d"}})
	if reason := inspectLibpod(t, allow, []byte(`{"systemd":"false","image":"a","overlay_volumes":[{"source":"/srv/roots/d","destination":"/d"}]}`)); reason != "" {
		t.Fatalf("want allow: overlay source with an exact grant, got %q", reason)
	}
	if reason := inspectLibpod(t, allow, []byte(`{"systemd":"false","image":"a","overlay_volumes":[{"source":"/srv/roots/d","destination":"/d"},{"source":"/etc","destination":"/e"}]}`)); reason == "" {
		t.Fatal("want deny: one overlay source off the allowlist")
	}
	if reason := inspectLibpod(t, allow, []byte(`{"systemd":"false","image":"a","overlay_volumes":[{"destination":"/d"}]}`)); reason == "" {
		t.Fatal("want deny: overlay volume with an empty source fails closed")
	}
}

// TestLibpodContainerCreateInitPathGate holds init_path to allowed_bind_mounts,
// and TestLibpodContainerCreateConmonPidFileGate refuses conmon_pid_file.
func TestLibpodContainerCreateInitPathGate(t *testing.T) {
	deny := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true})
	if reason := inspectLibpod(t, deny, []byte(`{"systemd":"false","image":"a","init":true,"init_path":"/opt/catatonit"}`)); reason == "" {
		t.Fatal("want deny: init_path with no allowlisted bind mount")
	}
	allow := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true, AllowedBindMounts: []string{"/opt/catatonit"}})
	if reason := inspectLibpod(t, allow, []byte(`{"systemd":"false","image":"a","init":true,"init_path":"/opt/catatonit"}`)); reason != "" {
		t.Fatalf("want allow: init_path with an exact grant, got %q", reason)
	}
}

func TestLibpodContainerCreateConmonPidFileGate(t *testing.T) {
	deny := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true})
	if reason := inspectLibpod(t, deny, []byte(`{"systemd":"false","image":"a","conmon_pid_file":"/run/x.pid"}`)); reason != "libpod container create denied: setting conmon_pid_file is not allowed" {
		t.Fatalf("want conmon_pid_file refusal, got %q", reason)
	}
	// The read-path allowlist doesn't open the host write path.
	allow := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true, AllowedBindMounts: []string{"/"}})
	if reason := inspectLibpod(t, allow, []byte(`{"systemd":"false","image":"a","conmon_pid_file":"/run/x.pid"}`)); reason == "" {
		t.Fatal("want deny: conmon_pid_file stays refused even with / allowlisted")
	}
	if reason := inspectLibpod(t, deny, []byte(`{"systemd":"false","image":"a"}`)); reason != "" {
		t.Fatalf("want allow: no conmon_pid_file set, got %q", reason)
	}
}

// TestLibpodContainerCreateLogPathGate pins the two log destinations a native
// create can put on the daemon host, both behind allow_log_path:
// log_configuration.path, and a healthLogDestination that isn't one of the two
// names Podman keeps in the container's own state.
func TestLibpodContainerCreateLogPathGate(t *testing.T) {
	const (
		pathDenied   = "libpod container create denied: setting log_configuration.path is not allowed (set allow_log_path: true)"
		healthDenied = `libpod container create denied: setting healthLogDestination to a host directory is not allowed (set allow_log_path: true, or use "local" or "events_logger")`
		malformed    = "libpod container create denied: malformed JSON request body"
	)

	// What podman-remote 6.1.3 sends for each flag; see testdata/libpod/README.md.
	// The captured bodies carry systemd "true", so the option is paired with
	// AllowSystemdMode to see the log gate's own answer.
	captured := []struct {
		fixture    string
		wantReason string
	}{
		{"log_path.json", pathDenied},
		{"health_log_destination.json", healthDenied},
		{"log_driver_options.json", ""},
		{"basic_create.json", ""},
	}
	for _, tt := range captured {
		t.Run(tt.fixture, func(t *testing.T) {
			body := loadLibpodFixture(t, tt.fixture)
			gateOff := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true})
			if reason := inspectLibpod(t, gateOff, body); reason != tt.wantReason {
				t.Fatalf("with allow_log_path off inspect() reason = %q, want %q", reason, tt.wantReason)
			}
			gateOn := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true, AllowLogPath: true})
			if reason := inspectLibpod(t, gateOn, body); reason != "" {
				t.Fatalf("with allow_log_path on inspect() reason = %q, want it allowed", reason)
			}
		})
	}

	create := func(fields string) []byte {
		return []byte(`{"systemd":"false","image":"alpine"` + fields + `}`)
	}
	off := LibpodContainerCreateOptions{}
	on := LibpodContainerCreateOptions{AllowLogPath: true}

	tests := []struct {
		name       string
		opts       LibpodContainerCreateOptions
		body       []byte
		wantReason string
	}{
		{name: "log path under k8s-file is denied", opts: off, body: create(`,"log_configuration":{"driver":"k8s-file","path":"/host/x.log"}`), wantReason: pathDenied},
		{name: "log path with no driver is denied", opts: off, body: create(`,"log_configuration":{"path":"/host/x.log"}`), wantReason: pathDenied},
		{name: "log path under journald is denied", opts: off, body: create(`,"log_configuration":{"driver":"journald","path":"/host/logs"}`), wantReason: pathDenied},
		{name: "log path under none is denied", opts: off, body: create(`,"log_configuration":{"driver":"none","path":"/host/logs"}`), wantReason: pathDenied},
		{name: "relative log path is denied", opts: off, body: create(`,"log_configuration":{"path":"x.log"}`), wantReason: pathDenied},
		{name: "log path under capitalized keys is denied", opts: off, body: create(`,"LOG_CONFIGURATION":{"Path":"/host/x.log"}`), wantReason: pathDenied},
		{
			name:       "log path under an allowlisted bind directory is denied",
			opts:       LibpodContainerCreateOptions{AllowedBindMounts: []string{"/"}},
			body:       create(`,"log_configuration":{"path":"/host/x.log"}`),
			wantReason: pathDenied,
		},
		{name: "log path is allowed with AllowLogPath", opts: on, body: create(`,"log_configuration":{"driver":"k8s-file","path":"/host/x.log"}`)},

		{name: "no log_configuration is allowed", opts: off, body: create(``)},
		{name: "null log_configuration is allowed", opts: off, body: create(`,"log_configuration":null`)},
		{name: "empty log_configuration is allowed", opts: off, body: create(`,"log_configuration":{}`)},
		{name: "empty log path is allowed", opts: off, body: create(`,"log_configuration":{"path":""}`)},
		{name: "driver and size are allowed", opts: off, body: create(`,"log_configuration":{"driver":"k8s-file","size":10485760}`)},
		{name: "journald tag and labels are allowed", opts: off, body: create(`,"log_configuration":{"driver":"journald","options":{"tag":"web"},"labels":{"team":"core"}}`)},
		// MakeContainer reads only "tag" out of options, so a path there
		// isn't one.
		{name: "options entry named path is allowed", opts: off, body: create(`,"log_configuration":{"driver":"k8s-file","options":{"path":"/host/x.log","PATH":"/host/y.log"}}`)},

		{name: "health log directory is denied", opts: off, body: create(`,"healthLogDestination":"/host/logs"`), wantReason: healthDenied},
		{name: "relative health log directory is denied", opts: off, body: create(`,"healthLogDestination":"logs"`), wantReason: healthDenied},
		{name: "health log directory under a lowercase key is denied", opts: off, body: create(`,"healthlogdestination":"/host/logs"`), wantReason: healthDenied},
		// Podman compares the two names exactly, so each of these is a
		// directory under the daemon's working directory.
		{name: "local in capitals is denied", opts: off, body: create(`,"healthLogDestination":"LOCAL"`), wantReason: healthDenied},
		{name: "local with a trailing space is denied", opts: off, body: create(`,"healthLogDestination":"local "`), wantReason: healthDenied},
		{name: "events_logger in capitals is denied", opts: off, body: create(`,"healthLogDestination":"Events_Logger"`), wantReason: healthDenied},
		{
			name:       "health log directory under an allowlisted bind directory is denied",
			opts:       LibpodContainerCreateOptions{AllowedBindMounts: []string{"/"}},
			body:       create(`,"healthLogDestination":"/host/logs"`),
			wantReason: healthDenied,
		},
		{name: "health log directory is allowed with AllowLogPath", opts: on, body: create(`,"healthLogDestination":"/host/logs"`)},
		{name: "health log local is allowed", opts: off, body: create(`,"healthLogDestination":"local"`)},
		{name: "health log events_logger is allowed", opts: off, body: create(`,"healthLogDestination":"events_logger"`)},
		// Podman refuses an empty destination itself: it isn't a directory.
		{name: "empty health log destination is allowed", opts: off, body: create(`,"healthLogDestination":""`)},
		{name: "null health log destination is allowed", opts: off, body: create(`,"healthLogDestination":null`)},

		// The log path answers first when a body sets both.
		{name: "log path and health log directory name the log path", opts: off, body: create(`,"log_configuration":{"path":"/host/x.log"},"healthLogDestination":"/host/logs"`), wantReason: pathDenied},

		{name: "log_configuration of the wrong type is malformed", opts: on, body: create(`,"log_configuration":"k8s-file"`), wantReason: malformed},
		{name: "log path of the wrong type is malformed", opts: on, body: create(`,"log_configuration":{"path":["/host/x.log"]}`), wantReason: malformed},
		{name: "health log destination of the wrong type is malformed", opts: on, body: create(`,"healthLogDestination":{"path":"/host/logs"}`), wantReason: malformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if reason := inspectLibpod(t, newLibpodContainerCreatePolicy(tt.opts), tt.body); reason != tt.wantReason {
				t.Fatalf("inspect() reason = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

// TestLibpodContainerCreateOverlayAndBindSourceGates covers the host paths a
// native create reaches without naming them in a source field the allowlist
// already read: the overlay upper and work directory in an overlay_volumes or
// volumes entry's options, a comma or backslash in a path bound for an overlay
// option string, and a bind source Podman resolves against its own working
// directory.
func TestLibpodContainerCreateOverlayAndBindSourceGates(t *testing.T) {
	srv := []string{"/srv/roots/d", "/srv/roots/e", "/srv/roots/a:b", "/srv/roots/upper", "/srv/roots/work", "/srv/roots/app", "/srv/roots/app,v2"}
	root := []string{"/", "/srv/roots/d", "/srv/roots/upper"}
	tests := []struct {
		name       string
		allowed    []string
		fields     string
		wantReason string
	}{
		// overlay_volumes options.
		{
			name:    "overlay volume with the overlay flag alone",
			allowed: srv,
			fields:  `"overlay_volumes":[{"source":"/srv/roots/d","destination":"/d","options":["O"]}]`,
		},
		{
			name:    "overlay volume with chown",
			allowed: srv,
			fields:  `"overlay_volumes":[{"source":"/srv/roots/d","destination":"/d","options":["O","U"]}]`,
		},
		{
			name:    "overlay volume with null options",
			allowed: srv,
			fields:  `"overlay_volumes":[{"source":"/srv/roots/d","destination":"/d","options":null}]`,
		},
		{
			name:    "overlay volume with allowlisted upper and work directories",
			allowed: srv,
			fields:  `"overlay_volumes":[{"source":"/srv/roots/d","destination":"/d","options":["O","upperdir=/srv/roots/upper","workdir=/srv/roots/work"]}]`,
		},
		{
			name:       "overlay volume with its upper directory in /etc",
			allowed:    srv,
			fields:     `"overlay_volumes":[{"source":"/srv/roots/d","destination":"/d","options":["O","upperdir=/etc","workdir=/mnt"]}]`,
			wantReason: `libpod container create denied: overlay option "upperdir=/etc" is not allowlisted (add its directory to allowed_bind_mounts)`,
		},
		{
			name:       "overlay volume with only its work directory off the allowlist",
			allowed:    srv,
			fields:     `"overlay_volumes":[{"source":"/srv/roots/d","destination":"/d","options":["upperdir=/srv/roots/upper","workdir=/mnt"]}]`,
			wantReason: `libpod container create denied: overlay option "workdir=/mnt" is not allowlisted (add its directory to allowed_bind_mounts)`,
		},
		{
			name:       "overlay volume with a suffixed upperdir key",
			allowed:    srv,
			fields:     `"overlay_volumes":[{"source":"/srv/roots/d","destination":"/d","options":["upperdirX=/etc","workdirX=/mnt"]}]`,
			wantReason: `libpod container create denied: overlay option "upperdirX=/etc" is not allowlisted (add its directory to allowed_bind_mounts)`,
		},
		{
			name:       "overlay volume with a relative upper directory",
			allowed:    root,
			fields:     `"overlay_volumes":[{"source":"/srv/roots/d","destination":"/d","options":["upperdir=../../../../etc","workdir=../../../../mnt"]}]`,
			wantReason: `libpod container create denied: overlay option "upperdir=../../../../etc" does not name an absolute path`,
		},
		{
			name:       "overlay volume with an empty upper directory",
			allowed:    root,
			fields:     `"overlay_volumes":[{"source":"/srv/roots/d","destination":"/d","options":["upperdir=","workdir=/srv/roots/work"]}]`,
			wantReason: `libpod container create denied: overlay option "upperdir=" does not name an absolute path`,
		},
		{
			name:       "overlay volume whose upper directory carries a comma",
			allowed:    srv,
			fields:     `"overlay_volumes":[{"source":"/srv/roots/d","destination":"/d","options":["upperdir=/srv/roots/upper,lowerdir=/etc","workdir=/srv/roots/work"]}]`,
			wantReason: `libpod container create denied: overlay option "upperdir=/srv/roots/upper,lowerdir=/etc" contains a comma or backslash`,
		},
		{
			name:       "overlay volume whose upper directory carries a backslash",
			allowed:    srv,
			fields:     `"overlay_volumes":[{"source":"/srv/roots/d","destination":"/d","options":["upperdir=/srv/roots/..\\/etc","workdir=/srv/roots/work"]}]`,
			wantReason: `libpod container create denied: overlay option "upperdir=/srv/roots/..\\/etc" contains a comma or backslash`,
		},
		{
			// encoding/json matches the key in any case, the way Podman's
			// decoder does.
			name:       "overlay volume options under an upper-case key",
			allowed:    srv,
			fields:     `"overlay_volumes":[{"source":"/srv/roots/d","destination":"/d","Options":["upperdir=/etc","workdir=/mnt"]}]`,
			wantReason: `libpod container create denied: overlay option "upperdir=/etc" is not allowlisted (add its directory to allowed_bind_mounts)`,
		},
		{
			name:       "second overlay volume carries the off-allowlist directory",
			allowed:    srv,
			fields:     `"overlay_volumes":[{"source":"/srv/roots/d","destination":"/d","options":["O"]},{"source":"/srv/roots/e","destination":"/e","options":["upperdir=/etc","workdir=/mnt"]}]`,
			wantReason: `libpod container create denied: overlay option "upperdir=/etc" is not allowlisted (add its directory to allowed_bind_mounts)`,
		},

		// overlay_volumes source and rootfs as an overlay lowerdir.
		{
			name:       "overlay volume whose source carries a comma",
			allowed:    srv,
			fields:     `"overlay_volumes":[{"source":"/srv/roots/d,lowerdir=/etc","destination":"/d"}]`,
			wantReason: `libpod container create denied: overlay volume source "/srv/roots/d,lowerdir=/etc" contains a comma or backslash`,
		},
		{
			// The comma has to be looked for in the path as sent. This one
			// cleans to /srv/roots/d, and Podman writes it uncleaned.
			name:       "overlay volume whose source hides its comma behind a dot-dot",
			allowed:    srv,
			fields:     `"overlay_volumes":[{"source":"/srv/roots/a,lowerdir=/etc/../../d","destination":"/d"}]`,
			wantReason: `libpod container create denied: overlay volume source "/srv/roots/a,lowerdir=/etc/../../d" contains a comma or backslash`,
		},
		{
			name:       "overlay volume whose source carries a backslash",
			allowed:    srv,
			fields:     `"overlay_volumes":[{"source":"/srv/roots/d\\:/etc","destination":"/d"}]`,
			wantReason: `libpod container create denied: overlay volume source "/srv/roots/d\\:/etc" contains a comma or backslash`,
		},
		{
			name:       "overlay volume whose source carries a comma with / allowlisted",
			allowed:    root,
			fields:     `"overlay_volumes":[{"source":"/srv/roots/d,lowerdir=/etc","destination":"/d"}]`,
			wantReason: `libpod container create denied: overlay volume source "/srv/roots/d,lowerdir=/etc" contains a comma or backslash`,
		},
		{
			name:    "overlay volume whose source carries a colon",
			allowed: srv,
			fields:  `"overlay_volumes":[{"source":"/srv/roots/a:b","destination":"/d"}]`,
		},
		{
			name:       "overlay rootfs carrying a comma",
			allowed:    srv,
			fields:     `"rootfs":"/srv/roots/app,lowerdir=/etc","rootfs_overlay":true`,
			wantReason: `libpod container create denied: rootfs path "/srv/roots/app,lowerdir=/etc" contains a comma or backslash, which rootfs_overlay can't mount safely`,
		},
		{
			name:       "overlay rootfs carrying a backslash",
			allowed:    srv,
			fields:     `"rootfs":"/srv/roots/app\\:/etc","rootfs_overlay":true`,
			wantReason: `libpod container create denied: rootfs path "/srv/roots/app\\:/etc" contains a comma or backslash, which rootfs_overlay can't mount safely`,
		},
		{
			name:       "overlay rootfs carrying a comma under an upper-case key",
			allowed:    srv,
			fields:     `"rootfs":"/srv/roots/app,lowerdir=/etc","Rootfs_Overlay":true`,
			wantReason: `libpod container create denied: rootfs path "/srv/roots/app,lowerdir=/etc" contains a comma or backslash, which rootfs_overlay can't mount safely`,
		},
		{
			// Without the overlay the path is only ever a path, and a comma is
			// a legal character in a directory name.
			name:    "plain rootfs carrying a comma",
			allowed: srv,
			fields:  `"rootfs":"/srv/roots/app,v2"`,
		},
		{
			name:    "plain rootfs carrying a comma with rootfs_overlay false",
			allowed: srv,
			fields:  `"rootfs":"/srv/roots/app,v2","rootfs_overlay":false`,
		},
		{
			name:    "overlay rootfs with an ordinary path",
			allowed: srv,
			fields:  `"rootfs":"/srv/roots/app","rootfs_overlay":true`,
		},
		{
			name:       "rootfs_overlay that is not a boolean",
			allowed:    srv,
			fields:     `"rootfs":"/srv/roots/app","rootfs_overlay":"true"`,
			wantReason: "libpod container create denied: malformed JSON request body",
		},

		// volumes options.
		{
			name:   "named volume with null options",
			fields: `"image":"a","volumes":[{"Name":"v","Dest":"/d","Options":null}]`,
		},
		{
			name:   "named volume with ordinary options",
			fields: `"image":"a","volumes":[{"Name":"v","Dest":"/d","Options":["ro","z","U","nocopy","nodev","noexec","nosuid","rprivate"]}]`,
		},
		{
			name:   "named volume with a subpath and an idmap",
			fields: `"image":"a","volumes":[{"Name":"v","Dest":"/d","Options":["idmap","subpath=cache"],"SubPath":"cache"}]`,
		},
		{
			name:   "named volume overlay",
			fields: `"image":"a","volumes":[{"Name":"v","Dest":"/d","Options":["O"]}]`,
		},
		{
			name:    "named volume overlay with allowlisted upper and work directories",
			allowed: srv,
			fields:  `"image":"a","volumes":[{"Name":"v","Dest":"/d","Options":["O","upperdir=/srv/roots/upper","workdir=/srv/roots/work"]}]`,
		},
		{
			name:       "named volume overlay with its upper directory in /etc",
			allowed:    srv,
			fields:     `"image":"a","volumes":[{"Name":"v","Dest":"/d","Options":["O","upperdir=/etc","workdir=/mnt"]}]`,
			wantReason: `libpod container create denied: overlay option "upperdir=/etc" is not allowlisted (add its directory to allowed_bind_mounts)`,
		},
		{
			name:       "named volume overlay with nothing allowlisted",
			fields:     `"image":"a","volumes":[{"Name":"v","Dest":"/d","Options":["O","upperdir=/srv/roots/upper","workdir=/srv/roots/work"]}]`,
			wantReason: `libpod container create denied: overlay option "upperdir=/srv/roots/upper" is not allowlisted (add its directory to allowed_bind_mounts)`,
		},
		{
			// Checked without the overlay flag too. Podman refuses the option
			// there, so nothing that works is lost.
			name:       "named volume with an upper directory and no overlay flag",
			allowed:    srv,
			fields:     `"image":"a","volumes":[{"Name":"v","Dest":"/d","Options":["upperdir=/etc","workdir=/mnt"]}]`,
			wantReason: `libpod container create denied: overlay option "upperdir=/etc" is not allowlisted (add its directory to allowed_bind_mounts)`,
		},
		{
			name:       "named volume options under a lower-case key",
			allowed:    srv,
			fields:     `"image":"a","volumes":[{"name":"v","dest":"/d","options":["O","upperdir=/etc","workdir=/mnt"]}]`,
			wantReason: `libpod container create denied: overlay option "upperdir=/etc" is not allowlisted (add its directory to allowed_bind_mounts)`,
		},
		{
			name:       "named volume overlay with a relative work directory",
			allowed:    root,
			fields:     `"image":"a","volumes":[{"Name":"v","Dest":"/d","Options":["O","upperdir=/srv/roots/upper","workdir=../w"]}]`,
			wantReason: `libpod container create denied: overlay option "workdir=../w" does not name an absolute path`,
		},

		// mounts[] bind sources.
		{
			name:    "bind mount from an allowlisted source",
			allowed: srv,
			fields:  `"image":"a","mounts":[{"type":"bind","source":"/srv/roots/d","destination":"/d","options":["ro"]}]`,
		},
		{
			name:       "bind mount from a relative source with nothing allowlisted",
			fields:     `"image":"a","mounts":[{"type":"bind","source":"../../../../etc","destination":"/h"}]`,
			wantReason: `libpod container create denied: bind mount source "../../../../etc" is not an absolute path`,
		},
		{
			name:       "bind mount from a relative source under an allowlisted name",
			allowed:    srv,
			fields:     `"image":"a","mounts":[{"type":"bind","source":"srv/roots/d","destination":"/h"}]`,
			wantReason: `libpod container create denied: bind mount source "srv/roots/d" is not an absolute path`,
		},
		{
			name:       "bind mount from the daemon's working directory",
			allowed:    srv,
			fields:     `"image":"a","mounts":[{"type":"bind","source":".","destination":"/h"}]`,
			wantReason: `libpod container create denied: bind mount source "." is not an absolute path`,
		},
		{
			name:       "bind mount with an empty source",
			allowed:    srv,
			fields:     `"image":"a","mounts":[{"type":"bind","source":"","destination":"/h"}]`,
			wantReason: `libpod container create denied: bind mount source "" is not an absolute path`,
		},
		{
			name:       "bind mount with no source",
			allowed:    srv,
			fields:     `"image":"a","mounts":[{"type":"bind","destination":"/h"}]`,
			wantReason: `libpod container create denied: bind mount source "" is not an absolute path`,
		},
		{
			// A relative path is some path under /, but which one depends on
			// where the daemon is standing, so it's refused here too, the way a
			// relative rootfs is.
			name:       "bind mount from a relative source with / allowlisted",
			allowed:    root,
			fields:     `"image":"a","mounts":[{"type":"bind","source":"../etc","destination":"/h"}]`,
			wantReason: `libpod container create denied: bind mount source "../etc" is not an absolute path`,
		},
		{
			name:       "bind mount from a relative source under another letter case of the type",
			allowed:    srv,
			fields:     `"image":"a","mounts":[{"type":"Bind","source":"etc","destination":"/h"}]`,
			wantReason: `libpod container create denied: bind mount source "etc" is not an absolute path`,
		},
		{
			name:       "relative bind mount after an allowlisted one",
			allowed:    srv,
			fields:     `"image":"a","mounts":[{"type":"bind","source":"/srv/roots/d","destination":"/d"},{"type":"bind","source":"etc","destination":"/h"}]`,
			wantReason: `libpod container create denied: bind mount source "etc" is not an absolute path`,
		},
		// Only a bind mount's source is a host path Podman resolves. The
		// others name a filesystem, and their source isn't a path at all.
		{
			name:   "tmpfs mount with its usual source",
			fields: `"image":"a","mounts":[{"type":"tmpfs","source":"tmpfs","destination":"/tmp/x","options":["noexec","nosuid","nodev"]}]`,
		},
		{
			name:   "tmpfs mount with no source",
			fields: `"image":"a","mounts":[{"type":"tmpfs","destination":"/tmp/x","options":["size=64m","noexec","nosuid","nodev"]}]`,
		},
		{
			name:   "ramfs mount",
			fields: `"image":"a","mounts":[{"type":"ramfs","source":"ramfs","destination":"/tmp/x"}]`,
		},
		{
			name:   "devpts mount",
			fields: `"image":"a","mounts":[{"type":"devpts","source":"devpts","destination":"/dev/pts"}]`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowedBindMounts: tt.allowed, AllowMountSourceMutation: true})
			reason := inspectLibpod(t, policy, []byte(`{"systemd":"false",`+tt.fields+`}`))
			if reason != tt.wantReason {
				t.Fatalf("inspect() reason = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

// --- Fuzz ---

// FuzzLibpodContainerCreate fuzzes the full inspect() entrypoint, seeded from
// the golden fixtures plus a handful of malformed/oversized/adversarial
// bodies. Mirrors FuzzContainerCreate's structure (fuzz_parsers_test.go);
// asserts only that inspect never panics.
func FuzzLibpodContainerCreate(f *testing.F) {
	for _, name := range []string{
		"basic_create.json",
		"privileged.json",
		"host_network.json",
		"host_pid.json",
		"host_ipc.json",
		"host_userns.json",
		"namespace_share_container_ref.json",
		"mounts_bind_tmpfs.json",
		"volumes_named.json",
		"devices.json",
		"capabilities.json",
		"security_opts_seccomp_apparmor_selinux.json",
		"resource_limits.json",
		"resource_limits_cpu_shares.json",
		"systemd_mode.json",
		"idmappings.json",
		"labels.json",
		"sysctls.json",
		"read_only_filesystem.json",
		"user.json",
	} {
		data, err := os.ReadFile(filepath.Join("testdata", "libpod", name))
		if err != nil {
			f.Fatalf("read fixture %s: %v", name, err)
		}
		f.Add(data)
	}
	// A network entry that isn't an object, with a duplicate key on either side.
	f.Add([]byte(`{"Networks":{"sandbox":[],"sandbox":{}}}`))
	f.Add([]byte(`{"Networks":{"sandbox":{},"sandbox":[]}}`))
	f.Add([]byte(`{"Networks":{"sandbox":5,"sandbox":{}}}`))
	f.Add([]byte(`{"Networks":{"sandbox":{},"sandbox":5}}`))
	f.Add([]byte(`{"Networks":{"sandbox":"x","sandbox":{}}}`))
	f.Add([]byte(`{"Networks":{"sandbox":{},"sandbox":"x"}}`))
	f.Add([]byte(`{"Networks":{"sandbox":true,"sandbox":{}}}`))
	f.Add([]byte(`{"Networks":{"sandbox":{},"sandbox":true}}`))
	f.Add([]byte(`{"image":`))
	f.Add([]byte(`{"image":"a","Image":"b"}`))
	f.Add(bytes.Repeat([]byte("a"), maxContainerCreateBodyBytes+1))
	f.Add([]byte(``))
	f.Add([]byte(`{"netns":{"nsmode":"container","value":""}}`))
	f.Add([]byte(`{"pod":"p","devices":[],"host_device_list":[{"path":"/dev/sda"}],"devices_from":["x"]}`))
	f.Add([]byte(`{"resource_limits":{"devices":[{"allow":true,"type":"a","major":-1,"access":"rwm"}]}}`))
	f.Add([]byte(`{"unified":{"memory.max":"max"},"env_host":true,"r_limits":[{"type":"RLIMIT_NOFILE","soft":1,"hard":2}],"pod":"p","dependencyContainers":["c"]}`))
	f.Add([]byte(`{"pod":"p","netns":{"nsmode":"container","value":"c"}}`))
	f.Add([]byte(`{"Unified":null,"ENV_HOST":false}`))
	f.Add([]byte(`{"unified":{"a":1}}`))
	f.Add([]byte(`{"cgroups_mode":"disabled","resource_limits":{"memory":{"limit":1048576}}}`))
	f.Add([]byte(`{"cgroups_mode":" No-Conmon ","resource_limits":{"pids":{"limit":10}}}`))
	f.Add([]byte(`{"CGROUPS_MODE":"split","cgroups_mode":"disabled"}`))
	f.Add([]byte(`{"cgroups_mode":7}`))
	f.Add([]byte(`{"seccomp_policy":"image"}`))
	f.Add([]byte(`{"seccomp_policy":" IMAGE ","seccomp_profile_path":"/etc/seccomp/app.json"}`))
	f.Add([]byte(`{"SECCOMP_POLICY":"default","seccomp_policy":"image"}`))
	f.Add([]byte(`{"seccomp_policy":null,"cgroups_mode":null}`))
	f.Add([]byte(`{"secrets":[{"Source":"db-password","Target":"/run/secrets/db","UID":0,"GID":0,"Mode":384}]}`))
	f.Add([]byte(`{"secrets":[{"source":"db-*"},null,{"Source":3},"x",{}]}`))
	f.Add([]byte(`{"secrets":"db","SECRETS":null}`))
	f.Add([]byte(`{"secrets":[{"Source":"db","Source":null}]}`))
	f.Add([]byte(`{"secret_env":{"DB_PASSWORD":"db-password","TOKEN":null,"N":7}}`))
	f.Add([]byte(`{"secret_env":["db"],"secrets":{"Source":"db"}}`))
	f.Add([]byte(`{"secrets":[{"Source":"cafe01"}],"secret_env":{"A":"deadbeef"}}`))

	limitPolicy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{
		RequireMemoryLimit:     true,
		RequirePidsLimit:       true,
		DenyUnconfinedSeccomp:  true,
		AllowedSeccompProfiles: []string{"default"},
		AllowedSecrets:         []string{"db-*", "api-key", "cafe01"},
	})
	policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{
		AllowedBindMounts: []string{"/tmp"},
	})

	f.Add([]byte(`{"name":"web","hostname":"web","networks":{"n":{"Aliases":["db"]}}}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		body = truncateParserFuzzBytes(body, maxContainerCreateBodyBytes+1024)
		fuzzContainerNames(t, libpodCreateNames, body, fuzzLibpodCreateNamePaths...)
		req := httptest.NewRequest(http.MethodPost, "/libpod/containers/create", bytes.NewReader(body))
		_, _ = policy.inspect(nil, req, "/libpod/containers/create")
		if req.Body != nil {
			_ = req.Body.Close()
		}
		req = httptest.NewRequest(http.MethodPost, "/libpod/containers/create", bytes.NewReader(body))
		_, _ = limitPolicy.inspect(nil, req, "/libpod/containers/create")
		if req.Body != nil {
			_ = req.Body.Close()
		}
	})
}

func TestLibpodCgroupsModeAndSeccompPolicyBodies(t *testing.T) {
	limits := `"resource_limits":{"memory":{"limit":1048576},"pids":{"limit":10}}`
	limited := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{RequireMemoryLimit: true, RequirePidsLimit: true})
	seccomp := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowedSeccompProfiles: []string{"default"}})
	unconfined := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{DenyUnconfinedSeccomp: true})
	open := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{})
	const cgroupsDeny = `libpod container create denied: cgroups_mode "disabled" does not enforce resource limits, so it is not allowed while a resource limit is required (use "enabled" or "split")`
	const seccompDeny = `libpod container create denied: seccomp_policy "image" takes the seccomp profile from an image label, which the seccomp profile restrictions cannot check (use "default")`
	for _, tt := range []struct {
		name   string
		policy libpodContainerCreatePolicy
		body   string
		want   string
	}{
		{"disabled under a limit requirement", limited, `{"image":"a","systemd":"false","cgroups_mode":"disabled",` + limits + `}`, cgroupsDeny},
		{"upper case key and value", limited, `{"image":"a","systemd":"false","CGROUPS_MODE":" Disabled ",` + limits + `}`, `libpod container create denied: cgroups_mode "Disabled" does not enforce resource limits, so it is not allowed while a resource limit is required (use "enabled" or "split")`},
		{"no-conmon under a limit requirement stays allowed", limited, `{"image":"a","systemd":"false","cgroups_mode":"no-conmon",` + limits + `}`, ""},
		{"enabled", limited, `{"image":"a","systemd":"false","cgroups_mode":"enabled",` + limits + `}`, ""},
		{"split", limited, `{"image":"a","systemd":"false","cgroups_mode":"split",` + limits + `}`, ""},
		{"disabled without a requirement", open, `{"image":"a","systemd":"false","cgroups_mode":"disabled"}`, ""},
		{"image under an allowlist", seccomp, `{"image":"a","systemd":"false","seccomp_policy":"image"}`, seccompDeny},
		{"image under deny_unconfined_seccomp", unconfined, `{"image":"a","systemd":"false","Seccomp_Policy":" IMAGE "}`, seccompDeny},
		{"default under an allowlist", seccomp, `{"image":"a","systemd":"false","seccomp_policy":"default"}`, ""},
		{"empty under an allowlist", seccomp, `{"image":"a","systemd":"false","seccomp_policy":""}`, ""},
		{"image without a restriction", open, `{"image":"a","systemd":"false","seccomp_policy":"image"}`, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := inspectLibpod(t, tt.policy, []byte(tt.body)); got != tt.want {
				t.Fatalf("reason = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLibpodImageMountDenialExplainsActivePolicy(t *testing.T) {
	for _, tt := range []struct {
		name   string
		images []string
		want   string
	}{
		{"unrestricted images", nil, `libpod container create denied: mount type "image" is not supported; use a constrained bind or overlay_volumes mount`},
		{"allowlisted images", []string{"docker.io/library/alpine:3"}, "libpod container create denied: image mounts are not supported with allowed_images"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowedImages: tt.images})
			body := []byte(`{"image":"docker.io/library/alpine:3","systemd":"false","mounts":[{"type":"image","source":"other","destination":"/image"}]}`)
			if got := inspectLibpod(t, policy, body); got != tt.want {
				t.Fatalf("denial=%q, want %q", got, tt.want)
			}
		})
	}
}

// TestLibpodContainerCreateInlineTmpfsVolumeOptions holds the volume-opt
// options of a volumes[] entry to the tmpfs rule POST /libpod/volumes/create
// applies, so an inline volume can't ask the local driver for exec, suid or
// dev when the standalone route would refuse it.
func TestLibpodContainerCreateInlineTmpfsVolumeOptions(t *testing.T) {
	for _, tc := range []struct {
		name    string
		options LibpodContainerCreateOptions
		volume  string
		denied  bool
	}{
		{"exec, suid and dev", LibpodContainerCreateOptions{}, `"volume-opt=type=tmpfs","volume-opt=device=tmpfs","volume-opt=o=exec,suid,dev"`, true},
		{"kernel defaults", LibpodContainerCreateOptions{}, `"volume-opt=type=tmpfs","volume-opt=device=tmpfs"`, true},
		{"restricted", LibpodContainerCreateOptions{}, `"volume-opt=type=tmpfs","volume-opt=device=tmpfs","volume-opt=o=noexec,nosuid,nodev"`, false},
		{"opted in", LibpodContainerCreateOptions{AllowTmpfsPrivilegedOptions: true}, `"volume-opt=type=tmpfs","volume-opt=o=exec"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.options.AllowSystemdMode = true
			policy := newLibpodContainerCreatePolicy(tc.options)
			body := `{"image":"alpine","volumes":[{"Name":"v","Dest":"/v","Options":[` + tc.volume + `]}]}`
			reason := inspectLibpod(t, policy, []byte(body))
			if (reason != "") != tc.denied {
				t.Fatalf("reason = %q, denied want %v", reason, tc.denied)
			}
			if tc.denied && !strings.Contains(reason, "tmpfs") {
				t.Fatalf("reason = %q, want a tmpfs denial", reason)
			}
		})
	}
}

// TestLibpodImageTrustEnforceRefusesSecondaryImageSources proves that the
// image volumes and image mounts of a native create, each a second image the
// verifier never sees, are refused under enforce, before the primary image is
// verified. warn mode and mode off make no such promise and pass.
func TestLibpodImageTrustEnforceRefusesSecondaryImageSources(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mode       imagetrust.Mode
		fields     string
		wantReason string
	}{
		{"image volume", imagetrust.ModeEnforce, `"image_volumes":[{"source":"registry.example.com/base:latest","destination":"/base"}]`, "libpod container create denied: image volumes are not covered by image trust verification"},
		{"image mount", imagetrust.ModeEnforce, `"mounts":[{"type":"image","source":"registry.example.com/base:latest","destination":"/base"}]`, `libpod container create denied: image mount source "registry.example.com/base:latest" is not covered by image trust verification`},
		{"image mount, other letter case", imagetrust.ModeEnforce, `"mounts":[{"type":"IMAGE","source":"registry.example.com/base:latest","destination":"/base"}]`, `libpod container create denied: image mount source "registry.example.com/base:latest" is not covered by image trust verification`},
		{"no secondary image", imagetrust.ModeEnforce, `"mounts":[{"type":"tmpfs","destination":"/t","options":["noexec","nosuid","nodev"]}]`, ""},
		{"warn mode", imagetrust.ModeWarn, `"image_volumes":[{"source":"registry.example.com/base:latest","destination":"/base"}]`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mv := &mockImageVerifier{}
			policy := libpodContainerCreatePolicy{
				allowSystemdMode:            true,
				allowTmpfsPrivilegedOptions: true,
				imageTrustVerifier:          mv,
				imageTrustRegistry:          allowAllRegistryPolicy(),
				imageFetcher:                oneCandidateFetcher(),
				imageTrustCfg:               imagetrust.Config{Mode: tc.mode},
			}
			body := `{"image":"registry.example.com/myapp:v1","systemd":"false",` + tc.fields + `}`
			reason := inspectLibpod(t, policy, []byte(body))
			if tc.wantReason != "" {
				if reason != tc.wantReason {
					t.Fatalf("reason = %q, want %q", reason, tc.wantReason)
				}
				if mv.lastCalled != "" {
					t.Fatalf("verifier called for %q before the secondary image was refused", mv.lastCalled)
				}
				return
			}
			if strings.Contains(reason, "not covered by image trust") {
				t.Fatalf("reason = %q, want no image-trust coverage denial", reason)
			}
		})
	}
}
