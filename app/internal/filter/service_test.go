package filter

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/imagetrust"
)

func TestServiceInspectDeniesBindMountSource(t *testing.T) {
	policy := newServicePolicy(ServiceOptions{
		AllowedBindMounts: []string{"/srv/services"},
	})

	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(`{
		"TaskTemplate": {
			"ContainerSpec": {
				"Image": "nginx:latest",
				"Mounts": [
					{"Type": "bind", "Source": "/etc", "Target": "/host-etc"}
				]
			}
		}
	}`))

	denyReason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if denyReason == "" || !strings.Contains(denyReason, `bind mount source "/etc" is noncanonical or not allowlisted`) {
		t.Fatalf("denyReason = %q, want bind mount denial", denyReason)
	}
}

func TestServiceInspectDeniesHostNetwork(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ name, path, body string }{
		{"top-level create", "/services/create", `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest"}},"Networks":[{"Target":"host"}]}`},
		{"nested create", "/services/create", `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest"},"Networks":[{"Target":"host"}]}}`},
		{"top-level update", "/services/id/update", `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest"}},"Networks":[{"Target":"host"}]}`},
		{"nested update", "/services/id/update", `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest"},"Networks":[{"Target":"host"}]}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			for _, allowed := range []bool{false, true} {
				policy := newServicePolicy(ServiceOptions{AllowHostNetwork: allowed, AllowedRegistries: []string{"docker.io"}})
				req := httptest.NewRequest(http.MethodPost, tt.path, strings.NewReader(tt.body))
				reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
				if err != nil {
					t.Fatal(err)
				}
				want := "service denied: host network is not allowed"
				if allowed {
					want = ""
				}
				if reason != want {
					t.Errorf("allow_host_network=%v: reason=%q, want %q", allowed, reason, want)
				}
			}
		})
	}
}

func TestServiceInspectDeniesRegistryNotAllowlisted(t *testing.T) {
	policy := newServicePolicy(ServiceOptions{
		AllowOfficial: false,
	})

	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(`{
		"TaskTemplate": {
			"ContainerSpec": {
				"Image": "ghcr.io/acme/private:1.0.0"
			}
		}
	}`))

	denyReason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if denyReason != `service denied: registry "ghcr.io" is not allowlisted` {
		t.Fatalf("denyReason = %q, want registry denial", denyReason)
	}
}

func TestServiceInspectUpdateUsesSamePolicy(t *testing.T) {
	policy := newServicePolicy(ServiceOptions{
		AllowOfficial: true,
	})

	req := httptest.NewRequest(http.MethodPost, "/v1.53/services/web/update?version=7", strings.NewReader(`{
		"TaskTemplate": {
			"ContainerSpec": {
				"Image": "nginx:latest"
			}
		}
	}`))

	denyReason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if denyReason != "" {
		t.Fatalf("denyReason = %q, want allow", denyReason)
	}
}

func TestServiceInspectNilRequestReturnsEmpty(t *testing.T) {
	policy := newServicePolicy(ServiceOptions{})
	reason, err := policy.inspect(nil, nil, "/services/create")
	if err != nil || reason != "" {
		t.Fatalf("inspect(nil) = (%q, %v), want empty", reason, err)
	}
}

func TestServiceInspectNilBodyReturnsEmpty(t *testing.T) {
	policy := newServicePolicy(ServiceOptions{})
	req := httptest.NewRequest(http.MethodPost, "/services/create", nil)
	req.Body = nil
	reason, err := policy.inspect(nil, req, "/services/create")
	if err != nil || reason != "" {
		t.Fatalf("inspect(nil body) = (%q, %v), want empty", reason, err)
	}
}

func TestServiceInspectEmptyBodyReturnsEmpty(t *testing.T) {
	policy := newServicePolicy(ServiceOptions{AllowOfficial: true})
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(""))
	reason, err := policy.inspect(nil, req, "/services/create")
	if err != nil || reason != "" {
		t.Fatalf("inspect(empty body) = (%q, %v), want empty", reason, err)
	}
}

func TestServiceInspectOversizedBodyDenied(t *testing.T) {
	policy := newServicePolicy(ServiceOptions{})
	payload := strings.Repeat("x", maxServiceBodyBytes+1)
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(payload))

	reason, err := policy.inspect(nil, req, "/services/create")
	if reason != "" {
		t.Fatalf("inspect() reason = %q, want empty", reason)
	}
	rejection, ok := requestRejectionFromError(err)
	if !ok {
		t.Fatalf("inspect() error = %v, want request rejection", err)
	}
	if rejection.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("rejection status = %d, want %d", rejection.status, http.StatusRequestEntityTooLarge)
	}
	if !strings.HasPrefix(rejection.reason, "service denied: request body exceeds") {
		t.Fatalf("rejection reason = %q, want oversize denial", rejection.reason)
	}
}

func TestNewServicePolicyDeduplicatesBindMounts(t *testing.T) {
	// Duplicate and invalid entries should be deduplicated/dropped.
	policy := newServicePolicy(ServiceOptions{
		AllowedBindMounts: []string{"/safe", "/safe/", "/safe/../safe", ""},
	})
	if len(policy.allowedBindMounts) != 1 || policy.allowedBindMounts[0] != "/safe" {
		t.Fatalf("allowedBindMounts = %v, want [/safe]", policy.allowedBindMounts)
	}
}

func TestServiceInspectIgnoresBodyCloseErrorAfterRead(t *testing.T) {
	policy := newServicePolicy(ServiceOptions{})
	req := httptest.NewRequest(http.MethodPost, "/services/create", nil)
	req.Body = &erroringReadCloser{Reader: strings.NewReader(`{"TaskTemplate":{}}`), closeErr: io.ErrClosedPipe}
	reason, err := policy.inspect(nil, req, "/services/create")
	if err != nil {
		t.Fatalf("inspect() error = %v, want nil", err)
	}
	if reason != "" {
		t.Fatalf("inspect() reason = %q, want empty", reason)
	}
}

func TestServiceInspectWrapsBodyReadError(t *testing.T) {
	sentinel := errors.New("read failed")
	policy := newServicePolicy(ServiceOptions{})
	req := httptest.NewRequest(http.MethodPost, "/services/create", nil)
	req.Body = &readErrorReadCloser{readErr: sentinel}

	reason, err := policy.inspect(nil, req, "/services/create")
	if reason != "" {
		t.Fatalf("inspect() reason = %q, want empty", reason)
	}
	if !errors.Is(err, sentinel) {
		t.Fatalf("inspect() error = %v, want wrapped %v", err, sentinel)
	}
	if !strings.Contains(err.Error(), "read body") {
		t.Fatalf("inspect() error = %q, want read body context", err)
	}
}

func TestServiceInspectMalformedJSONWithLogger(t *testing.T) {
	// Exercises the logger debug branch when JSON decode fails; must deny (fail-closed).
	policy := newServicePolicy(ServiceOptions{AllowOfficial: true})
	logs := &collectingHandler{}
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader("{bad json}"))
	reason, err := policy.inspect(slog.New(logs), req, "/services/create")
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	const wantReason = "service denied: request body could not be inspected"
	if reason != wantReason {
		t.Fatalf("reason = %q, want %q", reason, wantReason)
	}
	if len(logs.snapshot()) != 1 {
		t.Fatalf("log records = %d, want 1", len(logs.snapshot()))
	}
}

func TestServiceInspectNonBindMountIsSkipped(t *testing.T) {
	// Exercises lines 110-111: mount type is "volume" (not bind) → skipped.
	policy := newServicePolicy(ServiceOptions{AllowOfficial: true})
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(`{
		"TaskTemplate": {
			"ContainerSpec": {
				"Image": "nginx:latest",
				"Mounts": [
					{"Type": "volume", "Source": "myvolume", "Target": "/data"}
				]
			}
		}
	}`))
	reason, err := policy.inspect(nil, req, "/services/create")
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty (volume mount allowed)", reason)
	}
}

func TestServiceInspectDeniesImageMountUnderEnforce(t *testing.T) {
	// The swarm equivalent of the container-create image-mount gate: a
	// ContainerSpec.Mounts entry of Type "image" is invisible to the
	// Type=="bind" loop above, so under image_trust enforce mode it must be
	// denied outright rather than silently admitting an unverified image
	// filesystem alongside the verified ContainerSpec.Image.
	policy := newServicePolicy(ServiceOptions{AllowAllRegistries: true})
	policy.imageTrust = imageTrustFields{
		verifier: &mockImageVerifier{},
		fetcher:  oneCandidateFetcher(),
		cfg:      imagetrust.Config{Mode: imagetrust.ModeEnforce},
	}
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(`{
		"TaskTemplate": {
			"ContainerSpec": {
				"Image": "registry.example.com/app:v1",
				"Mounts": [
					{"Type": "image", "Source": "registry.example.com/base:latest"}
				]
			}
		}
	}`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	const want = `service denied: image mount source "registry.example.com/base:latest" is not covered by image trust verification`
	if reason != want {
		t.Fatalf("reason = %q, want %q", reason, want)
	}
}

func TestServiceInspectAllowsImageMountWhenImageTrustNotEnforcing(t *testing.T) {
	// Without image trust configured (mode off, the zero value), an
	// image-type mount continues to pass through exactly as it did before
	// this patch — this is not a new restriction outside the enforce path.
	policy := newServicePolicy(ServiceOptions{AllowAllRegistries: true})
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(`{
		"TaskTemplate": {
			"ContainerSpec": {
				"Image": "nginx:latest",
				"Mounts": [
					{"Type": "image", "Source": "registry.example.com/base:latest"}
				]
			}
		}
	}`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty (image trust not configured)", reason)
	}
}

func TestServicePolicyDenyImageMountReason(t *testing.T) {
	tests := []struct {
		name       string
		cfg        imagetrust.Config
		mounts     []serviceMount
		wantReason string
	}{
		{
			name:       "enforce mode denies image-type mount",
			cfg:        imagetrust.Config{Mode: imagetrust.ModeEnforce},
			mounts:     []serviceMount{{Type: "image", Source: "registry.example.com/base:latest"}},
			wantReason: `service denied: image mount source "registry.example.com/base:latest" is not covered by image trust verification`,
		},
		{
			name:       "enforce mode denies image-type mount case-insensitively",
			cfg:        imagetrust.Config{Mode: imagetrust.ModeEnforce},
			mounts:     []serviceMount{{Type: "IMAGE", Source: "registry.example.com/base:latest"}},
			wantReason: `service denied: image mount source "registry.example.com/base:latest" is not covered by image trust verification`,
		},
		{
			name:       "enforce mode allows bind-type mount",
			cfg:        imagetrust.Config{Mode: imagetrust.ModeEnforce},
			mounts:     []serviceMount{{Type: "bind", Source: "/data"}},
			wantReason: "",
		},
		{
			name:       "warn mode does not deny image-type mount",
			cfg:        imagetrust.Config{Mode: imagetrust.ModeWarn},
			mounts:     []serviceMount{{Type: "image", Source: "registry.example.com/base:latest"}},
			wantReason: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := servicePolicy{imageTrust: imageTrustFields{cfg: tt.cfg}}
			reason := policy.denyImageMountReason(tt.mounts)
			if reason != tt.wantReason {
				t.Fatalf("denyImageMountReason() = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

func TestServiceInspectDeniesCapabilityAdd(t *testing.T) {
	// Swarm task ContainerSpec.CapabilityAdd must obey the same allowlist as
	// /containers/create: with no allowlist, any added capability is denied.
	policy := newServicePolicy(ServiceOptions{AllowOfficial: true})
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(
		`{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","CapabilityAdd":["SYS_ADMIN"]}}}`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if !strings.Contains(reason, `capability "SYS_ADMIN" is not in the allowed list`) {
		t.Fatalf("reason = %q, want capability denial", reason)
	}
}

func TestServiceInspectAllowsAllowlistedCapability(t *testing.T) {
	// CAP_-prefixed and lowercase requests normalize to the allowlist entry.
	policy := newServicePolicy(ServiceOptions{
		AllowAllRegistries:  true,
		AllowedCapabilities: []string{"NET_ADMIN"},
	})
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(
		`{"TaskTemplate":{"ContainerSpec":{"Image":"registry.example.com/app:v1","CapabilityAdd":["cap_net_admin"]}}}`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want allow (capability allowlisted)", reason)
	}
}

func TestServiceInspectDeniesSysctls(t *testing.T) {
	policy := newServicePolicy(ServiceOptions{AllowOfficial: true})
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(
		`{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Sysctls":{"net.ipv4.ip_forward":"1"}}}}`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "service denied: setting sysctls is not allowed" {
		t.Fatalf("reason = %q, want sysctls denial", reason)
	}
}

func TestServiceInspectAllowsSysctlsWhenPermitted(t *testing.T) {
	policy := newServicePolicy(ServiceOptions{AllowAllRegistries: true, AllowSysctls: true})
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(
		`{"TaskTemplate":{"ContainerSpec":{"Image":"registry.example.com/app:v1","Sysctls":{"net.ipv4.ip_forward":"1"}}}}`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want allow (sysctls permitted)", reason)
	}
}

func TestServiceInspectDeniesRootUser(t *testing.T) {
	// require_non_root_user parity: an absent ContainerSpec.User defaults to the
	// image's user, which Sockguard treats as root, so the service is denied.
	policy := newServicePolicy(ServiceOptions{AllowOfficial: true, RequireNonRootUser: true})
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(
		`{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest"}}}`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if !strings.Contains(reason, "non-root user is required") {
		t.Fatalf("reason = %q, want non-root denial", reason)
	}
}

func TestServiceInspectDeniesZeroPaddedRootUID(t *testing.T) {
	// Docker resolves a numeric User with strconv, so "00" and "0:0" both run as
	// root; the parity check must reject them, not just the literal "0".
	for _, user := range []string{"0", "00", "0:0", "root"} {
		policy := newServicePolicy(ServiceOptions{AllowOfficial: true, RequireNonRootUser: true})
		body := `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","User":"` + user + `"}}}`
		req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(body))

		reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
		if err != nil {
			t.Fatalf("user %q: inspect() error = %v", user, err)
		}
		if !strings.Contains(reason, "non-root user is required") {
			t.Fatalf("user %q: reason = %q, want non-root denial", user, reason)
		}
	}
}

func TestServiceInspectAllowsNonRootUser(t *testing.T) {
	policy := newServicePolicy(ServiceOptions{AllowOfficial: true, RequireNonRootUser: true})
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(
		`{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","User":"1000:1000"}}}`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want allow (non-root user)", reason)
	}
}

func TestServiceInspectDeniesMissingNoNewPrivileges(t *testing.T) {
	// A nil Privileges block means NoNewPrivileges is unset → denied.
	policy := newServicePolicy(ServiceOptions{AllowOfficial: true, RequireNoNewPrivileges: true})
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(
		`{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest"}}}`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if !strings.Contains(reason, "no-new-privileges is required") {
		t.Fatalf("reason = %q, want no-new-privileges denial", reason)
	}
}

func TestServiceInspectDeniesNoNewPrivilegesFalse(t *testing.T) {
	// Privileges present but NoNewPrivileges explicitly false is still denied.
	policy := newServicePolicy(ServiceOptions{AllowOfficial: true, RequireNoNewPrivileges: true})
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(
		`{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"NoNewPrivileges":false}}}}`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if !strings.Contains(reason, "no-new-privileges is required") {
		t.Fatalf("reason = %q, want no-new-privileges denial", reason)
	}
}

func TestServiceInspectAllowsNoNewPrivileges(t *testing.T) {
	policy := newServicePolicy(ServiceOptions{AllowOfficial: true, RequireNoNewPrivileges: true})
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(
		`{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"NoNewPrivileges":true}}}}`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want allow (no-new-privileges set)", reason)
	}
}

func TestServiceInspectDeniesWritableRootfs(t *testing.T) {
	policy := newServicePolicy(ServiceOptions{AllowOfficial: true, RequireReadonlyRootfs: true})
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(
		`{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest"}}}`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if !strings.Contains(reason, "read-only root filesystem is required") {
		t.Fatalf("reason = %q, want readonly-rootfs denial", reason)
	}
}

func TestServiceInspectAllowsReadonlyRootfs(t *testing.T) {
	policy := newServicePolicy(ServiceOptions{AllowOfficial: true, RequireReadonlyRootfs: true})
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(
		`{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","ReadOnly":true}}}`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want allow (readonly rootfs)", reason)
	}
}

func TestServiceInspectDeniesMissingCapDropAll(t *testing.T) {
	policy := newServicePolicy(ServiceOptions{AllowOfficial: true, RequireDropAllCapabilities: true})
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(
		`{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","CapabilityDrop":["NET_RAW"]}}}`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if !strings.Contains(reason, `CapabilityDrop must include "ALL"`) {
		t.Fatalf("reason = %q, want drop-all denial", reason)
	}
}

func TestServiceInspectAllowsCapDropAll(t *testing.T) {
	// "ALL" is matched case-insensitively, mirroring capDropContainsAll.
	policy := newServicePolicy(ServiceOptions{AllowOfficial: true, RequireDropAllCapabilities: true})
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(
		`{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","CapabilityDrop":["all"]}}}`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want allow (CapDrop ALL)", reason)
	}
}

func TestServiceInspectHardeningRailsComposeOnUpdate(t *testing.T) {
	// All four rails satisfied together on the update path must allow.
	policy := newServicePolicy(ServiceOptions{
		AllowOfficial:              true,
		RequireNonRootUser:         true,
		RequireNoNewPrivileges:     true,
		RequireReadonlyRootfs:      true,
		RequireDropAllCapabilities: true,
	})
	body := `{"TaskTemplate":{"ContainerSpec":{` +
		`"Image":"nginx:latest","User":"1000","ReadOnly":true,` +
		`"CapabilityDrop":["ALL"],"Privileges":{"NoNewPrivileges":true}}}}`
	req := httptest.NewRequest(http.MethodPost, "/v1.53/services/web/update?version=7", strings.NewReader(body))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want allow (all rails satisfied)", reason)
	}
}

func TestServiceInspectDenyUnconfinedSeccomp(t *testing.T) {
	tests := []struct {
		name       string
		opts       ServiceOptions
		body       string
		wantDenied bool
		wantSubstr string
	}{
		{
			name:       "unconfined seccomp denied when knob enabled",
			opts:       ServiceOptions{AllowOfficial: true, DenyUnconfinedSeccomp: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"Seccomp":{"Mode":"unconfined"}}}}}`,
			wantDenied: true,
			wantSubstr: "unconfined seccomp mode is not allowed",
		},
		{
			name:       "unconfined seccomp case-insensitive (UNCONFINED)",
			opts:       ServiceOptions{AllowOfficial: true, DenyUnconfinedSeccomp: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"Seccomp":{"Mode":"UNCONFINED"}}}}}`,
			wantDenied: true,
			wantSubstr: "unconfined seccomp mode is not allowed",
		},
		{
			name:       "unconfined seccomp allowed when knob disabled",
			opts:       ServiceOptions{AllowOfficial: true, DenyUnconfinedSeccomp: false},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"Seccomp":{"Mode":"unconfined"}}}}}`,
			wantDenied: false,
		},
		{
			name:       "default seccomp always allowed",
			opts:       ServiceOptions{AllowOfficial: true, DenyUnconfinedSeccomp: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"Seccomp":{"Mode":"default"}}}}}`,
			wantDenied: false,
		},
		{
			name:       "nil Seccomp block always allowed",
			opts:       ServiceOptions{AllowOfficial: true, DenyUnconfinedSeccomp: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"NoNewPrivileges":true}}}}`,
			wantDenied: false,
		},
		{
			name:       "nil Privileges block always allowed",
			opts:       ServiceOptions{AllowOfficial: true, DenyUnconfinedSeccomp: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest"}}}`,
			wantDenied: false,
		},
		{
			name:       "custom seccomp NOT denied by deny_unconfined_seccomp alone",
			opts:       ServiceOptions{AllowOfficial: true, DenyUnconfinedSeccomp: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"Seccomp":{"Mode":"custom"}}}}}`,
			wantDenied: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			policy := newServicePolicy(tc.opts)
			req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(tc.body))
			reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if tc.wantDenied {
				if reason == "" {
					t.Fatalf("reason = empty, want denial containing %q", tc.wantSubstr)
				}
				if !strings.Contains(reason, tc.wantSubstr) {
					t.Fatalf("reason = %q, want substring %q", reason, tc.wantSubstr)
				}
			} else {
				if reason != "" {
					t.Fatalf("reason = %q, want empty (allowed)", reason)
				}
			}
		})
	}
}

func TestServiceInspectDenyCustomSeccompProfiles(t *testing.T) {
	tests := []struct {
		name       string
		opts       ServiceOptions
		body       string
		wantDenied bool
		wantSubstr string
	}{
		{
			name:       "custom seccomp denied when deny_custom_seccomp_profiles enabled",
			opts:       ServiceOptions{AllowOfficial: true, DenyCustomSeccompProfiles: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"Seccomp":{"Mode":"custom"}}}}}`,
			wantDenied: true,
			wantSubstr: "custom seccomp profiles are not allowed",
		},
		{
			name:       "custom seccomp case-insensitive (CUSTOM)",
			opts:       ServiceOptions{AllowOfficial: true, DenyCustomSeccompProfiles: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"Seccomp":{"Mode":"CUSTOM"}}}}}`,
			wantDenied: true,
			wantSubstr: "custom seccomp profiles are not allowed",
		},
		{
			name:       "custom seccomp allowed when knob disabled",
			opts:       ServiceOptions{AllowOfficial: true, DenyCustomSeccompProfiles: false},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"Seccomp":{"Mode":"custom"}}}}}`,
			wantDenied: false,
		},
		{
			name:       "unconfined not affected by deny_custom_seccomp_profiles alone",
			opts:       ServiceOptions{AllowOfficial: true, DenyCustomSeccompProfiles: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"Seccomp":{"Mode":"unconfined"}}}}}`,
			wantDenied: false,
		},
		{
			name:       "both knobs together deny both unconfined and custom",
			opts:       ServiceOptions{AllowOfficial: true, DenyUnconfinedSeccomp: true, DenyCustomSeccompProfiles: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"Seccomp":{"Mode":"custom"}}}}}`,
			wantDenied: true,
			wantSubstr: "custom seccomp profiles are not allowed",
		},
		{
			name:       "profile without mode treated as implicit custom (fail-closed)",
			opts:       ServiceOptions{AllowOfficial: true, DenyCustomSeccompProfiles: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"Seccomp":{"Profile":"e30K"}}}}}`,
			wantDenied: true,
			wantSubstr: "custom seccomp profiles are not allowed",
		},
		{
			name:       "nil seccomp with empty mode and nil profile allowed",
			opts:       ServiceOptions{AllowOfficial: true, DenyCustomSeccompProfiles: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"Seccomp":{}}}}}`,
			wantDenied: false,
		},
		{
			name:       "empty mode with explicit null profile is not a custom profile",
			opts:       ServiceOptions{AllowOfficial: true, DenyCustomSeccompProfiles: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"Seccomp":{"Mode":"","Profile":null}}}}}`,
			wantDenied: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			policy := newServicePolicy(tc.opts)
			req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(tc.body))
			reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if tc.wantDenied {
				if reason == "" {
					t.Fatalf("reason = empty, want denial containing %q", tc.wantSubstr)
				}
				if !strings.Contains(reason, tc.wantSubstr) {
					t.Fatalf("reason = %q, want substring %q", reason, tc.wantSubstr)
				}
			} else {
				if reason != "" {
					t.Fatalf("reason = %q, want empty (allowed)", reason)
				}
			}
		})
	}
}

func TestServiceInspectDenyUnconfinedAppArmor(t *testing.T) {
	tests := []struct {
		name       string
		opts       ServiceOptions
		body       string
		wantDenied bool
		wantSubstr string
	}{
		{
			name:       "disabled apparmor denied when knob enabled",
			opts:       ServiceOptions{AllowOfficial: true, DenyUnconfinedAppArmor: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"AppArmor":{"Mode":"disabled"}}}}}`,
			wantDenied: true,
			wantSubstr: "disabled apparmor mode is not allowed",
		},
		{
			name:       "disabled apparmor case-insensitive (DISABLED)",
			opts:       ServiceOptions{AllowOfficial: true, DenyUnconfinedAppArmor: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"AppArmor":{"Mode":"DISABLED"}}}}}`,
			wantDenied: true,
			wantSubstr: "disabled apparmor mode is not allowed",
		},
		{
			name:       "disabled apparmor allowed when knob off",
			opts:       ServiceOptions{AllowOfficial: true, DenyUnconfinedAppArmor: false},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"AppArmor":{"Mode":"disabled"}}}}}`,
			wantDenied: false,
		},
		{
			name:       "default apparmor always allowed",
			opts:       ServiceOptions{AllowOfficial: true, DenyUnconfinedAppArmor: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"AppArmor":{"Mode":"default"}}}}}`,
			wantDenied: false,
		},
		{
			name:       "nil AppArmor block always allowed",
			opts:       ServiceOptions{AllowOfficial: true, DenyUnconfinedAppArmor: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"NoNewPrivileges":true}}}}`,
			wantDenied: false,
		},
		{
			name:       "nil Privileges block always allowed with apparmor knob enabled",
			opts:       ServiceOptions{AllowOfficial: true, DenyUnconfinedAppArmor: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest"}}}`,
			wantDenied: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			policy := newServicePolicy(tc.opts)
			req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(tc.body))
			reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if tc.wantDenied {
				if reason == "" {
					t.Fatalf("reason = empty, want denial containing %q", tc.wantSubstr)
				}
				if !strings.Contains(reason, tc.wantSubstr) {
					t.Fatalf("reason = %q, want substring %q", reason, tc.wantSubstr)
				}
			} else {
				if reason != "" {
					t.Fatalf("reason = %q, want empty (allowed)", reason)
				}
			}
		})
	}
}

func TestServiceInspectDenySelinuxContext(t *testing.T) {
	tests := []struct {
		name       string
		opts       ServiceOptions
		body       string
		wantDenied bool
		wantSubstr string
	}{
		{
			name:       "selinux disable denied when deny_selinux_disable enabled",
			opts:       ServiceOptions{AllowOfficial: true, DenySelinuxDisable: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"SELinuxContext":{"Disable":true}}}}}`,
			wantDenied: true,
			wantSubstr: "SELinux disable is not allowed",
		},
		{
			name:       "selinux disable allowed when knob off",
			opts:       ServiceOptions{AllowOfficial: true, DenySelinuxDisable: false},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"SELinuxContext":{"Disable":true}}}}}`,
			wantDenied: false,
		},
		{
			name:       "selinux label override denied when deny_selinux_label_override enabled",
			opts:       ServiceOptions{AllowOfficial: true, DenySelinuxLabelOverride: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"SELinuxContext":{"Type":"spc_t"}}}}}`,
			wantDenied: true,
			wantSubstr: "SELinux context override is not allowed",
		},
		{
			name:       "selinux level override denied when deny_selinux_label_override enabled",
			opts:       ServiceOptions{AllowOfficial: true, DenySelinuxLabelOverride: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"SELinuxContext":{"Level":"s0"}}}}}`,
			wantDenied: true,
			wantSubstr: "SELinux context override is not allowed",
		},
		{
			name:       "label override knob does not deny a bare disable",
			opts:       ServiceOptions{AllowOfficial: true, DenySelinuxLabelOverride: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"SELinuxContext":{"Disable":true}}}}}`,
			wantDenied: false,
		},
		{
			name:       "disable knob does not deny a context override",
			opts:       ServiceOptions{AllowOfficial: true, DenySelinuxDisable: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"SELinuxContext":{"User":"system_u"}}}}}`,
			wantDenied: false,
		},
		{
			name:       "nil SELinuxContext always allowed with both knobs enabled",
			opts:       ServiceOptions{AllowOfficial: true, DenySelinuxDisable: true, DenySelinuxLabelOverride: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"NoNewPrivileges":true}}}}`,
			wantDenied: false,
		},
		{
			name:       "nil Privileges block always allowed with selinux knobs enabled",
			opts:       ServiceOptions{AllowOfficial: true, DenySelinuxDisable: true, DenySelinuxLabelOverride: true},
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest"}}}`,
			wantDenied: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			policy := newServicePolicy(tc.opts)
			req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(tc.body))
			reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if tc.wantDenied {
				if reason == "" {
					t.Fatalf("reason = empty, want denial containing %q", tc.wantSubstr)
				}
				if !strings.Contains(reason, tc.wantSubstr) {
					t.Fatalf("reason = %q, want substring %q", reason, tc.wantSubstr)
				}
			} else {
				if reason != "" {
					t.Fatalf("reason = %q, want empty (allowed)", reason)
				}
			}
		})
	}
}

func TestServiceInspectSeccompAndAppArmorRailsCompose(t *testing.T) {
	// All new rails satisfied together must allow.
	policy := newServicePolicy(ServiceOptions{
		AllowOfficial:             true,
		DenyUnconfinedSeccomp:     true,
		DenyCustomSeccompProfiles: true,
		DenyUnconfinedAppArmor:    true,
	})
	body := `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"Seccomp":{"Mode":"default"},"AppArmor":{"Mode":"default"}}}}}`
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(body))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want allow (all confinement rails satisfied)", reason)
	}
}

func TestServiceInspectSeccompDenialOnUpdatePath(t *testing.T) {
	// Seccomp/AppArmor denial must also fire on the /services/{id}/update path,
	// confirming isServiceWritePath routes update requests to policy inspection.
	policy := newServicePolicy(ServiceOptions{
		AllowOfficial:         true,
		DenyUnconfinedSeccomp: true,
	})
	body := `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Privileges":{"Seccomp":{"Mode":"unconfined"}}}}}`
	req := httptest.NewRequest(http.MethodPost, "/v1.53/services/web/update?version=7", strings.NewReader(body))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if !strings.Contains(reason, "unconfined seccomp mode is not allowed") {
		t.Fatalf("reason = %q, want unconfined seccomp denial on update path", reason)
	}
}

func TestServiceInspectImageTrustDeniesUnverified(t *testing.T) {
	// A swarm service whose ContainerSpec.Image fails cosign verification is
	// denied in enforce mode — services must not bypass image trust.
	policy := newServicePolicy(ServiceOptions{AllowAllRegistries: true})
	policy.imageTrust = imageTrustFields{
		verifier: &mockImageVerifier{err: errors.New("no valid signature found")},
		fetcher:  oneCandidateFetcher(),
		cfg:      imagetrust.Config{Mode: imagetrust.ModeEnforce},
	}
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(
		`{"TaskTemplate":{"ContainerSpec":{"Image":"registry.example.com/app:v1"}}}`))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if !strings.Contains(reason, "image trust verification failed") {
		t.Fatalf("reason = %q, want image-trust denial", reason)
	}
	if !strings.Contains(reason, "registry.example.com/app:v1") {
		t.Fatalf("reason = %q, want image ref in denial", reason)
	}
}

func TestServiceInspectImageTrustInitErrFailsClosed(t *testing.T) {
	// An invalid signing key makes the verifier fail to build. The service
	// path must deny rather than skip verification.
	for _, path := range []string{"/services/create", "/services/abc/update"} {
		t.Run(path, func(t *testing.T) {
			policy := newServicePolicy(ServiceOptions{
				AllowAllRegistries: true,
				ImageTrust: ImageTrustOptions{
					Mode:               "enforce",
					AllowedSigningKeys: []SigningKeyOptions{{PEM: "not-a-valid-pem"}},
				},
			})
			if policy.imageTrust.initErr == nil {
				t.Fatal("expected imageTrust.initErr for invalid PEM, got nil")
			}
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(
				`{"TaskTemplate":{"ContainerSpec":{"Image":"registry.example.com/app:v1"}}}`))

			reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if !strings.Contains(reason, "image trust policy initialization error") {
				t.Fatalf("reason = %q, want image-trust init-error denial", reason)
			}
		})
	}
}

func TestServiceInspectImageTrustPinsVerifiedDigest(t *testing.T) {
	// On successful verification the mutable tag in ContainerSpec.Image is
	// rewritten to the verified digest, closing the verify→pull TOCTOU.
	const digest = "sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	policy := newServicePolicy(ServiceOptions{AllowAllRegistries: true})
	policy.imageTrust = imageTrustFields{
		verifier: &mockImageVerifier{},
		fetcher:  &mockSignatureFetcher{candidates: []imagetrust.Candidate{{DigestHex: "00", ImageDigest: digest}}},
		cfg:      imagetrust.Config{Mode: imagetrust.ModeEnforce},
	}
	body := `{"TaskTemplate":{"ContainerSpec":{"Image":"registry.example.com/app:v1"}},"Mode":{"Replicated":{"Replicas":3}}}`
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(body))

	reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want allow", reason)
	}
	got, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatalf("read rewritten body: %v", err)
	}
	if !strings.Contains(string(got), "registry.example.com/app@"+digest) {
		t.Fatalf("rewritten body = %s, want pinned digest reference", got)
	}
	if strings.Contains(string(got), `"registry.example.com/app:v1"`) {
		t.Fatalf("rewritten body still contains the mutable tag: %s", got)
	}
	if !strings.Contains(string(got), `"Replicas":3`) {
		t.Fatalf("rewritten body dropped sibling fields: %s", got)
	}
	if req.ContentLength != int64(len(got)) {
		t.Fatalf("ContentLength = %d, want %d", req.ContentLength, len(got))
	}
}

func assertDockerServiceImage(t *testing.T, body []byte, want string) {
	t.Helper()

	var got serviceRequest
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode rewritten service body as Docker would: %v", err)
	}
	if got.TaskTemplate.ContainerSpec.Image != want {
		t.Fatalf("Docker-decoded TaskTemplate.ContainerSpec.Image = %q, want %q", got.TaskTemplate.ContainerSpec.Image, want)
	}
}

func assertSingleCanonicalServiceImageKey(t *testing.T, body []byte) {
	t.Helper()

	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		t.Fatalf("decode rewritten service body as map: %v", err)
	}
	taskTemplateRaw := assertSingleCanonicalRawMessageKey(t, top, "TaskTemplate", body)

	var taskTemplate map[string]json.RawMessage
	if err := json.Unmarshal(taskTemplateRaw, &taskTemplate); err != nil {
		t.Fatalf("decode rewritten TaskTemplate: %v", err)
	}
	containerSpecRaw := assertSingleCanonicalRawMessageKey(t, taskTemplate, "ContainerSpec", body)

	var containerSpec map[string]json.RawMessage
	if err := json.Unmarshal(containerSpecRaw, &containerSpec); err != nil {
		t.Fatalf("decode rewritten ContainerSpec: %v", err)
	}
	assertSingleCanonicalRawMessageKey(t, containerSpec, "Image", body)
}

func assertSingleCanonicalRawMessageKey(t *testing.T, fields map[string]json.RawMessage, canonical string, body []byte) json.RawMessage {
	t.Helper()

	var variants []string
	for key := range fields {
		if strings.EqualFold(key, canonical) {
			variants = append(variants, key)
		}
	}
	if len(variants) != 1 || variants[0] != canonical {
		t.Fatalf("rewritten body %s keys = %v, want exactly [%s]; body=%s", canonical, variants, canonical, body)
	}
	return fields[canonical]
}

func TestRewriteServiceImage(t *testing.T) {
	const pinned = "nginx@sha256:deadbeef"

	tests := []struct {
		name    string
		body    string
		wantErr bool
		assert  func(t *testing.T, result []byte)
	}{
		{
			name: "canonical nested image key pins digest",
			body: `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","User":"nobody"},"Resources":{"Limits":{"MemoryBytes":134217728}}},"Replicas":2}`,
			assert: func(t *testing.T, result []byte) {
				t.Helper()
				assertDockerServiceImage(t, result, pinned)
				assertSingleCanonicalServiceImageKey(t, result)
				if !strings.Contains(string(result), `"nobody"`) {
					t.Errorf("rewriteServiceImage() dropped User field: %s", result)
				}
				if !strings.Contains(string(result), "134217728") {
					t.Errorf("rewriteServiceImage() corrupted MemoryBytes: %s", result)
				}
			},
		},
		{
			name: "lowercase image leaf collapsed to canonical",
			body: `{"TaskTemplate":{"ContainerSpec":{"image":"nginx:latest","User":"nobody"}}}`,
			assert: func(t *testing.T, result []byte) {
				t.Helper()
				assertDockerServiceImage(t, result, pinned)
				assertSingleCanonicalServiceImageKey(t, result)
				if strings.Contains(string(result), `"image"`) {
					t.Fatalf("rewriteServiceImage() left lowercase image key in body: %s", result)
				}
			},
		},
		{
			name: "lowercase parent keys collapse to canonical",
			body: `{"tasktemplate":{"containerspec":{"image":"nginx:1.0","User":"nobody"}}}`,
			assert: func(t *testing.T, result []byte) {
				t.Helper()
				assertDockerServiceImage(t, result, pinned)
				assertSingleCanonicalServiceImageKey(t, result)
			},
		},
		{
			name:    "duplicate case-variant image leaf rejected",
			body:    `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","image":"attacker/evil:1"}}}`,
			wantErr: true,
		},
		{
			name:    "duplicate case-variant ContainerSpec rejected",
			body:    `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest"},"containerspec":{"Image":"attacker/evil:1"}}}`,
			wantErr: true,
		},
		{
			name:    "duplicate case-variant TaskTemplate rejected",
			body:    `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest"}},"tasktemplate":{"ContainerSpec":{"Image":"attacker/evil:1"}}}`,
			wantErr: true,
		},
		{
			name:    "missing TaskTemplate returns error",
			body:    `{"Replicas":1}`,
			wantErr: true,
		},
		{
			name:    "missing ContainerSpec returns error",
			body:    `{"TaskTemplate":{"Resources":{}}}`,
			wantErr: true,
		},
		{
			name:    "invalid JSON returns error",
			body:    `{bad`,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := rewriteServiceImage([]byte(tt.body), pinned)
			if tt.wantErr {
				if err == nil {
					t.Fatal("rewriteServiceImage() error = nil, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("rewriteServiceImage() error = %v", err)
			}
			if tt.assert != nil {
				tt.assert(t, result)
			}
		})
	}

}

func TestServiceInspectDeniesStoredRollbackWithAllowedImages(t *testing.T) {
	const body = `{"TaskTemplate":{"ContainerSpec":{"Image":"docker.io/library/alpine:3.22"}}}`
	policy := newServicePolicy(ServiceOptions{AllowedImages: []string{"docker.io/library/alpine:3.22"}, AllowAllRegistries: true})
	req := httptest.NewRequest(http.MethodPost, "/services/app/update?version=1&rollback=previous", strings.NewReader(body))
	reason, err := policy.inspect(testLogger(), req, NormalizePath(req.URL.Path))
	if err != nil || reason != "service denied: stored rollback is not supported with allowed_images" {
		t.Fatalf("inspect = %q, %v", reason, err)
	}

	// Without allowed_images the same request is not denied by this gate.
	open := newServicePolicy(ServiceOptions{AllowAllRegistries: true})
	req = httptest.NewRequest(http.MethodPost, "/services/app/update?version=1&rollback=previous", strings.NewReader(body))
	if reason, err := open.inspect(testLogger(), req, NormalizePath(req.URL.Path)); err != nil || reason != "" {
		t.Fatalf("inspect without allowed_images = %q, %v", reason, err)
	}
}

func TestServiceInspectDeniesAutomaticRollbackWithAllowedImages(t *testing.T) {
	policy := newServicePolicy(ServiceOptions{AllowedImages: []string{"docker.io/library/alpine:3.22"}, AllowAllRegistries: true})
	open := newServicePolicy(ServiceOptions{AllowAllRegistries: true})
	bodyFor := func(action string) string {
		return `{"TaskTemplate":{"ContainerSpec":{"Image":"docker.io/library/alpine:3.22"}},"UpdateConfig":{"FailureAction":"` + action + `"}}`
	}
	for _, action := range []string{"rollback", " ROLLBACK "} {
		req := httptest.NewRequest(http.MethodPost, "/services/app/update?version=1", strings.NewReader(bodyFor(action)))
		reason, err := policy.inspect(testLogger(), req, NormalizePath(req.URL.Path))
		if err != nil || reason != "service denied: automatic rollback is not supported with allowed_images" {
			t.Fatalf("action %q: inspect = %q, %v", action, reason, err)
		}

		// Without allowed_images the same request is not denied by this gate.
		req = httptest.NewRequest(http.MethodPost, "/services/app/update?version=1", strings.NewReader(bodyFor(action)))
		if reason, err := open.inspect(testLogger(), req, NormalizePath(req.URL.Path)); err != nil || reason != "" {
			t.Fatalf("action %q without allowed_images: inspect = %q, %v", action, reason, err)
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/services/app/update?version=1", strings.NewReader(bodyFor("pause")))
	if reason, err := policy.inspect(testLogger(), req, NormalizePath(req.URL.Path)); err != nil || reason != "" {
		t.Fatalf("pause: inspect = %q, %v", reason, err)
	}
}

func TestServiceTmpfsVolumePrivilegeBoundary(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, options string
		grant         bool
		want          string
	}{
		{name: "restricted", options: "noexec,nosuid,nodev"},
		{name: "executable", options: "exec,nosuid,nodev", want: "service denied: local tmpfs volume options enable exec, dev, or suid (set request_body.container_create.allow_tmpfs_privileged_options: true)"},
		{name: "explicit grant", options: "exec,nosuid,nodev", grant: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			policy := newServicePolicy(ServiceOptions{AllowedRegistries: []string{"docker.io"}, AllowTmpfsPrivilegedOptions: tt.grant})
			req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(`{"TaskTemplate":{"ContainerSpec":{"Image":"alpine:3","Mounts":[{"Type":"volume","Source":"data","Target":"/data","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"tmpfs","o":"`+tt.options+`"}}}}]}}}`))
			reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
			if err != nil || reason != tt.want {
				t.Fatalf("inspect=(%q,%v), want %q", reason, err, tt.want)
			}
		})
	}
}

func TestServiceInspectDeniesAPIVersionsThatDropHardeningFields(t *testing.T) {
	const body = `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest",` +
		`"CapabilityDrop":["ALL"],"Privileges":{"NoNewPrivileges":true}}}}`
	capDrop := ServiceOptions{AllowOfficial: true, RequireDropAllCapabilities: true}
	noNew := ServiceOptions{AllowOfficial: true, RequireNoNewPrivileges: true}
	both := ServiceOptions{AllowOfficial: true, RequireDropAllCapabilities: true, RequireNoNewPrivileges: true}

	tests := []struct {
		name       string
		opts       ServiceOptions
		path       string
		wantDenied bool
		wantSubstr string
	}{
		{"cap drop create v1.40 denied", capDrop, "/v1.40/services/create", true, "CapabilityDrop"},
		{"cap drop create v1.41 allowed", capDrop, "/v1.41/services/create", false, ""},
		{"cap drop update v1.40 denied", capDrop, "/v1.40/services/web/update?version=3", true, "CapabilityDrop"},
		{"cap drop update v1.41 allowed", capDrop, "/v1.41/services/web/update?version=3", false, ""},
		{"no-new-privileges create v1.43 denied", noNew, "/v1.43/services/create", true, "NoNewPrivileges"},
		{"no-new-privileges create v1.44 allowed", noNew, "/v1.44/services/create", false, ""},
		{"no-new-privileges update v1.43 denied", noNew, "/v1.43/services/web/update?version=3", true, "NoNewPrivileges"},
		{"no-new-privileges update v1.44 allowed", noNew, "/v1.44/services/web/update?version=3", false, ""},
		{"cap drop alone allows v1.43 for no-new-privileges", capDrop, "/v1.43/services/create", false, ""},
		{"both rails v1.40 denied", both, "/v1.40/services/create", true, "CapabilityDrop"},
		{"both rails v1.43 denied", both, "/v1.43/services/create", true, "NoNewPrivileges"},
		{"both rails v1.44 allowed", both, "/v1.44/services/create", false, ""},
		{"both rails v1.53 allowed", both, "/v1.53/services/create", false, ""},
		{"both rails unversioned allowed", both, "/services/create", false, ""},
		{"major 2 allowed", both, "/v2.0/services/create", false, ""},
		{"major 1 only denied", both, "/v1/services/create", true, "CapabilityDrop"},
		{"unparseable version denied", both, "/v1.4x/services/create", true, "could not be read"},
		{"three part version read as major.minor allowed", both, "/v1.44.0/services/create", false, ""},
		{"three part old version denied by its major.minor", both, "/v1.43.0/services/create", true, "NoNewPrivileges"},
		{"three part non-numeric patch denied", both, "/v1.44.x/services/create", true, "could not be read"},
		{"old version allowed with no rails", ServiceOptions{AllowOfficial: true}, "/v1.24/services/create", false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tt.path, strings.NewReader(body))
			reason, err := newServicePolicy(tt.opts).inspect(nil, req, NormalizePath(req.URL.Path))
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if tt.wantDenied {
				if !strings.Contains(reason, tt.wantSubstr) {
					t.Fatalf("reason = %q, want substring %q", reason, tt.wantSubstr)
				}
				return
			}
			if reason != "" {
				t.Fatalf("reason = %q, want allow", reason)
			}
		})
	}
}
