package filter

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestContainerCreatePodmanTmpfsLegacyOptions(t *testing.T) {
	t.Parallel()

	const denied = "container create denied: "
	tests := []struct {
		name        string
		body        string
		podman      bool
		allow       bool
		wantDenied  bool
		wantContain string
	}{
		{name: "docker upstream accepts bare tmpfs", body: `{"HostConfig":{"Tmpfs":{"/run":""}}}`},
		{name: "podman refuses tmpfs without noexec", body: `{"HostConfig":{"Tmpfs":{"/run":""}}}`, podman: true, wantDenied: true, wantContain: "noexec"},
		{name: "podman accepts bare noexec", body: `{"HostConfig":{"Tmpfs":{"/run":"noexec"}}}`, podman: true},
		{name: "podman refuses /dev with noexec only", body: `{"HostConfig":{"Tmpfs":{"/dev":"noexec"}}}`, podman: true, wantDenied: true, wantContain: "noexec,nosuid,nodev"},
		{name: "podman accepts /dev with full set", body: `{"HostConfig":{"Tmpfs":{"/dev":"noexec,nosuid,nodev"}}}`, podman: true},
		{name: "podman reads options from the key segment when the key has a colon", body: `{"HostConfig":{"Tmpfs":{"/run:noexec":""}}}`, podman: true},
		{name: "podman key segment without noexec is refused", body: `{"HostConfig":{"Tmpfs":{"/run:size=1m":"noexec"}}}`, podman: true, wantDenied: true, wantContain: "noexec"},
		{name: "privileged opt-in skips the podman check", body: `{"HostConfig":{"Tmpfs":{"/run":""}}}`, podman: true, allow: true},
		{name: "exec flag is refused on any upstream", body: `{"HostConfig":{"Tmpfs":{"/run":"exec"}}}`, wantDenied: true, wantContain: "legacy tmpfs mount enables exec, dev, or suid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			policy := newContainerCreatePolicy(ContainerCreateOptions{
				PodmanUpstream:              tt.podman,
				AllowTmpfsPrivilegedOptions: tt.allow,
			})
			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(tt.body))
			reason, err := policy.inspect(testLogger(), req, "/containers/create")
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if !tt.wantDenied {
				if reason != "" {
					t.Fatalf("reason = %q, want allow", reason)
				}
				return
			}
			if !strings.HasPrefix(reason, denied) || !strings.Contains(reason, tt.wantContain) {
				t.Fatalf("reason = %q, want prefix %q containing %q", reason, denied, tt.wantContain)
			}
		})
	}
}

func TestRejectRepeatedJSONKeys(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		body    string
		wantErr bool
	}{
		{name: "clean body", body: `{"Image":"busybox","HostConfig":{"Binds":["a:/a"]}}`},
		{name: "repeated top-level key", body: `{"Image":"a","Image":"b"}`, wantErr: true},
		{name: "repeated nested struct key", body: `{"HostConfig":{"Privileged":false,"Privileged":true}}`, wantErr: true},
		{name: "data map keys are not struct keys", body: `{"Labels":{"a":"1","a":"2"}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := RejectRepeatedJSONKeys([]byte(tt.body))
			if (err != nil) != tt.wantErr {
				t.Fatalf("RejectRepeatedJSONKeys() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
