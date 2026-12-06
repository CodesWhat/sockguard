package filter

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPluginPolicyInspectSetDeniesUnknownField(t *testing.T) {
	t.Parallel()

	policy := newPluginPolicy(PluginOptions{AllowedSetEnvPrefixes: []string{"DEBUG="}})
	got, err := policy.inspectPluginSet(nil, newPluginSetRequest(`["mything.unknown=1"]`))
	if err != nil {
		t.Fatalf("inspectPluginSet() error = %v", err)
	}
	const want = `plugin set denied: setting "mything.unknown" is not an allowed assignment`
	if got != want {
		t.Fatalf("reason = %q, want %q", got, want)
	}
}

func TestPluginPolicyDenyBindMountsTmpfs(t *testing.T) {
	t.Parallel()

	policy := newPluginPolicy(PluginOptions{AllowedBindMounts: []string{"/allowed"}})
	tests := []struct {
		name   string
		mounts []pluginCreateMount
		want   string
	}{
		{"plain tmpfs without a host source is allowed", []pluginCreateMount{{Type: "tmpfs"}}, ""},
		{"tmpfs with literal tmpfs source is allowed", []pluginCreateMount{{Type: "tmpfs", Source: "tmpfs", Options: []string{"size=1m"}}}, ""},
		{"tmpfs carrying bind option is checked against the allowlist", []pluginCreateMount{{Type: "tmpfs", Source: "/denied", Options: []string{"bind"}}}, `plugin create denied: bind mount source "/denied" is not allowlisted`},
		{"tmpfs carrying rbind option and empty source is denied", []pluginCreateMount{{Type: "tmpfs", Options: []string{"rbind"}}}, `plugin create denied: bind mount source "" is not allowlisted`},
		{"tmpfs with a host source is checked", []pluginCreateMount{{Type: "tmpfs", Source: "/denied"}}, `plugin create denied: bind mount source "/denied" is not allowlisted`},
		{"tmpfs with an allowlisted source passes", []pluginCreateMount{{Type: "tmpfs", Source: "/allowed", Options: []string{"bind"}}}, ""},
		{"unknown mount type cannot be inspected", []pluginCreateMount{{Type: "volume"}}, `plugin create denied: mount type "volume" cannot be inspected`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := policy.denyBindMounts("", tt.mounts); got != tt.want {
				t.Fatalf("denyBindMounts = %q, want %q", got, tt.want)
			}
		})
	}
}

func newPluginSetRequest(body string) *http.Request {
	return httptest.NewRequest(http.MethodPost, "/plugins/acme/set", strings.NewReader(body))
}
