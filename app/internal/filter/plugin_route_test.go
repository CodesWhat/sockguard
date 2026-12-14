package filter

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// The plugin routes take a greedy name ("vieux/sshfs:latest"), so the action is
// the path's last segment and everything before it is the name, whatever words
// the name holds. These cases run the inspector the way the middleware does:
// the hook decides which inspector runs, then the inspector reads the body.
func TestPluginInspectorReadsNameAndActionFromRouteTable(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{})
	hostNetwork := `[{"Name":"network","Value":["host"]}]`
	badSet := `["PROJECT=fixture-value"]`

	tests := []struct {
		name string
		path string
		body string
	}{
		{"upgrade namespaced", "/plugins/vieux/sshfs:latest/upgrade", hostNetwork},
		{"upgrade name holds set", "/plugins/a/set/upgrade", hostNetwork},
		{"upgrade name holds upgrade", "/plugins/a/upgrade/upgrade", hostNetwork},
		{"upgrade name is pull", "/plugins/pull/upgrade", hostNetwork},
		{"set namespaced", "/plugins/vieux/sshfs:latest/set", badSet},
		{"set name holds upgrade", "/plugins/a/upgrade/set", badSet},
		{"set name holds set", "/plugins/a/set/set", badSet},
		{"set name is create", "/plugins/create/set", badSet},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hookOf(http.MethodPost, tt.path); got != route.HookPlugin {
				t.Fatalf("hookOf = %d, want the plugin hook", got)
			}
			req := httptest.NewRequest(http.MethodPost, tt.path, strings.NewReader(tt.body))
			reason, err := policy.inspect(testLogger(), req, tt.path)
			if err != nil {
				t.Fatal(err)
			}
			if reason == "" {
				t.Fatalf("%s was not inspected: the body was admitted", tt.path)
			}
		})
	}
}

func TestPluginActionNames(t *testing.T) {
	for path, want := range map[string]string{
		"/plugins/pull":                       "pull",
		"/plugins/create":                     "create",
		"/plugins/vieux/sshfs:latest/upgrade": "upgrade",
		"/plugins/vieux/sshfs:latest/set":     "set",
		"/plugins/a/set/upgrade":              "upgrade",
		"/plugins/a/upgrade/set":              "set",
		"/plugins/pull/set":                   "set",
		"/plugins/vieux/sshfs:latest/enable":  "",
		"/plugins/vieux/sshfs:latest/push":    "",
		"/plugins/set":                        pluginActionUnrouted,
		"/plugins/upgrade":                    pluginActionUnrouted,
		"/plugins/vieux/sshfs:latest":         "",
		"/containers/a/set":                   "",
		"/containers/a/upgrade":               "",
		"/plugins":                            "",
	} {
		if got := pluginAction(path); got != want {
			t.Errorf("pluginAction(%q) = %q, want %q", path, got, want)
		}
	}
}

// A bare /plugins/set or /plugins/upgrade names no plugin, so the daemon has no
// route for it and answers 404. The inspector denies it instead of reading a
// body for a plugin that does not exist. On the old suffix test it was read as
// a set or upgrade and admitted when the body passed.
func TestPluginBarePathsAreDenied(t *testing.T) {
	policy := newPluginPolicy(PluginOptions{AllowedSetEnvPrefixes: []string{"PROJECT"}})
	for _, path := range []string{"/plugins/set", "/plugins/upgrade"} {
		if got := hookOf(http.MethodPost, path); got != route.HookPlugin {
			t.Fatalf("hookOf(%s) = %d, want the plugin hook", path, got)
		}
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`[]`))
		reason, err := policy.inspect(testLogger(), req, path)
		if err != nil {
			t.Fatal(err)
		}
		if reason == "" {
			t.Errorf("%s was admitted", path)
		}
	}
}
