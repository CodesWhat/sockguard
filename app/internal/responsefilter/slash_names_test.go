package responsefilter

import (
	"github.com/codeswhat/sockguard/v3/app/internal/route"
	"net/http"
	"testing"
)

// dockerd registers GET /networks/{id:.*} and GET /plugins/{name:.*}/json, so
// a name may contain slashes. The dispatcher has to pick the same redactor for
// those names as for a single-segment one.
func TestModifyResponseRedactsSlashBearingNetworkInspect(t *testing.T) {
	t.Parallel()
	for _, path := range []string{
		"/networks/net-123",
		"/v1.53/networks/team/net",
		"/networks/a/b/c",
	} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			resp := newResponseForTest(t, http.MethodGet, path, `{
				"Name":"team/net",
				"IPAM":{"Config":[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.1"}]},
				"Containers":{"abc123":{"Name":"app","IPv4Address":"172.18.0.5/16"}},
				"Peers":[{"Name":"peer-1","IP":"10.0.0.2"}]
			}`)
			if err := New(Options{RedactNetworkTopology: true}).ModifyResponse(resp); err != nil {
				t.Fatalf("ModifyResponse(%s) error = %v", path, err)
			}
			got := decodeBodyForTest(t, resp)
			if containers, _ := got["Containers"].(map[string]any); len(containers) != 0 {
				t.Fatalf("Containers = %#v, want redacted", got["Containers"])
			}
			if ipam, _ := got["IPAM"].(map[string]any); len(ipam["Config"].([]any)) != 0 {
				t.Fatalf("IPAM.Config = %#v, want redacted", ipam["Config"])
			}
		})
	}
}

func TestModifyResponseRedactsNamespacedPluginInspect(t *testing.T) {
	t.Parallel()
	for _, path := range []string{
		"/plugins/myplugin/json",
		"/v1.53/plugins/vendor/driver/json",
		"/plugins/registry.example.com/team/driver:1.0/json",
	} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			resp := newResponseForTest(t, http.MethodGet, path, `{
				"Name":"vendor/driver",
				"Settings":{
					"Env":["API_KEY=secret"],
					"Mounts":[{"Type":"bind","Source":"/host/plugin-data","Destination":"/data"}]
				}
			}`)
			f := New(Options{RedactContainerEnv: true, RedactMountPaths: true})
			if err := f.ModifyResponse(resp); err != nil {
				t.Fatalf("ModifyResponse(%s) error = %v", path, err)
			}
			settings, _ := decodeBodyForTest(t, resp)["Settings"].(map[string]any)
			env, _ := settings["Env"].([]any)
			if got, _ := env[0].(string); got != "API_KEY=<redacted>" {
				t.Fatalf("Settings.Env[0] = %q, want API_KEY=<redacted>", got)
			}
			mounts, _ := settings["Mounts"].([]any)
			mount, _ := mounts[0].(map[string]any)
			if got, _ := mount["Source"].(string); got != "<redacted>" {
				t.Fatalf("Settings.Mounts[0].Source = %q, want <redacted>", got)
			}
		})
	}
}

func TestIsPluginInspectPathShapes(t *testing.T) {
	t.Parallel()
	for path, want := range map[string]bool{
		"/plugins/name/json":        true,
		"/plugins/vendor/name/json": true,
		"/plugins/json":             false,
		"/plugins/privileges":       false,
		"/plugins/name/disable":     false,
		"/plugins//json":            false,
		"/containers/name/json":     false,
	} {
		if got := pathRoute(path).is(route.KindPlugin, "json"); got != want {
			t.Errorf("plugin inspect route (%q) = %v, want %v", path, got, want)
		}
	}
}
