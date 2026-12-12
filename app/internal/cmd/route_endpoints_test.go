package cmd

import (
	"slices"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

func tableRows() map[string]route.Entry {
	rows := map[string]route.Entry{}
	for _, e := range route.Entries() {
		rows[rowKey(e)] = e
	}
	return rows
}

// TestEndpointListOverridesNameRealRows keeps each hand-written override tied
// to a table row it still applies to, so a renamed or reclassified route cannot
// leave a dead entry behind.
func TestEndpointListOverridesNameRealRows(t *testing.T) {
	rows := tableRows()
	for key := range exfilNotProbed {
		e, ok := rows[key]
		if !ok {
			t.Errorf("exfilNotProbed[%q] is not a table row", key)
		} else if e.Effect != route.EffectExfil {
			t.Errorf("exfilNotProbed[%q] is not an exfil route; drop the entry", key)
		}
	}
	for key := range tunnelNotProbed {
		e, ok := rows[key]
		if !ok {
			t.Errorf("tunnelNotProbed[%q] is not a table row", key)
		} else if e.Hook != route.HookBuildkitTunnel {
			t.Errorf("tunnelNotProbed[%q] has no tunnel hook; drop the entry", key)
		}
	}
	for key := range legacySegmentShape {
		e, ok := rows[key]
		if !ok {
			t.Errorf("legacySegmentShape[%q] is not a table row", key)
		} else if e.Name != route.NameGreedy || !e.BodySensitive {
			t.Errorf("legacySegmentShape[%q] is not a greedy body-sensitive route; drop the entry", key)
		}
	}
	for key := range pathExclusions {
		if _, ok := rows[key]; !ok {
			t.Errorf("pathExclusions[%q] is not a table row", key)
		}
	}
}

func TestDerivedEndpointLists(t *testing.T) {
	find := func(method, path string) (bodySensitiveWriteEndpoint, bool) {
		for _, e := range bodySensitiveWriteEndpoints {
			if e.method == method && e.path == path {
				return e, true
			}
		}
		return bodySensitiveWriteEndpoint{}, false
	}

	t.Run("body-sensitive list", func(t *testing.T) {
		for _, tc := range []struct {
			method, path string
			shape        catalogIdentifierShape
			exclusions   int
		}{
			{"POST", "/containers/sockguard-test/exec", catalogIdentifierPath, 0},
			{"POST", "/libpod/containers/sockguard-test/exec", catalogIdentifierSegment, 0},
			// Greedy in moby, spelled as a path.
			{"POST", "/containers/sockguard-test/update", catalogIdentifierPath, 0},
			// Greedy in moby, spelled as one segment on purpose; see legacySegmentShape.
			{"POST", "/exec/sockguard-test/start", catalogIdentifierSegment, 0},
			{"POST", "/libpod/images/scp/sockguard-test", catalogIdentifierRoutePath, 6},
			{"POST", "/libpod/manifests/sockguard-test", catalogIdentifierPath, 1},
			// Not in the catalog or the table, added by hand.
			{"POST", "/containers/sockguard-test/checkpoints", catalogIdentifierPath, 0},
		} {
			e, ok := find(tc.method, tc.path)
			if !ok {
				t.Errorf("%s %s is not on the list", tc.method, tc.path)
				continue
			}
			if e.identifierShape != tc.shape || len(e.exclusions) != tc.exclusions {
				t.Errorf("%s %s: shape %d with %d exclusions, want %d with %d", tc.method, tc.path, e.identifierShape, len(e.exclusions), tc.shape, tc.exclusions)
			}
		}
		if _, ok := find("POST", "/containers/sockguard-test/start"); ok {
			t.Error("a lifecycle verb is on the body-sensitive list")
		}
	})

	t.Run("exfil list", func(t *testing.T) {
		has := func(method, path string) bool {
			return slices.ContainsFunc(sensitiveExfilEndpoints, func(e sensitiveExfilEndpoint) bool {
				return e.method == method && e.path == path
			})
		}
		for _, want := range [][2]string{
			{"GET", "/containers/sockguard-test/logs"},
			{"GET", "/debug/pprof"},
			{"GET", "/debug/pprof/sockguard-test"},
			{"GET", "/containers/sockguard-test/checkpoints"},
			{"POST", "/libpod/autoupdate"},
		} {
			if !has(want[0], want[1]) {
				t.Errorf("%s %s is not on the exfil list", want[0], want[1])
			}
		}
		for _, absent := range [][2]string{{"GET", "/debug/pprof/cmdline"}, {"POST", "/libpod/artifacts/sockguard-test/push"}} {
			if has(absent[0], absent[1]) {
				t.Errorf("%s %s is on the exfil list, but it is recorded as not probed", absent[0], absent[1])
			}
		}
	})

	t.Run("tunnel list", func(t *testing.T) {
		var got []string
		for _, e := range buildkitTunnelEndpoints {
			got = append(got, e.method+" "+e.path)
		}
		slices.Sort(got)
		want := []string{"POST /grpc", "POST /moby.buildkit.v1.Control/Solve", "POST /session"}
		if !slices.Equal(got, want) {
			t.Errorf("tunnel list = %v, want %v", got, want)
		}
	})
}

func TestCatalogSample(t *testing.T) {
	for pattern, want := range map[string]string{
		"/containers/{name:.*}/exec": "/containers/sockguard-test/exec",
		"/debug/pprof/":              "/debug/pprof",
		"/libpod/manifests/{name:.*}/registry/{destination:.*}": "/libpod/manifests/sockguard-test/registry/sockguard-test",
		"/images/get": "/images/get",
	} {
		if got := catalogSample(pattern); got != want {
			t.Errorf("catalogSample(%q) = %q, want %q", pattern, got, want)
		}
	}
}
