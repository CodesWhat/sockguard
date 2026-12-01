package visibility

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

func sortedKeys(t *testing.T, raw json.RawMessage) []string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("decode map: %v (%s)", err, raw)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

const swarmNetworkBody = `{"Name":"shared","Id":"n1","Containers":{"c-prod":{"Name":"p"},"c-dev":{"Name":"d"}},
"Services":{"svc-prod":{"VIP":"10.0.0.2","Tasks":[{"Name":"svc-prod.1.x","EndpointID":"e1"}]},"svc-dev":{"VIP":"10.0.0.3","Tasks":[{"Name":"svc-dev.1.y","EndpointID":"e2"}]},"svc-gone":{"Tasks":[]}}}`

func TestNetworkMembershipIsNarrowedWithoutVisibleNetworks(t *testing.T) {
	t.Parallel()
	deps := scopeDeps(
		map[string]map[string]string{"c-prod": {"tier": "prod"}, "c-dev": {"tier": "dev"}},
		map[string]map[string]string{"svc-prod": {"tier": "prod"}, "svc-dev": {"tier": "dev"}},
	)
	opts := Options{VisibleResourceLabels: []string{"tier=prod"}}

	for _, target := range []string{"/networks/shared", "/v1.45/networks/shared?verbose=true"} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			rec := serveScoped(t, opts, deps, http.MethodGet, target, swarmNetworkBody)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d; body %s", rec.Code, rec.Body.String())
			}
			var got map[string]json.RawMessage
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if keys := sortedKeys(t, got["Containers"]); !reflect.DeepEqual(keys, []string{"c-prod"}) {
				t.Errorf("Containers = %v, want only c-prod", keys)
			}
			if keys := sortedKeys(t, got["Services"]); !reflect.DeepEqual(keys, []string{"svc-prod"}) {
				t.Errorf("Services = %v, want only svc-prod", keys)
			}
			if strings.Contains(rec.Body.String(), "svc-dev") || strings.Contains(rec.Body.String(), "10.0.0.3") {
				t.Errorf("hidden service metadata survived: %s", rec.Body.String())
			}
			if rec.Header().Get("Etag") != "" {
				t.Errorf("upstream representation header survived: %v", rec.Header())
			}
		})
	}
}

func TestNetworkListMembershipIsNarrowedWithoutVisibleNetworks(t *testing.T) {
	t.Parallel()
	deps := scopeDeps(
		map[string]map[string]string{"c-prod": {"tier": "prod"}},
		map[string]map[string]string{"svc-prod": {"tier": "prod"}},
	)
	rec := serveScoped(t, Options{VisibleResourceLabels: []string{"tier=prod"}}, deps, http.MethodGet, "/networks", "["+swarmNetworkBody+"]")
	var items []map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &items); err != nil || len(items) != 1 {
		t.Fatalf("decode: %v; body %s", err, rec.Body.String())
	}
	if keys := sortedKeys(t, items[0]["Containers"]); !reflect.DeepEqual(keys, []string{"c-prod"}) {
		t.Errorf("Containers = %v", keys)
	}
	if keys := sortedKeys(t, items[0]["Services"]); !reflect.DeepEqual(keys, []string{"svc-prod"}) {
		t.Errorf("Services = %v", keys)
	}
}

func TestNetworkMembershipNarrowingUnderNamePatternsOnly(t *testing.T) {
	t.Parallel()
	// A patterns-only policy hides containers by name, so the Containers map is
	// cut. It cannot judge services, which the direct service reads also leave
	// unscoped, so the Services map keeps its entries.
	deps := visibilityDeps{
		inspectResourceMeta: func(_ context.Context, _ dockerresource.Kind, id string) (*resourceMeta, bool, error) {
			if id == "c-prod" {
				return &resourceMeta{names: []string{"/web"}}, true, nil
			}
			return &resourceMeta{names: []string{"/db"}}, true, nil
		},
	}
	rec := serveScoped(t, Options{NamePatterns: []string{"web"}}, deps, http.MethodGet, "/networks/shared", swarmNetworkBody)
	var got map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if keys := sortedKeys(t, got["Containers"]); !reflect.DeepEqual(keys, []string{"c-prod"}) {
		t.Errorf("Containers = %v", keys)
	}
	if keys := sortedKeys(t, got["Services"]); len(keys) != 3 {
		t.Errorf("Services = %v, want the unscoped three", keys)
	}
}

func TestNetworkMembershipFailsClosed(t *testing.T) {
	t.Parallel()
	failing := visibilityDeps{inspectResource: func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error) {
		return nil, false, errors.New("daemon down")
	}}
	opts := Options{VisibleResourceLabels: []string{"tier=prod"}}
	for name, body := range map[string]string{
		"lookup error":       `{"Name":"n","Services":{"svc":{}}}`,
		"services not a map": `{"Name":"n","Services":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			deps := failing
			if name == "services not a map" {
				deps = scopeDeps(nil, nil)
			}
			rec := serveScoped(t, opts, deps, http.MethodGet, "/networks/n", body)
			if rec.Code != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502; body %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestLibpodNetworkInspectContainersAreNarrowed(t *testing.T) {
	t.Parallel()
	deps := scopeDeps(map[string]map[string]string{"c-prod": {"tier": "prod"}, "c-dev": {"tier": "dev"}}, nil)
	opts := Options{VisibleResourceLabels: []string{"tier=prod"}}
	body := `{"name":"shared","containers":{"c-prod":{"name":"p"},"c-dev":{"name":"d"}}}`

	rec := serveScoped(t, opts, deps, http.MethodGet, "/v5.0.0/libpod/networks/shared/json", body)
	var one map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &one); err != nil {
		t.Fatalf("decode: %v; body %s", err, rec.Body.String())
	}
	if keys := sortedKeys(t, one["containers"]); !reflect.DeepEqual(keys, []string{"c-prod"}) {
		t.Errorf("containers = %v", keys)
	}

	rec = serveScoped(t, opts, deps, http.MethodGet, "/libpod/networks/shared/json", "["+body+"]")
	var many []map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &many); err != nil || len(many) != 1 {
		t.Fatalf("decode array: %v; body %s", err, rec.Body.String())
	}
	if keys := sortedKeys(t, many[0]["containers"]); !reflect.DeepEqual(keys, []string{"c-prod"}) {
		t.Errorf("array containers = %v", keys)
	}

	rec = serveScoped(t, opts, deps, http.MethodGet, "/libpod/networks/shared/json", `{"containers":[]}`)
	if rec.Code != http.StatusBadGateway {
		t.Errorf("malformed containers status = %d, want 502", rec.Code)
	}
}

func TestNetworkPeersAreEmptiedUnderMembershipNarrowing(t *testing.T) {
	t.Parallel()
	deps := scopeDeps(
		map[string]map[string]string{"c-prod": {"tier": "prod"}},
		map[string]map[string]string{"svc-prod": {"tier": "prod"}},
	)
	opts := Options{VisibleResourceLabels: []string{"tier=prod"}}
	body := `{"Name":"shared","Id":"n1","Containers":{"c-prod":{"Name":"p"}},` +
		`"Peers":[{"Name":"node-hidden-7","IP":"192.0.2.77"}],"Services":{"svc-prod":{"VIP":"10.0.0.2","Tasks":[]}}}`
	for _, target := range []string{"/networks/shared", "/networks/shared?verbose=true", "/libpod/networks/shared/json"} {
		rec := serveScoped(t, opts, deps, http.MethodGet, target, body)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d; body %s", target, rec.Code, rec.Body.String())
		}
		var got map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if string(got["Peers"]) != "[]" {
			t.Errorf("%s: Peers = %s, want []", target, got["Peers"])
		}
		for _, leaked := range []string{"node-hidden-7", "192.0.2.77"} {
			if strings.Contains(rec.Body.String(), leaked) {
				t.Errorf("%s: %q leaked: %s", target, leaked, rec.Body.String())
			}
		}
	}
}
