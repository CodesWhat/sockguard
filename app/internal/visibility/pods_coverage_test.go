package visibility

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

func TestPodReadsFailClosedOnMalformedBodies(t *testing.T) {
	t.Parallel()
	const inspect = "/libpod/pods/pod1/json"
	const list = "/libpod/pods/json"
	tests := []struct {
		name   string
		target string
		body   string
	}{
		{"inspect not json", inspect, `not json`},
		{"inspect not object", inspect, `[1]`},
		{"inspect infra not string", inspect, `{"InfraContainerID":5}`},
		{"inspect containers not array", inspect, `{"Containers":{"a":1}}`},
		{"inspect member not object", inspect, `{"Containers":[5]}`},
		{"list empty body", list, ``},
		{"list not array", list, `{"Id":"pod1"}`},
		{"list item not object", list, `[5]`},
		{"list infra not string", list, `[{"InfraId":5}]`},
		{"list never closed", list, `[{"Id":"pod1"}`},
		{"list trailing bytes", list, `[{"Id":"pod1"}] []`},
		{"list trailing garbage", list, `[{"Id":"pod1"}] x`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec := serveNetworkRead(t, Options{VisibleResourceLabels: []string{"v=1"}}, podDeps(false), http.StatusOK, tt.body, http.MethodGet, tt.target, nil)
			if rec.Code != http.StatusBadGateway {
				t.Fatalf("status = %d body = %s, want fail-closed 502", rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "pod1") {
				t.Errorf("malformed upstream body leaked: %s", rec.Body.String())
			}
		})
	}
}

func TestPodReadsSkipEmptyAndNullReferences(t *testing.T) {
	t.Parallel()
	body := `{"Id":"pod1","InfraContainerID":null,"Containers":[{"Id":""},{"Name":"anon"},{"Id":"c-web"}]}`
	rec := serveNetworkRead(t, Options{VisibleResourceLabels: []string{"v=1"}}, podDeps(true), http.StatusOK, body, http.MethodGet, "/libpod/pods/pod1/json", nil)
	// c-web forces a lookup, which fails closed; the empty-ID members must not.
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 from the c-web lookup", rec.Code)
	}

	body = `{"Id":"pod1","InfraContainerID":"","Containers":[{"Id":""},{"Name":"anon"}]}`
	rec = serveNetworkRead(t, Options{VisibleResourceLabels: []string{"v=1"}}, podDeps(true), http.StatusOK, body, http.MethodGet, "/libpod/pods/pod1/json", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"Containers":[]`) {
		t.Fatalf("status = %d body = %s, want empty-ID members dropped without a lookup", rec.Code, rec.Body.String())
	}

	list := `[{"Id":"pod1","InfraId":""}]`
	rec = serveNetworkRead(t, Options{VisibleResourceLabels: []string{"v=1"}}, podDeps(true), http.StatusOK, list, http.MethodGet, "/libpod/pods/json", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestPodInfraLookupErrorFailsClosed(t *testing.T) {
	t.Parallel()
	deps := visibilityDeps{
		inspectResource: func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error) {
			return nil, false, errors.New("daemon unavailable")
		},
	}
	rec := serveNetworkRead(t, Options{VisibleResourceLabels: []string{"v=1"}}, deps, http.StatusOK, `{"InfraContainerID":"x"}`, http.MethodGet, "/libpod/pods/pod1/json", nil)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
}
