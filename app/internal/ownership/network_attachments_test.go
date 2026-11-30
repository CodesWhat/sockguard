package ownership

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

const (
	attachInspectBody = `{"Name":"shared","Id":"n1","Labels":{"com.sockguard.owner":"job-123"},"Containers":{` +
		`"c-mine":{"Name":"mine","IPv4Address":"10.0.0.2/24"},` +
		`"c-other":{"Name":"other","IPv4Address":"10.0.0.3/24"},` +
		`"c-unlabeled":{"Name":"bare"},` +
		`"c-gone":{"Name":"gone"}}}`
	attachListBody = `[{"Name":"shared","Id":"n1","Containers":{"c-mine":{"Name":"mine"},"c-other":{"Name":"other"}}},` +
		`{"Name":"empty","Id":"n2","Containers":{}},{"Name":"nil","Id":"n3","Containers":null}]`
)

func attachInspector() *recordingInspector {
	return &recordingInspector{resources: map[string]map[string]inspectResult{
		string(dockerresource.KindNetwork): {
			"shared": ownerLabel("job-123"),
			"n1":     ownerLabel("job-123"),
		},
		string(dockerresource.KindContainer): {
			"c-mine":      ownerLabel("job-123"),
			"c-other":     ownerLabel("job-999"),
			"c-unlabeled": {labels: map[string]string{}, found: true},
		},
	}}
}

func serveAttach(t *testing.T, fi *recordingInspector, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Etag", `"upstream"`)
		_, _ = io.WriteString(w, body)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

func TestNetworkInspectDropsOtherOwnersContainers(t *testing.T) {
	t.Parallel()
	for _, target := range []string{
		"/networks/shared", "/v1.45/networks/shared",
		"/libpod/networks/shared", "/libpod/networks/shared/json",
	} {
		rec := serveAttach(t, attachInspector(), http.MethodGet, target, attachInspectBody)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d: %s", target, rec.Code, rec.Body.String())
		}
		var got struct {
			Name       string
			Containers map[string]json.RawMessage
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Name != "shared" || len(got.Containers) != 1 || got.Containers["c-mine"] == nil {
			t.Errorf("%s: containers = %v, want only the caller's own", target, got.Containers)
		}
		for _, leaked := range []string{"c-other", "other", "c-unlabeled", "c-gone", "10.0.0.3"} {
			if strings.Contains(rec.Body.String(), leaked) {
				t.Errorf("%s: %q leaked: %s", target, leaked, rec.Body.String())
			}
		}
		if rec.Header().Get("Etag") != "" {
			t.Errorf("%s: upstream representation header survived: %v", target, rec.Header())
		}
	}
}

func TestNetworkListDropsOtherOwnersContainers(t *testing.T) {
	t.Parallel()
	for _, target := range []string{"/networks", "/libpod/networks/json"} {
		rec := serveAttach(t, attachInspector(), http.MethodGet, target, attachListBody)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d: %s", target, rec.Code, rec.Body.String())
		}
		var got []struct {
			Name       string
			Containers map[string]json.RawMessage
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if len(got) != 3 || len(got[0].Containers) != 1 || got[0].Containers["c-mine"] == nil || len(got[1].Containers) != 0 {
			t.Errorf("%s: list = %+v", target, got)
		}
		if strings.Contains(rec.Body.String(), "c-other") {
			t.Errorf("%s: other owner's container leaked: %s", target, rec.Body.String())
		}
	}
}

func TestNetworkLibpodAttachmentShapes(t *testing.T) {
	t.Parallel()
	body := `{"name":"shared","containers":[{"id":"c-mine"},{"id":"c-other"},{}]}`
	rec := serveAttach(t, attachInspector(), http.MethodGet, "/libpod/networks/shared/json", body)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "c-other") || !strings.Contains(rec.Body.String(), "c-mine") {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestNetworkAttachmentsFailClosed(t *testing.T) {
	t.Parallel()
	failing := attachInspector()
	failing.resources[string(dockerresource.KindContainer)]["c-other"] = inspectResult{err: errors.New("daemon down")}
	for name, tc := range map[string]struct {
		fi   *recordingInspector
		body string
	}{
		"lookup error":     {failing, attachInspectBody},
		"not json":         {attachInspector(), `not json`},
		"empty body":       {attachInspector(), ``},
		"malformed map":    {attachInspector(), `{"Containers":"oops"}`},
		"malformed list":   {attachInspector(), `{"Containers":[1]}`},
		"truncated object": {attachInspector(), `{"Containers":{"c-other":`},
	} {
		rec := serveAttach(t, tc.fi, http.MethodGet, "/networks/shared", tc.body)
		if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "c-other") {
			t.Errorf("%s: status = %d body = %s, want a fail-closed 502", name, rec.Code, rec.Body.String())
		}
	}
}

func TestNetworkAttachmentFilterLeavesErrorsAndOtherRoutesAlone(t *testing.T) {
	t.Parallel()
	// A non-2xx daemon answer is forwarded as is.
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	fi := attachInspector()
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"message":"network not found"}`)
	}))
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, httptest.NewRequest(http.MethodGet, "/networks/shared", nil))
	if out.Code != http.StatusNotFound || !strings.Contains(out.Body.String(), "network not found") {
		t.Fatalf("status = %d body = %s", out.Code, out.Body.String())
	}
	// Requests for another kind of resource are not rewritten.
	if isNetworkAttachmentRead(http.MethodGet, "/containers/json") || isNetworkAttachmentRead(http.MethodPost, "/networks/shared") ||
		isNetworkAttachmentRead(http.MethodGet, "/libpod/networks/shared/connect") {
		t.Fatal("isNetworkAttachmentRead matched a route that carries no attachment map")
	}
}

const attachSwarmBody = `{"Name":"shared","Id":"n1","Containers":{"c-mine":{"Name":"mine"}},` +
	`"Peers":[{"Name":"node-other-9","IP":"192.0.2.99"}],` +
	`"Services":{` +
	`"svc-mine":{"VIP":"10.0.0.2/24","Ports":[],"LocalLBIndex":1,"Tasks":[{"Name":"svc-mine.1.a","EndpointID":"ep-mine","EndpointIP":"10.0.0.5","Info":{}}]},` +
	`"svc-other":{"VIP":"10.0.0.3/24","Ports":[],"LocalLBIndex":2,"Tasks":[{"Name":"svc-other.1.b","EndpointID":"ep-other","EndpointIP":"10.0.0.6","Info":{}}]},` +
	`"shared-endpoint":{"VIP":"10.0.0.4/24","Tasks":[]}}}`

func TestNetworkInspectDropsOtherOwnersServicesAndPeers(t *testing.T) {
	t.Parallel()
	fi := attachInspector()
	fi.resources[string(dockerresource.KindService)] = map[string]inspectResult{
		"svc-mine":  ownerLabel("job-123"),
		"svc-other": ownerLabel("job-999"),
	}
	for _, target := range []string{"/networks/shared?verbose=true", "/v1.45/networks/shared", "/libpod/networks/shared/json"} {
		rec := serveAttach(t, fi, http.MethodGet, target, attachSwarmBody)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d: %s", target, rec.Code, rec.Body.String())
		}
		var got struct {
			Services map[string]json.RawMessage
			Peers    []json.RawMessage
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Services) != 1 || got.Services["svc-mine"] == nil {
			t.Errorf("%s: Services = %v, want only svc-mine", target, got.Services)
		}
		if len(got.Peers) != 0 {
			t.Errorf("%s: Peers = %v, want empty", target, got.Peers)
		}
		for _, leaked := range []string{"svc-other", "ep-other", "10.0.0.3", "10.0.0.6", "shared-endpoint", "node-other-9", "192.0.2.99"} {
			if strings.Contains(rec.Body.String(), leaked) {
				t.Errorf("%s: %q leaked: %s", target, leaked, rec.Body.String())
			}
		}
	}
}

func TestNetworkListDropsOtherOwnersServicesAndPeers(t *testing.T) {
	t.Parallel()
	fi := attachInspector()
	fi.resources[string(dockerresource.KindService)] = map[string]inspectResult{
		"svc-mine":  ownerLabel("job-123"),
		"svc-other": ownerLabel("job-999"),
	}
	rec := serveAttach(t, fi, http.MethodGet, "/networks", "["+attachSwarmBody+"]")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	for _, leaked := range []string{"svc-other", "ep-other", "node-other-9"} {
		if strings.Contains(rec.Body.String(), leaked) {
			t.Errorf("%q leaked: %s", leaked, rec.Body.String())
		}
	}
}

func TestNetworkServiceLookupFailureFailsClosed(t *testing.T) {
	t.Parallel()
	fi := attachInspector()
	fi.resources[string(dockerresource.KindService)] = map[string]inspectResult{
		"svc-mine":  ownerLabel("job-123"),
		"svc-other": {err: errors.New("daemon down")},
	}
	rec := serveAttach(t, fi, http.MethodGet, "/networks/shared", attachSwarmBody)
	if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "svc-other") {
		t.Fatalf("status = %d body = %s, want a fail-closed 502", rec.Code, rec.Body.String())
	}
}
