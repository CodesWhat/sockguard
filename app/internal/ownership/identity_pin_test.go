package ownership

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

const (
	pinOwnedID = "5555555555555555555555555555555555555555555555555555555555555555"
	pinOtherID = "6666666666666666666666666666666666666666666666666666666666666666"
)

// queueDaemon answers inspects from a per-path queue, so a test can make a name
// resolve to one container on the owner check and another on any later lookup.
type queueDaemon struct {
	mu      sync.Mutex
	queues  map[string][]string
	lookups []string
}

func (d *queueDaemon) RoundTrip(r *http.Request) (*http.Response, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	path := r.URL.EscapedPath()
	d.lookups = append(d.lookups, path)
	status, body := http.StatusNotFound, `{"message":"no such object"}`
	if q := d.queues[path]; len(q) > 0 {
		status, body = http.StatusOK, q[0]
		if len(q) > 1 {
			d.queues[path] = q[1:]
		}
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    r,
	}, nil
}

func ownedContainer(id, owner string) string {
	return `{"Id":"` + id + `","Name":"/web","Config":{"Labels":{"com.sockguard.owner":"` + owner + `"}}}`
}

type ownedOutcome struct {
	status   int
	body     string
	reached  bool
	gotPath  string
	gotQuery string
	gotNorm  string
}

func serveOwned(t *testing.T, daemon *queueDaemon, method, target string) ownedOutcome {
	t.Helper()
	var out ownedOutcome
	meta := &logging.RequestMeta{}
	req := httptest.NewRequest(method, target, nil)
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	meta.NormPath = filter.NormalizePath(req.URL.Path)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out.reached = true
		out.gotPath = r.URL.Path
		out.gotQuery = r.URL.RawQuery
		out.gotNorm = meta.NormPath
		w.WriteHeader(http.StatusNoContent)
	})
	rec := httptest.NewRecorder()
	MiddlewareWithRoundTripper(daemon, testLogger(), Options{Owner: "job-123", LabelKey: "com.sockguard.owner"})(next).ServeHTTP(rec, req)
	out.status = rec.Code
	out.body = rec.Body.String()
	return out
}

func TestOwnershipPinsContainerLifecycleToInspectedID(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		method   string
		target   string
		wantPath string
		wantQry  string
	}{
		{"start", http.MethodPost, "/containers/web/start", "/containers/" + pinOwnedID + "/start", ""},
		{"stop with query", http.MethodPost, "/containers/web/stop?t=5", "/containers/" + pinOwnedID + "/stop", "t=5"},
		{"kill versioned", http.MethodPost, "/v1.45/containers/web/kill", "/v1.45/containers/" + pinOwnedID + "/kill", ""},
		{"delete", http.MethodDelete, "/containers/web?force=true", "/containers/" + pinOwnedID, "force=true"},
		{"delete with link=false", http.MethodDelete, "/containers/web?link=false", "/containers/" + pinOwnedID, "link=false"},
		{"rename", http.MethodPost, "/containers/web/rename?name=x", "/containers/" + pinOwnedID + "/rename", "name=x"},
		{"libpod start", http.MethodPost, "/v5.0.0/libpod/containers/web/start", "/v5.0.0/libpod/containers/" + pinOwnedID + "/start", ""},
		{"libpod delete", http.MethodDelete, "/libpod/containers/web", "/libpod/containers/" + pinOwnedID, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			daemon := &queueDaemon{queues: map[string][]string{"/containers/web/json": {ownedContainer(pinOwnedID, "job-123")}}}
			out := serveOwned(t, daemon, tt.method, tt.target)
			if !out.reached || out.status != http.StatusNoContent {
				t.Fatalf("status = %d reached = %v; body: %s", out.status, out.reached, out.body)
			}
			if out.gotPath != tt.wantPath || out.gotQuery != tt.wantQry {
				t.Fatalf("forwarded %q?%q, want %q?%q", out.gotPath, out.gotQuery, tt.wantPath, tt.wantQry)
			}
			if want := filter.NormalizePath(tt.wantPath); out.gotNorm != want {
				t.Fatalf("meta NormPath = %q, want %q", out.gotNorm, want)
			}
		})
	}
}

// TestOwnershipActionFollowsInspectedContainerWhenNameMoves is the race: the
// name resolves to the caller's container on the owner check and to another
// owner's container afterwards. The forwarded action must name the first.
func TestOwnershipActionFollowsInspectedContainerWhenNameMoves(t *testing.T) {
	t.Parallel()
	daemon := &queueDaemon{queues: map[string][]string{"/containers/web/json": {
		ownedContainer(pinOwnedID, "job-123"),
		ownedContainer(pinOtherID, "someone-else"),
	}}}
	out := serveOwned(t, daemon, http.MethodPost, "/containers/web/stop")
	if !out.reached || out.gotPath != "/containers/"+pinOwnedID+"/stop" {
		t.Fatalf("reached = %v forwarded %q; want the owned container's ID", out.reached, out.gotPath)
	}
	if strings.Contains(out.gotPath, "web") || strings.Contains(out.gotPath, pinOtherID) {
		t.Fatalf("forwarded path %q still depends on the mutable name", out.gotPath)
	}
}

func TestOwnershipDeleteLinkKeepsTheNameForTheDaemon(t *testing.T) {
	t.Parallel()
	// DELETE ?link=true removes a link alias, not the container. Forwarding the
	// ID would delete it instead, so the name stays as sent. Docker reads the
	// key case-sensitively, so only the exact lowercase spelling counts.
	for _, query := range []string{"link=true", "link=1", "force=true&link=T", "link=bogus"} {
		t.Run(query, func(t *testing.T) {
			t.Parallel()
			daemon := &queueDaemon{queues: map[string][]string{"/containers/web/json": {ownedContainer(pinOwnedID, "job-123")}}}
			out := serveOwned(t, daemon, http.MethodDelete, "/containers/web?"+query)
			if !out.reached || out.gotPath != "/containers/web" {
				t.Fatalf("reached = %v forwarded %q, want /containers/web unchanged", out.reached, out.gotPath)
			}
		})
	}
}

// dockerd ignores a link key in any other case and deletes the container by
// name, so those spellings must still be bound to the inspected ID.
func TestOwnershipDeletePinsOtherSpellingsOfLink(t *testing.T) {
	t.Parallel()
	for _, query := range []string{"LINK=true", "Link=1", "force=true&Link=T", "link=", "link=no", "link=none", "link=NO", "link=false", "link=0"} {
		t.Run(query, func(t *testing.T) {
			t.Parallel()
			daemon := &queueDaemon{queues: map[string][]string{"/containers/web/json": {ownedContainer(pinOwnedID, "job-123")}}}
			out := serveOwned(t, daemon, http.MethodDelete, "/containers/web?"+query)
			if want := "/containers/" + pinOwnedID; out.gotPath != want {
				t.Fatalf("reached = %v forwarded %q (status %d), want %q", out.reached, out.gotPath, out.status, want)
			}
		})
	}
}

func TestOwnershipLeavesIDReferencedContainerAlone(t *testing.T) {
	t.Parallel()
	daemon := &queueDaemon{queues: map[string][]string{"/containers/" + pinOwnedID + "/json": {ownedContainer(pinOwnedID, "job-123")}}}
	out := serveOwned(t, daemon, http.MethodPost, "/containers/"+pinOwnedID+"/start")
	if !out.reached || out.gotPath != "/containers/"+pinOwnedID+"/start" {
		t.Fatalf("reached = %v forwarded %q, want the path unchanged", out.reached, out.gotPath)
	}
}

func TestOwnershipRefusesContainerActionWithoutUsableIdentity(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		body string
	}{
		{"no ID", `{"Name":"/web","Config":{"Labels":{"com.sockguard.owner":"job-123"}}}`},
		{"ID that is not a path segment", `{"Id":"../x","Config":{"Labels":{"com.sockguard.owner":"job-123"}}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			daemon := &queueDaemon{queues: map[string][]string{"/containers/web/json": {tt.body}}}
			out := serveOwned(t, daemon, http.MethodPost, "/containers/web/start")
			if out.reached || out.status != http.StatusBadGateway {
				t.Fatalf("status = %d reached = %v; want 502 and no forward; body: %s", out.status, out.reached, out.body)
			}
			if !strings.Contains(out.body, identityUnavailableMessage) {
				t.Fatalf("body = %q, want %q", out.body, identityUnavailableMessage)
			}
		})
	}
}

// Saving by image ID drops RepoTags, so the export forwards the references as
// submitted. The owner check in front of it still refuses a foreign image.
func TestOwnershipLibpodImageExportForwardsSubmittedReferences(t *testing.T) {
	t.Parallel()
	imageBody := func(owner string) string {
		return `{"Id":"sha256:7777777777777777777777777777777777777777777777777777777777777777","RepoTags":["app:latest"],"Config":{"Labels":{"com.sockguard.owner":"` + owner + `"}}}`
	}
	t.Run("owned image keeps its tag", func(t *testing.T) {
		t.Parallel()
		daemon := &queueDaemon{queues: map[string][]string{"/images/app:latest/json": {imageBody("job-123")}}}
		out := serveOwned(t, daemon, http.MethodGet, "/libpod/images/export?references=app:latest&compress=true")
		if !out.reached {
			t.Fatalf("not forwarded: status %d body %s", out.status, out.body)
		}
		if want := "references=app:latest&compress=true"; out.gotQuery != want {
			t.Fatalf("forwarded query = %q, want %q", out.gotQuery, want)
		}
	})
	t.Run("foreign image is refused", func(t *testing.T) {
		t.Parallel()
		daemon := &queueDaemon{queues: map[string][]string{"/images/app:latest/json": {imageBody("someone-else")}}}
		out := serveOwned(t, daemon, http.MethodGet, "/libpod/images/export?references=app:latest")
		if out.reached || (out.status != http.StatusForbidden && out.status != http.StatusNotFound) {
			t.Fatalf("status = %d reached = %v; want a local denial and no forward", out.status, out.reached)
		}
	})
}

func TestOwnershipMissingContainerIsNotForwardedByName(t *testing.T) {
	t.Parallel()
	// A name the daemon cannot resolve now could resolve to someone else's
	// container by the time a forwarded request arrives, so it is never sent on
	// by name.
	out := serveOwned(t, &queueDaemon{}, http.MethodPost, "/containers/web/start")
	if out.reached {
		t.Fatalf("missing container was forwarded as %q (status %d)", out.gotPath, out.status)
	}
	if out.status != http.StatusNotFound && out.status != http.StatusForbidden {
		t.Fatalf("status = %d, want a local denial; body: %s", out.status, out.body)
	}
}

// TestOwnershipPinRefreshesCachedRouteMatch checks that the route match cached
// on the request metadata follows the pinned path. A stale match would slice
// the new, longer path at the old name's offsets and return a truncated ID.
func TestOwnershipPinRefreshesCachedRouteMatch(t *testing.T) {
	t.Parallel()
	daemon := &queueDaemon{queues: map[string][]string{"/containers/web/json": {ownedContainer(pinOwnedID, "job-123")}}}
	meta := &logging.RequestMeta{}
	req := httptest.NewRequest(http.MethodGet, "/containers/web/logs", nil)
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	meta.SetNormPath(req.Method, filter.NormalizePath(req.URL.Path))
	var gotName string
	var found bool
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		found = meta.RouteFound
		gotName = meta.Route.Name(meta.NormPath)
		w.WriteHeader(http.StatusNoContent)
	})
	rec := httptest.NewRecorder()
	MiddlewareWithRoundTripper(daemon, testLogger(), Options{Owner: "job-123", LabelKey: "com.sockguard.owner"})(next).ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d; body: %s", rec.Code, rec.Body.String())
	}
	if !found || gotName != pinOwnedID {
		t.Fatalf("route found = %v name = %q, want the full pinned ID %q", found, gotName, pinOwnedID)
	}
}
