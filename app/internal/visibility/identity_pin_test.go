package visibility

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

const (
	pinVisibleID = "1111111111111111111111111111111111111111111111111111111111111111"
	pinHiddenID  = "2222222222222222222222222222222222222222222222222222222222222222"
)

// pinDaemon answers the inspect calls a visibility policy makes. Each inspect
// of a name returns the next resolution queued for it, which lets a test move a
// name onto a hidden resource after the first lookup, the way a concurrent
// create or retag would.
type pinDaemon struct {
	mu          sync.Mutex
	resolutions map[string][]string // request path -> response bodies, consumed in order
	inspected   []string
}

func (d *pinDaemon) RoundTrip(r *http.Request) (*http.Response, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	path := r.URL.EscapedPath()
	d.inspected = append(d.inspected, path)
	queue := d.resolutions[path]
	status, body := http.StatusNotFound, `{"message":"no such resource"}`
	if len(queue) > 0 {
		status, body = http.StatusOK, queue[0]
		if len(queue) > 1 {
			d.resolutions[path] = queue[1:]
		}
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    r,
	}, nil
}

func pinContainerBody(id string, labels string) string {
	return `{"Id":"` + id + `","Name":"/web","Config":{"Image":"app","Labels":` + labels + `}}`
}

func pinImageBody(id string, labels string) string {
	return `{"Id":"sha256:` + id + `","RepoTags":["app:latest"],"Config":{"Labels":` + labels + `}}`
}

func pinSecretBody(id string, labels string) string {
	return `{"ID":"` + id + `","Spec":{"Name":"db","Labels":` + labels + `}}`
}

type pinOutcome struct {
	status    int
	body      string
	reached   bool
	gotPath   string
	gotQuery  string
	gotNorm   string
	inspected []string
}

func servePinned(t *testing.T, daemon *pinDaemon, opts Options, method, target string) pinOutcome {
	t.Helper()
	var out pinOutcome
	meta := &logging.RequestMeta{}
	req := httptest.NewRequest(method, target, nil)
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	meta.NormPath = normalizedPathForRequest(httptest.NewRecorder(), req)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out.reached = true
		out.gotPath = r.URL.Path
		out.gotQuery = r.URL.RawQuery
		out.gotNorm = meta.NormPath
		w.WriteHeader(http.StatusNoContent)
	})
	rec := httptest.NewRecorder()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	MiddlewareWithRoundTripper(daemon, logger, opts)(next).ServeHTTP(rec, req)
	out.status = rec.Code
	out.body = rec.Body.String()
	out.inspected = daemon.inspected
	return out
}

func TestVisibilityPinsApprovedReadsToInspectedIdentity(t *testing.T) {
	t.Parallel()
	visible := `{"env":"prod"}`
	tests := []struct {
		name      string
		target    string
		resolve   map[string][]string
		wantPath  string
		wantQuery string
	}{
		{
			name:     "container logs by name",
			target:   "/containers/web/logs?tail=5",
			resolve:  map[string][]string{"/containers/web/json": {pinContainerBody(pinVisibleID, visible)}},
			wantPath: "/containers/" + pinVisibleID + "/logs", wantQuery: "tail=5",
		},
		{
			name:     "versioned container inspect keeps the version",
			target:   "/v1.45/containers/web/json",
			resolve:  map[string][]string{"/containers/web/json": {pinContainerBody(pinVisibleID, visible)}},
			wantPath: "/v1.45/containers/" + pinVisibleID + "/json",
		},
		{
			name:     "libpod container logs",
			target:   "/libpod/containers/web/logs",
			resolve:  map[string][]string{"/containers/web/json": {pinContainerBody(pinVisibleID, visible)}},
			wantPath: "/libpod/containers/" + pinVisibleID + "/logs",
		},
		{
			name:     "image history by tag",
			target:   "/images/registry.io/team/app:latest/history",
			resolve:  map[string][]string{"/images/registry.io%2Fteam%2Fapp:latest/json": {pinImageBody(pinVisibleID, visible)}},
			wantPath: "/images/sha256:" + pinVisibleID + "/history",
		},
		{
			name:     "secret inspect",
			target:   "/secrets/db",
			resolve:  map[string][]string{"/secrets/db": {pinSecretBody("abc123", visible)}},
			wantPath: "/secrets/abc123",
		},
		{
			name:     "libpod secret inspect",
			target:   "/libpod/secrets/db/json",
			resolve:  map[string][]string{"/secrets/db": {pinSecretBody("abc123", visible)}},
			wantPath: "/libpod/secrets/abc123/json",
		},
		{
			name:     "already the ID",
			target:   "/containers/" + pinVisibleID + "/json",
			resolve:  map[string][]string{"/containers/" + pinVisibleID + "/json": {pinContainerBody(pinVisibleID, visible)}},
			wantPath: "/containers/" + pinVisibleID + "/json",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			daemon := &pinDaemon{resolutions: tt.resolve}
			out := servePinned(t, daemon, Options{VisibleResourceLabels: []string{"env=prod"}}, http.MethodGet, tt.target)
			if out.status != http.StatusNoContent || !out.reached {
				t.Fatalf("status = %d reached = %v; body: %s", out.status, out.reached, out.body)
			}
			if out.gotPath != tt.wantPath || out.gotQuery != tt.wantQuery {
				t.Fatalf("forwarded %q?%q, want %q?%q", out.gotPath, out.gotQuery, tt.wantPath, tt.wantQuery)
			}
			if want := filter.NormalizePath(tt.wantPath); out.gotNorm != want {
				t.Fatalf("meta NormPath = %q, want %q", out.gotNorm, want)
			}
			if len(out.inspected) != 1 {
				t.Fatalf("daemon was asked %d times, want one inspect: %v", len(out.inspected), out.inspected)
			}
		})
	}
}

// TestVisibilityReadFollowsInspectedResourceWhenNameMoves is the race itself:
// the name resolves to a visible container on the policy's lookup and to a
// hidden one on any later lookup. The forwarded read must name the first.
func TestVisibilityReadFollowsInspectedResourceWhenNameMoves(t *testing.T) {
	t.Parallel()
	daemon := &pinDaemon{resolutions: map[string][]string{
		"/containers/web/json": {
			pinContainerBody(pinVisibleID, `{"env":"prod"}`),
			pinContainerBody(pinHiddenID, `{"env":"secret"}`),
		},
	}}
	out := servePinned(t, daemon, Options{VisibleResourceLabels: []string{"env=prod"}}, http.MethodGet, "/containers/web/logs")
	if !out.reached || out.gotPath != "/containers/"+pinVisibleID+"/logs" {
		t.Fatalf("reached = %v, forwarded %q; want the visible container's ID", out.reached, out.gotPath)
	}
	if strings.Contains(out.gotPath, "web") || strings.Contains(out.gotPath, pinHiddenID) {
		t.Fatalf("forwarded path %q still depends on the mutable name", out.gotPath)
	}
}

func TestVisibilityMissingResourceIsAnsweredNotForwarded(t *testing.T) {
	t.Parallel()
	for _, target := range []string{
		"/containers/web/json",
		"/libpod/containers/web/exists",
		"/images/app:latest/json",
		"/secrets/db",
	} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			out := servePinned(t, &pinDaemon{}, Options{VisibleResourceLabels: []string{"env=prod"}}, http.MethodGet, target)
			if out.status != http.StatusNotFound || out.reached {
				t.Fatalf("status = %d reached = %v; want a local 404 and no forward", out.status, out.reached)
			}
			if !strings.Contains(out.body, "resource not found") {
				t.Fatalf("body = %q, want the same message a hidden resource gets", out.body)
			}
		})
	}
}

func TestVisibilityRefusesApprovedReadWithoutUsableIdentity(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		body string
	}{
		{"no ID in the inspect", `{"Name":"/web","Config":{"Labels":{"env":"prod"}}}`},
		{"ID that is not a path segment", `{"Id":"../../etc","Config":{"Labels":{"env":"prod"}}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			daemon := &pinDaemon{resolutions: map[string][]string{"/containers/web/json": {tt.body}}}
			out := servePinned(t, daemon, Options{VisibleResourceLabels: []string{"env=prod"}}, http.MethodGet, "/containers/web/logs")
			if out.status != http.StatusBadGateway || out.reached {
				t.Fatalf("status = %d reached = %v; want 502 and no forward; body: %s", out.status, out.reached, out.body)
			}
		})
	}
}

func TestVisibilityLeavesReadsAlonePolicyNeverInspected(t *testing.T) {
	t.Parallel()
	// A policy with only a name pattern has no axis for secrets, so nothing was
	// decided about this one and there is no identity to bind.
	out := servePinned(t, &pinDaemon{}, Options{NamePatterns: []string{"web-*"}}, http.MethodGet, "/secrets/db")
	if out.status != http.StatusNoContent || out.gotPath != "/secrets/db" || len(out.inspected) != 0 {
		t.Fatalf("status = %d path = %q inspected = %v; want an unchanged forward", out.status, out.gotPath, out.inspected)
	}
}

// Saving by image ID produces an archive with no RepoTags, so the save and
// export routes forward the reference as submitted. The visibility inspect
// still runs in front of them.
func TestVisibilityImageSaveForwardsSubmittedReference(t *testing.T) {
	t.Parallel()
	otherID := "3333333333333333333333333333333333333333333333333333333333333333"
	tests := []struct {
		name      string
		target    string
		resolve   map[string][]string
		wantPath  string
		wantQuery string
	}{
		{
			name:     "libpod image save",
			target:   "/libpod/images/app:latest/get",
			resolve:  map[string][]string{"/images/app:latest/json": {pinImageBody(pinVisibleID, `{"env":"prod"}`)}},
			wantPath: "/libpod/images/app:latest/get",
		},
		{
			name:   "libpod batch export",
			target: "/libpod/images/export?references=app:latest&references=db:1&compress=true",
			resolve: map[string][]string{
				"/images/app:latest/json": {pinImageBody(pinVisibleID, `{"env":"prod"}`)},
				"/images/db:1/json":       {pinImageBody(otherID, `{"env":"prod"}`)},
			},
			wantPath:  "/libpod/images/export",
			wantQuery: "references=app:latest&references=db:1&compress=true",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			daemon := &pinDaemon{resolutions: tt.resolve}
			out := servePinned(t, daemon, Options{VisibleResourceLabels: []string{"env=prod"}}, http.MethodGet, tt.target)
			if !out.reached {
				t.Fatalf("not forwarded: status %d body %s", out.status, out.body)
			}
			if out.gotPath != tt.wantPath || out.gotQuery != tt.wantQuery {
				t.Fatalf("forwarded %q?%q, want %q?%q", out.gotPath, out.gotQuery, tt.wantPath, tt.wantQuery)
			}
			if len(out.inspected) == 0 {
				t.Fatal("visibility inspect did not run in front of the save route")
			}
		})
	}
}

func TestVisibilityImageSaveStillHidesHiddenImage(t *testing.T) {
	t.Parallel()
	daemon := &pinDaemon{resolutions: map[string][]string{
		"/images/app:latest/json": {pinImageBody(pinHiddenID, `{"env":"secret"}`)},
	}}
	out := servePinned(t, daemon, Options{VisibleResourceLabels: []string{"env=prod"}}, http.MethodGet, "/libpod/images/app:latest/get")
	if out.reached || out.status != http.StatusNotFound {
		t.Fatalf("status = %d reached = %v; want 404 and no forward", out.status, out.reached)
	}
}
