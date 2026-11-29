package visibility

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

func visibleEverythingDeps() visibilityDeps {
	return visibilityDeps{
		inspectResource: func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error) {
			return map[string]string{"v": "1"}, true, nil
		},
	}
}

// A response the proxy cannot decode must never reach the client, whichever
// filter was reading it.
func TestFiltersRefuseUndecodableContentEncoding(t *testing.T) {
	t.Parallel()
	targets := []struct {
		name, target string
	}{
		{"pod inspect", "/libpod/pods/pod1/json"},
		{"pod list", "/libpod/pods/json"},
		{"libpod network inspect", "/libpod/networks/net1/json"},
		{"image inspect", "/images/img1/json"},
	}
	for _, tt := range targets {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			handler := middlewareWithDeps(testVisibilityLogger(), Options{VisibleResourceLabels: []string{"v=1"}}, visibleEverythingDeps())(
				encodedUpstream(http.StatusOK, "gzip", []byte("not gzip data")))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tt.target, nil))
			if rec.Code != http.StatusBadGateway {
				t.Fatalf("status = %d body = %s, want 502", rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "not gzip data") {
				t.Errorf("undecodable upstream body leaked: %s", rec.Body.String())
			}
		})
	}
}

func TestHeadOnInspectRoutesDropsUpstreamRepresentation(t *testing.T) {
	t.Parallel()
	for _, target := range []string{"/networks/net1", "/images/img1/json"} {
		rec := serveNetworkRead(t, Options{VisibleResourceLabels: []string{"v=1"}}, visibleEverythingDeps(), http.StatusOK, "", http.MethodHead, target, nil)
		if rec.Code != http.StatusOK || rec.Header().Get("Etag") != "" {
			t.Errorf("%s: HEAD status = %d headers = %v, want 200 without the upstream Etag", target, rec.Code, rec.Header())
		}
	}
}

func TestLibpodNetworkInspectArrayMemoisesServiceLookups(t *testing.T) {
	t.Parallel()
	lookups := 0
	deps := visibilityDeps{
		inspectResource: func(_ context.Context, kind dockerresource.Kind, _ string) (map[string]string, bool, error) {
			if kind == dockerresource.KindService {
				lookups++
				return map[string]string{"v": "0"}, true, nil
			}
			return map[string]string{"v": "1"}, true, nil
		},
	}
	body := `[{"Services":{"svc":{}}},{"Services":{"svc":{}}}]`
	rec := serveNetworkRead(t, Options{VisibleResourceLabels: []string{"v=1"}}, deps, http.StatusOK, body, http.MethodGet, "/libpod/networks/net1/json", nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "svc") {
		t.Fatalf("status = %d body = %s, want the hidden service dropped from both networks", rec.Code, rec.Body.String())
	}
	if lookups != 1 {
		t.Errorf("service lookups = %d, want 1 (memoised across the array)", lookups)
	}
}

func TestPinVisibleReadRefusesResourceThatVanished(t *testing.T) {
	t.Parallel()
	meta := &logging.RequestMeta{}
	meta.RecordInspectedIdentity(string(dockerresource.KindContainer), "web", "", false)
	req := httptest.NewRequest(http.MethodGet, "/containers/web/json", nil)
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	rec := httptest.NewRecorder()
	if pinVisibleRead(testVisibilityLogger(), rec, req, "/containers/web/json") {
		t.Fatal("pinVisibleRead allowed a request whose inspected resource was not found")
	}
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

type failingBody struct {
	readErr, closeErr error
	data              string
	done              bool
}

func (b *failingBody) Read(p []byte) (int, error) {
	if b.readErr != nil {
		return 0, b.readErr
	}
	if b.done {
		return 0, io.EOF
	}
	b.done = true
	return copy(p, b.data), nil
}

func (b *failingBody) Close() error { return b.closeErr }

func TestReadCreateNamesRefusesUnreadableOrOversizedBodies(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		body    io.ReadCloser
		wantErr string
	}{
		{"read error", &failingBody{readErr: errors.New("conn reset")}, "read create body"},
		{"close error", &failingBody{data: `{"Name":"x"}`, closeErr: errors.New("close failed")}, "close failed"},
		{"oversized", io.NopCloser(strings.NewReader(`{"Name":"` + strings.Repeat("a", maxCreatePreflightBodyBytes) + `"}`)), "exceeds"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodPost, "/volumes/create", nil)
			req.Body = tt.body
			names, err := readCreateNames(req)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) || names != nil {
				t.Fatalf("names = %v err = %v, want an error containing %q", names, err, tt.wantErr)
			}
		})
	}
}

func TestCreatePreflightRefusesOversizedBodyWith400(t *testing.T) {
	t.Parallel()
	deps := visibleEverythingDeps()
	body := `{"Name":"` + strings.Repeat("a", maxCreatePreflightBodyBytes) + `"}`
	rec, forwarded := serveCreate(t, Options{VisibleResourceLabels: []string{"v=1"}}, deps, "/volumes/create", body)
	if rec.Code != http.StatusBadRequest || forwarded != "<not forwarded>" {
		t.Fatalf("status = %d forwarded = %q, want 400 and not forwarded", rec.Code, forwarded)
	}
}

func TestCreatePreflightWouldDenyForwardsInRolloutMode(t *testing.T) {
	t.Parallel()
	deps := visibilityDeps{
		inspectResource: func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error) {
			return map[string]string{"v": "0"}, true, nil
		},
	}
	for _, path := range []string{"/volumes/create", "/libpod/volumes/create"} {
		for _, mode := range []string{"warn", "audit"} {
			meta := &logging.RequestMeta{RolloutMode: mode}
			reached := false
			handler := middlewareWithDeps(testVisibilityLogger(), Options{VisibleResourceLabels: []string{"v=1"}}, deps)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				reached = true
				w.WriteHeader(http.StatusCreated)
			}))
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"Name":"hidden"}`))
			req = req.WithContext(logging.WithMeta(req.Context(), meta))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if !reached || rec.Code != http.StatusCreated {
				t.Errorf("%s %s: reached = %v status = %d, want forwarded under rollout mode", path, mode, reached, rec.Code)
			}
		}
	}
}

func TestSwarmLabelFiltersIgnoresValuelessDuplicateSelector(t *testing.T) {
	t.Parallel()
	got, injected, err := swarmLabelFilters(nil, []compiledSelector{
		{key: "tier", value: "prod", hasValue: true},
		{key: "tier"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(injected) != 1 || injected[0] != "tier=prod" || len(got) != 1 {
		t.Fatalf("filters = %v injected = %v, want the exact value kept over the bare key", got, injected)
	}
}
