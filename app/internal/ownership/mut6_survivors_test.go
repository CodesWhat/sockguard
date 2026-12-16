package ownership

// mut6_survivors_test.go pins the conditions the 2026-12-15 gremlins run left
// alive or uncovered in this package: the stamped route a POST resolves from,
// the volume lock allowance, the implicit-volume name allowlist, the upstream
// status cut-offs, the memo bypass for local-only volume inspects, and the
// path readings of routes the table has no row for.

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

func TestPostRouteForUsesTheStampOnlyForTheStampedPath(t *testing.T) {
	t.Parallel()
	networkCreate, ok := route.Lookup(http.MethodPost, "/networks/create")
	if !ok {
		t.Fatal("no route for POST /networks/create")
	}
	request := func(stampedPath string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/containers/create", nil)
		meta := &logging.RequestMeta{NormPath: stampedPath, Route: networkCreate, RouteFound: true}
		return r.WithContext(logging.WithMeta(r.Context(), meta))
	}
	// A stamp for the path being resolved wins over the table: the stamp says
	// network create, the table says container create.
	if pr := postRouteFor(request("/containers/create"), "/containers/create"); !pr.networkCreate() || pr.containerCreate() {
		t.Errorf("stamped path: route = %+v, want the stamped network create row", pr)
	}
	// A stamp left for another path is ignored and the table answers.
	if pr := postRouteFor(request("/networks/create"), "/containers/create"); !pr.containerCreate() || pr.networkCreate() {
		t.Errorf("other path: route = %+v, want the table's container create row", pr)
	}
}

func TestMutateOwnershipRequestStampsNetworkCreateAndReadsRestorePod(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}

	r := httptest.NewRequest(http.MethodPost, "/networks/create", strings.NewReader(`{"Name":"net1"}`))
	refs, err := mutateOwnershipRequest(r, "/networks/create", opts)
	if err != nil {
		t.Fatal(err)
	}
	want := lockName{kind: dockerresource.KindNetwork, name: "net1"}
	if refs == nil || len(refs.lockNames) != 1 || refs.lockNames[0] != want {
		t.Fatalf("network create refs = %+v, want lock name %+v", refs, want)
	}
	body, _ := io.ReadAll(r.Body)
	if !strings.Contains(string(body), `"com.sockguard.owner":"job-123"`) {
		t.Fatalf("network create body = %s, want the owner label stamped", body)
	}

	r = httptest.NewRequest(http.MethodPost, "/libpod/containers/c1/restore?pod=pod1", nil)
	refs, err = mutateOwnershipRequest(r, "/libpod/containers/c1/restore", opts)
	if err != nil {
		t.Fatal(err)
	}
	if refs == nil || len(refs.embeddedResources) != 1 || refs.embeddedResources[0].kind != dockerresource.KindLibpodPod || refs.embeddedResources[0].identifier != "pod1" {
		t.Fatalf("restore refs = %+v, want the pod reference", refs)
	}
}

func TestDefaultBodyReadTimeoutIsThirtySeconds(t *testing.T) {
	t.Parallel()
	w := &deadlineRecordingWriter{ResponseRecorder: httptest.NewRecorder()}
	r := httptest.NewRequest(http.MethodPost, "/volumes/create", strings.NewReader(`{"Name":"v"}`))
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	if _, err := mutateOwnershipRequestBounded(testLogger(), w, r, "/volumes/create", opts); err != nil {
		t.Fatal(err)
	}
	deadlines := w.recorded()
	if len(deadlines) == 0 {
		t.Fatal("no read deadline was set")
	}
	if remaining := time.Until(deadlines[0]); remaining < 25*time.Second || remaining > 30*time.Second {
		t.Errorf("deadline is %v away, want within the 30s default", remaining)
	}
}

func TestReuseRequestInspectRefetchesLocalOnlyVolumes(t *testing.T) {
	t.Parallel()
	meta := &logging.RequestMeta{}
	meta.RecordInspectedLabels(string(dockerresource.KindVolume), "data", map[string]string{"k": "memo"}, true)
	meta.RecordInspectedLabels(string(dockerresource.KindContainer), "web", map[string]string{"k": "memo"}, true)
	ctx := withLocalVolumeOnly(logging.WithMeta(t.Context(), meta))

	var fetched []dockerresource.Kind
	reuse := reuseRequestInspect(func(_ context.Context, kind dockerresource.Kind, _ string) (map[string]string, bool, error) {
		fetched = append(fetched, kind)
		return map[string]string{"k": "fresh"}, true, nil
	})
	labels, _, err := reuse(ctx, dockerresource.KindVolume, "data")
	if err != nil || labels["k"] != "fresh" {
		t.Fatalf("volume = %v, %v; want a fresh local-only inspect", labels, err)
	}
	labels, _, err = reuse(ctx, dockerresource.KindContainer, "web")
	if err != nil || labels["k"] != "memo" {
		t.Fatalf("container = %v, %v; want the memoized labels", labels, err)
	}
	if len(fetched) != 1 || fetched[0] != dockerresource.KindVolume {
		t.Fatalf("fetched kinds = %v, want only the volume", fetched)
	}
}

// The middleware built from a transport keeps a createVolume the options
// carry and takes the upstream inspector's only when there is none.
func TestMiddlewareKeepsAnInjectedCreateVolume(t *testing.T) {
	t.Parallel()
	for _, injected := range []bool{true, false} {
		name := "default"
		if injected {
			name = "injected"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var upstreamCreates, stubCreates, forwarded atomic.Int32
			rt := buildImageTransport(func(r *http.Request) (*http.Response, error) {
				switch {
				case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/volumes/create"):
					upstreamCreates.Add(1)
					return &http.Response{StatusCode: http.StatusCreated, Body: io.NopCloser(strings.NewReader(`{"Name":"cache","Labels":{"` + implicitTestLabelKey + `":"job-123"}}`))}, nil
				default:
					return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(`{"message":"not found"}`))}, nil
				}
			})
			opts := Options{
				Owner:              "job-123",
				LabelKey:           implicitTestLabelKey,
				AllowUnownedImages: true,
				ImplicitVolumes:    ImplicitVolumesCreate,
				Locks:              NewKeyedLocks(0, 0),
			}
			if injected {
				opts.createVolume = func(_ context.Context, _ bool, _, _ string, labels map[string]string) (map[string]string, error) {
					stubCreates.Add(1)
					return labels, nil
				}
			}
			handler := MiddlewareWithRoundTripper(rt, testLogger(), opts)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				forwarded.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusNoContent)
			}))
			rec := post(handler, "/containers/create", `{"HostConfig":{"Binds":["cache:/cache"]}}`)
			if rec.Code != http.StatusNoContent || forwarded.Load() != 1 {
				t.Fatalf("status = %d forwarded = %d body = %s, want the create forwarded", rec.Code, forwarded.Load(), rec.Body.String())
			}
			wantStub, wantUpstream := int32(0), int32(1)
			if injected {
				wantStub, wantUpstream = 1, 0
			}
			if stubCreates.Load() != wantStub || upstreamCreates.Load() != wantUpstream {
				t.Fatalf("creates: injected=%d upstream=%d, want %d and %d", stubCreates.Load(), upstreamCreates.Load(), wantStub, wantUpstream)
			}
		})
	}
}

func TestUpstreamCreateVolumeStatusBoundaries(t *testing.T) {
	t.Parallel()
	tests := []struct {
		status  int
		wantErr bool
	}{
		{http.StatusContinue, true},
		{199, true},
		{http.StatusOK, false},
		{http.StatusCreated, false},
		{299, false},
		{http.StatusMultipleChoices, true},
		{http.StatusNotModified, true},
	}
	for _, tt := range tests {
		inspector := upstreamInspector{client: &http.Client{Transport: buildImageTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: tt.status, Status: http.StatusText(tt.status), Body: io.NopCloser(strings.NewReader(`{"Name":"cache"}`))}, nil
		})}}
		_, err := inspector.createVolume(t.Context(), false, "", "cache", map[string]string{})
		if (err != nil) != tt.wantErr {
			t.Errorf("status %d: err = %v, wantErr %v", tt.status, err, tt.wantErr)
		}
	}
}

func TestUntagImageStatusBoundaries(t *testing.T) {
	t.Parallel()
	tests := []struct {
		status  int
		wantErr bool
	}{
		{199, true},
		{http.StatusOK, false},
		{http.StatusNoContent, false},
		{299, false},
		{http.StatusMultipleChoices, true},
		{http.StatusNotFound, false},
		{http.StatusConflict, true},
		{http.StatusInternalServerError, true},
	}
	for _, tt := range tests {
		inspector := upstreamInspector{client: &http.Client{Transport: buildImageTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: tt.status, Status: http.StatusText(tt.status), Body: io.NopCloser(strings.NewReader(""))}, nil
		})}}
		err := inspector.untagImage(t.Context(), "team/app:v2", false, false)
		if (err != nil) != tt.wantErr {
			t.Errorf("status %d: err = %v, wantErr %v", tt.status, err, tt.wantErr)
		}
	}
}

// A request whose lock set is exactly the bound plus its volume allowance is
// locked, and one more name is refused.
func TestVolumeLockAllowanceCoversNamesAndSentinel(t *testing.T) {
	t.Parallel()
	opts := Options{
		ImplicitVolumes: ImplicitVolumesCreate,
		createVolume:    newVolumeStore(nil).create,
		Locks:           NewKeyedLocks(0, 0),
	}
	for _, tt := range []struct {
		others int
		wantOK bool
	}{
		{maxLockKeysPerRequest, true},
		{maxLockKeysPerRequest + 1, false},
	} {
		refs := &ownershipRequestReferences{implicitVolumes: &implicitVolumeCandidates{names: []string{"cache"}}}
		for i := 0; i < tt.others; i++ {
			refs.addLockName(dockerresource.KindContainer, "c"+string(rune('a'+i%26))+string(rune('A'+i/26)))
		}
		refs = refs.withVolumeLocks(opts)
		if refs.volumeLockKeys != 2 {
			t.Fatalf("volumeLockKeys = %d, want the name and the write sentinel", refs.volumeLockKeys)
		}
		req := httptest.NewRequest(http.MethodPost, "/containers/create", nil)
		rec := httptest.NewRecorder()
		release, ok := acquireCreateLocks(rec, req, opts, refs)
		if ok != tt.wantOK {
			t.Fatalf("%d other names: ok = %v status = %d, want ok = %v", tt.others, ok, rec.Code, tt.wantOK)
		}
		if ok {
			release()
		}
	}
}

func TestImplicitVolumeNameAllowedReadsCompiledMatchersFirst(t *testing.T) {
	t.Parallel()
	lazy := Options{ImplicitVolumeNames: []string{"cache-*"}}
	if !lazy.implicitVolumeNameAllowed("cache-a") || lazy.implicitVolumeNameAllowed("other") {
		t.Error("an allowlist with no compiled matchers must compile its names")
	}
	compiled := Options{
		ImplicitVolumeNames:        []string{"x"},
		implicitVolumeNameMatchers: compileImplicitVolumeNames([]string{"y"}),
	}
	if !compiled.implicitVolumeNameAllowed("y") || compiled.implicitVolumeNameAllowed("x") {
		t.Error("compiled matchers must be used as they are")
	}
}

func TestMountVolumeOptionsEmptyDriverOptionsAreNotRefused(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		mount      map[string]any
		wantRefuse bool
	}{
		{"empty options", map[string]any{"VolumeOptions": map[string]any{"DriverConfig": map[string]any{"Name": "local", "Options": map[string]any{}}}}, false},
		{"one option", map[string]any{"VolumeOptions": map[string]any{"DriverConfig": map[string]any{"Name": "local", "Options": map[string]any{"o": "bind"}}}}, true},
		{"other driver", map[string]any{"VolumeOptions": map[string]any{"DriverConfig": map[string]any{"Name": "nfs"}}}, true},
		{"local driver", map[string]any{"VolumeOptions": map[string]any{"DriverConfig": map[string]any{"Name": " local "}}}, false},
	}
	for _, tt := range tests {
		if _, refuse := mountVolumeOptions(tt.mount); refuse != tt.wantRefuse {
			t.Errorf("%s: refuse = %v, want %v", tt.name, refuse, tt.wantRefuse)
		}
	}
}

func TestUnroutedNetworkIdentifierActionSuffixIsPostOnly(t *testing.T) {
	t.Parallel()
	tests := []struct {
		method, path, want string
		wantOK             bool
	}{
		{http.MethodPost, "/networks/a/connect", "a", true},
		{http.MethodPost, "/networks/a/disconnect", "a", true},
		{http.MethodPost, "/networks/a/b/connect", "a/b", true},
		{http.MethodPost, "/networks/a/other", "a/other", true},
		{http.MethodPost, "/networks//connect", "/connect", true},
		{http.MethodPost, "/networks//disconnect", "/disconnect", true},
		{http.MethodDelete, "/networks/a/connect", "a/connect", true},
		{http.MethodGet, "/networks/a/disconnect", "a/disconnect", true},
		{http.MethodPut, "/networks/a/connect", "a/connect", true},
		{http.MethodPost, "/networks/", "", false},
	}
	for _, tt := range tests {
		got, ok := unroutedNetworkIdentifier(tt.method, tt.path)
		if got != tt.want || ok != tt.wantOK {
			t.Errorf("%s %s = (%q, %v), want (%q, %v)", tt.method, tt.path, got, ok, tt.want, tt.wantOK)
		}
	}
}

func TestUnroutedImageIdentifierReservesCollectionNamesPerMethod(t *testing.T) {
	t.Parallel()
	tests := []struct {
		method, path, want string
		wantOK             bool
	}{
		{http.MethodGet, "/images/json", "", false},
		{http.MethodHead, "/images/json", "", false},
		{http.MethodGet, "/images/search", "", false},
		{http.MethodHead, "/images/search", "", false},
		{http.MethodGet, "/images/get", "", false},
		{http.MethodHead, "/images/get", "", false},
		{http.MethodPost, "/images/create", "", false},
		{http.MethodPost, "/images/load", "", false},
		{http.MethodPost, "/images/prune", "", false},
		{http.MethodPost, "/images/json", "json", true},
		{http.MethodPost, "/images/search", "search", true},
		{http.MethodPost, "/images/get", "get", true},
		{http.MethodGet, "/images/create", "create", true},
		{http.MethodGet, "/images/load", "load", true},
		{http.MethodGet, "/images/prune", "prune", true},
		{http.MethodDelete, "/images/json", "json", true},
		{http.MethodDelete, "/images/create", "create", true},
		{http.MethodGet, "/images/app", "app", true},
		{http.MethodPost, "/images/app", "app", true},
		{http.MethodGet, "/images/", "", false},
		{http.MethodGet, "/other/json", "", false},
	}
	for _, tt := range tests {
		got, ok := unroutedImageIdentifier(tt.method, tt.path)
		if got != tt.want || ok != tt.wantOK {
			t.Errorf("%s %s = (%q, %v), want (%q, %v)", tt.method, tt.path, got, ok, tt.want, tt.wantOK)
		}
	}
}

func TestUnroutedLibpodImageIdentifierReservesCollectionNamesAndSuffixes(t *testing.T) {
	t.Parallel()
	const p = "/libpod/images/"
	tests := []struct {
		method, path, want string
		wantOK             bool
	}{
		{http.MethodGet, p + "json", "", false},
		{http.MethodHead, p + "json", "", false},
		{http.MethodGet, p + "search", "", false},
		{http.MethodHead, p + "search", "", false},
		{http.MethodGet, p + "export", "", false},
		{http.MethodHead, p + "export", "", false},
		{http.MethodPost, p + "load", "", false},
		{http.MethodPost, p + "import", "", false},
		{http.MethodPost, p + "pull", "", false},
		{http.MethodPost, p + "prune", "", false},
		{http.MethodDelete, p + "remove", "", false},
		{http.MethodPost, p + "json", "json", true},
		{http.MethodPost, p + "search", "search", true},
		{http.MethodPost, p + "export", "export", true},
		{http.MethodGet, p + "load", "load", true},
		{http.MethodGet, p + "import", "import", true},
		{http.MethodGet, p + "pull", "pull", true},
		{http.MethodGet, p + "prune", "prune", true},
		{http.MethodPost, p + "remove", "remove", true},
		{http.MethodGet, p + "remove", "remove", true},
		{http.MethodDelete, p + "json", "json", true},
		{http.MethodDelete, p + "load", "load", true},
		{http.MethodPost, p + "app", "app", true},
		{http.MethodPost, p, "", false},
		// Per-image suffixes trim for the method that routes them.
		{http.MethodGet, p + "app/json", "app", true},
		{http.MethodHead, p + "app/history", "app", true},
		{http.MethodGet, p + "app/tree", "app", true},
		{http.MethodGet, p + "app/exists", "app", true},
		{http.MethodGet, p + "app/changes", "app", true},
		{http.MethodGet, p + "app/resolve", "app", true},
		{http.MethodGet, p + "app/get", "app", true},
		{http.MethodPost, p + "app/push", "app", true},
		{http.MethodPost, p + "app/tag", "app", true},
		{http.MethodPost, p + "app/untag", "app", true},
		{http.MethodGet, p + "app/push", "app/push", true},
		{http.MethodPost, p + "app/json", "app/json", true},
		{http.MethodDelete, p + "app/json", "app/json", true},
		{http.MethodPost, p + "app/other", "app/other", true},
		// A suffix with nothing before it names the whole remainder.
		{http.MethodPost, p + "/push", "/push", true},
		{http.MethodGet, p + "/json", "/json", true},
		{http.MethodPost, p + "app", "app", true},
	}
	for _, tt := range tests {
		got, ok := unroutedLibpodImageIdentifier(tt.method, tt.path)
		if got != tt.want || ok != tt.wantOK {
			t.Errorf("%s %s = (%q, %v), want (%q, %v)", tt.method, tt.path, got, ok, tt.want, tt.wantOK)
		}
	}
}
