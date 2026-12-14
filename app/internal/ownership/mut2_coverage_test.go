package ownership

// mut2_coverage_test.go covers ownership branches that no other test
// executes: libpod identifier classifiers, image batch query parsing, import
// owner-label stamping refusals, namespace-join extraction, the network delete
// name size bound, and the volume create response size bound.

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

func TestLibpodIdentifierClassifiersRejectOtherFamiliesAndEmptyIDs(t *testing.T) {
	t.Parallel()

	type classifier func(method, normPath string) (string, bool)
	families := []struct {
		name     string
		classify classifier
		family   string
	}{
		{"container", libpodID(route.KindContainer), "containers"},
		{"pod", libpodID(route.KindPod), "pods"},
		{"network", libpodID(route.KindNetwork), "networks"},
		{"volume", libpodID(route.KindVolume), "volumes"},
		{"secret", libpodID(route.KindSecret), "secrets"},
	}
	for _, fam := range families {
		t.Run(fam.name, func(t *testing.T) {
			t.Parallel()
			cases := []struct {
				name   string
				method string
				path   string
				want   string
				wantOK bool
			}{
				{"other family prefix", http.MethodPost, "/libpod/other/abc/start", "", false},
				{"docker compat path", http.MethodPost, "/" + fam.family + "/abc/start", "", false},
				{"empty identifier", http.MethodPost, "/libpod/" + fam.family + "//start", "", false},
				{"bare collection", http.MethodGet, "/libpod/" + fam.family + "/", "", false},
				{"named resource action", http.MethodPost, "/libpod/" + fam.family + "/victim/delete", "victim", true},
				{"named resource no tail", http.MethodDelete, "/libpod/" + fam.family + "/victim", "victim", true},
			}
			for _, tc := range cases {
				got, ok := fam.classify(tc.method, tc.path)
				if got != tc.want || ok != tc.wantOK {
					t.Errorf("%s: (%q, %v), want (%q, %v)", tc.name, got, ok, tc.want, tc.wantOK)
				}
			}
		})
	}
}

func TestLibpodExecIdentifier(t *testing.T) {
	t.Parallel()
	cases := []struct {
		path   string
		want   string
		wantOK bool
	}{
		{"/libpod/exec/abc/start", "abc", true},
		{"/libpod/exec/abc", "abc", true},
		{"/libpod/exec/", "", false},
		{"/libpod/exec//start", "", false},
		{"/libpod/containers/abc/start", "", false},
		{"/exec/abc/start", "", false},
	}
	for _, tc := range cases {
		got, ok := libpodIdentifierOf(route.KindExec, http.MethodGet, tc.path)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("libpodExecIdentifier(%q) = (%q, %v), want (%q, %v)", tc.path, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestImageIdentifierEmptyAndPrefixBoundaries(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/images/", "/image/abc/json", "/imagesx/abc"} {
		if got, ok := imageIdentifier(http.MethodDelete, path); ok {
			t.Errorf("imageIdentifier(%q) = (%q, true), want not an image resource", path, got)
		}
	}
	if got, ok := imageIdentifier(http.MethodDelete, "/images/victim:latest"); !ok || got != "victim:latest" {
		t.Errorf("imageIdentifier(delete named) = (%q, %v), want (victim:latest, true)", got, ok)
	}
}

func TestParseImageBatchOwnershipReferencesRejectsMalformedRemoveBooleans(t *testing.T) {
	t.Parallel()
	// An unparseable boolean has to refuse the request: the engine could read
	// it either way, so the ownership check can't know whether a prune or a
	// manifest lookup removes more than the named images.
	for _, key := range []string{"all", "force", "noprune", "lookupManifest"} {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodDelete, "/libpod/images/remove?images=victim&"+key+"=maybe", nil)
			refs, err := parseImageBatchOwnershipReferences(req, "/libpod/images/remove")
			if err == nil {
				t.Fatalf("malformed %s accepted, refs = %+v", key, refs)
			}
			if !strings.Contains(err.Error(), "invalid image batch query") || !strings.Contains(err.Error(), key) {
				t.Fatalf("err = %v, want invalid image batch query naming %s", err, key)
			}
		})
	}
}

func TestAddOwnerLabelToImportQueryRefusals(t *testing.T) {
	t.Parallel()
	const key = "com.sockguard.owner"
	tests := []struct {
		name    string
		query   string
		label   string
		owner   string
		wantErr string
	}{
		{"case variant changes spelling", "Changes=LABEL+x%3Dy", key, "job-1", "spelled"},
		{"client changes entry sets owner label", "changes=" + url.QueryEscape("LABEL "+key+"=victim"), key, "job-1", "refused"},
		{"owner value with newline cannot be stamped", "", key, "job\nENV X=1", "control character"},
		{"label key with newline cannot be stamped", "", "k\ney", "job-1", "control character"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodPost, "/images/create?fromSrc=-&"+tc.query, nil)
			query := req.URL.Query()
			err := addOwnerLabelToImportQuery(req, query, tc.label, tc.owner)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
			}
			if got := query[imageImportChangesQueryField]; len(got) > 0 && strings.Contains(strings.Join(got, "\n"), tc.owner) {
				t.Fatalf("refused import still stamped owner: %v", got)
			}
		})
	}

	t.Run("accepted import stamps owner as a changes instruction", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, "/images/create?fromSrc=-", nil)
		query := req.URL.Query()
		if err := addOwnerLabelToImportQuery(req, query, key, "job-1"); err != nil {
			t.Fatalf("err = %v", err)
		}
		got := query[imageImportChangesQueryField]
		if len(got) != 1 || !strings.Contains(got[0], key) || !strings.Contains(got[0], "job-1") {
			t.Fatalf("changes = %v, want one LABEL instruction carrying the owner", got)
		}
	})
}

func TestLibpodNamespaceRefsDeduplicatesAndSkipsNonContainerModes(t *testing.T) {
	t.Parallel()

	if ref, ok := libpodNamespaceContainerRef(map[string]any{"nsmode": "host", "value": "victim"}); ok {
		t.Errorf("host nsmode returned ref %q", ref)
	}
	if ref, ok := libpodNamespaceContainerRef(map[string]any{"nsmode": "container", "value": "   "}); ok {
		t.Errorf("blank container value returned ref %q", ref)
	}
	if ref, ok := libpodNamespaceContainerRef(map[string]any{"nsmode": "container"}); ok {
		t.Errorf("missing container value returned ref %q", ref)
	}
	if ref, ok := libpodNamespaceContainerRef(map[string]any{"nsmode": "container", "value": "  victim "}); !ok || ref != "victim" {
		t.Errorf("container nsmode = (%q, %v), want (victim, true)", ref, ok)
	}

	if len(libpodNamespaceSharingFields) == 0 {
		t.Fatal("no libpod namespace sharing fields")
	}
	decoded := map[string]any{}
	for _, field := range libpodNamespaceSharingFields {
		decoded[field] = map[string]any{"nsmode": "container", "value": "victim"}
	}
	refs := libpodNamespaceRefs(decoded)
	if len(refs) != 1 || refs[0] != "victim" {
		t.Fatalf("refs = %v, want a single deduplicated victim ref", refs)
	}

	decoded = map[string]any{libpodNamespaceSharingFields[0]: map[string]any{"nsmode": "private"}}
	if refs := libpodNamespaceRefs(decoded); len(refs) != 0 {
		t.Fatalf("private namespace produced refs %v", refs)
	}
}

func TestDecodeNetworkDeleteNameRejectsOversizedInspectBody(t *testing.T) {
	t.Parallel()
	body := `{"Name":"` + strings.Repeat("a", maxOwnershipBodyBytes) + `"}`
	labels, ok, err := decodeNetworkDeleteName(strings.NewReader(body), "net-id")
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err = %v, want size error", err)
	}
	if ok || labels != nil {
		t.Fatalf("oversized body returned (%v, %v), want no usable result", labels, ok)
	}
}

func TestServeVolumeCreateOwnedOverflowRefusesWithBadGateway(t *testing.T) {
	// Not parallel: the response body limit is process-global.
	filter.SetResponseBodyLimit(128)
	t.Cleanup(func() { filter.SetResponseBodyLimit(0) })

	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"Name":"v","Labels":{"x":"` + strings.Repeat("a", 512) + `"}}`))
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/volumes/create", nil)
	serveVolumeCreateOwned(testLogger(), upstream, rec, req, opts)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadGateway)
	}
	if strings.Contains(rec.Body.String(), "aaaa") {
		t.Fatalf("oversized upstream body leaked to client: %q", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), filter.ResponseTooLargeMessage()) {
		t.Fatalf("body = %q, want response-too-large message", rec.Body.String())
	}
}
