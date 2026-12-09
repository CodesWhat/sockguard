package ownership

// mut3_survivors_test.go pins the boundaries and branch conditions that the
// 2026-12-05 gremlins run left alive in this package: hex classification,
// lock ordering, cluster volume group refusal, empty-owner label checks, and
// the status and size cut-offs around the response filters.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

func TestIsLowerHexClassifiesEveryBoundaryByte(t *testing.T) {
	t.Parallel()
	tests := []struct {
		value string
		want  bool
	}{
		{"0123456789abcdef", true},
		{"0", true},
		{"9", true},
		{"a", true},
		{"f", true},
		{"", false},
		{"/", false},
		{":", false},
		{"`", false},
		{"g", false},
		{"A", false},
		{"F", false},
		{"ab/", false},
		{"0g", false},
	}
	for _, tt := range tests {
		if got := isLowerHex(tt.value); got != tt.want {
			t.Errorf("isLowerHex(%q) = %v, want %v", tt.value, got, tt.want)
		}
	}
}

func TestNormalizeLockNameKeepsALoneSlash(t *testing.T) {
	t.Parallel()
	tests := []struct {
		kind dockerresource.Kind
		name string
		want string
	}{
		{dockerresource.KindContainer, "/", "/"},
		{dockerresource.KindContainer, "/web", "web"},
		{dockerresource.KindContainer, "web", "web"},
		{dockerresource.KindLibpodPod, "/", "/"},
		{dockerresource.KindLibpodPod, "/p", "p"},
		{dockerresource.KindNetwork, "/n", "/n"},
	}
	for _, tt := range tests {
		if got := normalizeLockName(tt.kind, tt.name); got != tt.want {
			t.Errorf("normalizeLockName(%s, %q) = %q, want %q", tt.kind, tt.name, got, tt.want)
		}
	}
}

// TestKeyedLocksAcquireTakesKeysInSortedOrder holds the key that sorts first
// and acquires a pair given highest first. A sorted Acquire blocks on the held
// key without having taken the other; any other order takes the high key
// before it blocks, which shows up as a second live entry.
func TestKeyedLocksAcquireTakesKeysInSortedOrder(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		low, high lockKey
	}{
		{"kind decides first", lockKey{dockerresource.KindContainer, "z"}, lockKey{dockerresource.KindNetwork, "a"}},
		{"name decides within a kind", lockKey{dockerresource.KindContainer, "a"}, lockKey{dockerresource.KindContainer, "b"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			locks := NewKeyedLocks(5*time.Second, 0)
			if err := locks.acquire(t.Context(), tt.low); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() {
				_, err := locks.Acquire(ctx, []lockKey{tt.high, tt.low})
				done <- err
			}()

			deadline := time.Now().Add(3 * time.Second)
			for {
				locks.mu.Lock()
				entry := locks.entries[tt.low]
				waiting := entry != nil && entry.users == 2
				locks.mu.Unlock()
				if waiting {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("Acquire never blocked on the held key")
				}
				time.Sleep(time.Millisecond)
			}
			if got := locks.size(); got != 1 {
				t.Errorf("live entries while blocked = %d, want 1: the sorted-first key must be taken before the other", got)
			}
			cancel()
			if err := <-done; err == nil {
				t.Error("Acquire returned nil after its context was canceled while blocked")
			}
			locks.release(tt.low)
		})
	}
}

func TestBodyReadTimeoutZeroTakesTheDefault(t *testing.T) {
	t.Parallel()
	w := &deadlineRecordingWriter{ResponseRecorder: httptest.NewRecorder()}
	r := httptest.NewRequest(http.MethodPost, "/volumes/create", strings.NewReader(`{"Name":"v"}`))
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	if _, err := mutateOwnershipRequestBounded(testLogger(), w, r, "/volumes/create", opts); err != nil {
		t.Fatal(err)
	}
	deadlines := w.recorded()
	if len(deadlines) != 2 {
		t.Fatalf("deadline calls = %d, want set then clear", len(deadlines))
	}
	if remaining := time.Until(deadlines[0]); remaining < defaultBodyReadTimeout-5*time.Second {
		t.Errorf("deadline is %v away, want about the %v default for a zero timeout", remaining, defaultBodyReadTimeout)
	}
	if !deadlines[1].IsZero() {
		t.Errorf("deadline after the read = %v, want it cleared", deadlines[1])
	}
}

func TestContainerCreateNameQueryIsLocked(t *testing.T) {
	t.Parallel()
	r := httptest.NewRequest(http.MethodPost, "/containers/create?name=web", strings.NewReader(`{"Image":"app"}`))
	refs, err := mutateOwnershipRequest(r, "/containers/create", Options{Owner: "job-123", LabelKey: "com.sockguard.owner"})
	if err != nil {
		t.Fatal(err)
	}
	want := lockName{kind: dockerresource.KindContainer, name: "web"}
	if refs == nil || len(refs.lockNames) != 1 || refs.lockNames[0] != want {
		t.Fatalf("lockNames = %+v, want [%+v]", refs, want)
	}
}

func TestReuseRequestInspectRefetchesVolumesWhenBothNamespacesApply(t *testing.T) {
	t.Parallel()
	meta := &logging.RequestMeta{}
	meta.RecordInspectedLabels(string(dockerresource.KindVolume), "data", map[string]string{"k": "memo"}, true)
	meta.RecordInspectedLabels(string(dockerresource.KindContainer), "web", map[string]string{"k": "memo"}, true)
	ctx := withVolumeNamespaces(logging.WithMeta(t.Context(), meta), "k")

	var fetched []dockerresource.Kind
	reuse := reuseRequestInspect(func(_ context.Context, kind dockerresource.Kind, _ string) (map[string]string, bool, error) {
		fetched = append(fetched, kind)
		return map[string]string{"k": "fresh"}, true, nil
	})

	labels, _, err := reuse(ctx, dockerresource.KindVolume, "data")
	if err != nil || labels["k"] != "fresh" {
		t.Fatalf("volume = %v, %v; want a fresh inspect that answers for both namespaces", labels, err)
	}
	labels, _, err = reuse(ctx, dockerresource.KindContainer, "web")
	if err != nil || labels["k"] != "memo" {
		t.Fatalf("container = %v, %v; want the memoized labels", labels, err)
	}
	if len(fetched) != 1 || fetched[0] != dockerresource.KindVolume {
		t.Fatalf("fetched kinds = %v, want only the volume", fetched)
	}
}

func TestInspectNotFoundRecordsIdentityOnlyForContainersAndImages(t *testing.T) {
	t.Parallel()
	inspector := upstreamInspector{client: &http.Client{Transport: buildImageTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}}
	tests := []struct {
		kind       dockerresource.Kind
		wantRecord bool
	}{
		{dockerresource.KindContainer, true},
		{dockerresource.KindImage, true},
		{dockerresource.KindNetwork, false},
		{dockerresource.KindVolume, false},
	}
	for _, tt := range tests {
		meta := &logging.RequestMeta{}
		ctx := logging.WithMeta(t.Context(), meta)
		_, found, err := inspector.inspectResource(ctx, tt.kind, "thing")
		if err != nil || found {
			t.Fatalf("%s: found=%v err=%v, want a clean not-found", tt.kind, found, err)
		}
		id, idFound, recorded := meta.InspectedIdentity(string(tt.kind), "thing")
		if recorded != tt.wantRecord {
			t.Errorf("%s: identity recorded = %v, want %v", tt.kind, recorded, tt.wantRecord)
		}
		if recorded && (idFound || id != "") {
			t.Errorf("%s: recorded identity = (%q, %v), want absent", tt.kind, id, idFound)
		}
	}
}

func TestServiceClusterGroupRefusalIsLimitedToClusterMounts(t *testing.T) {
	t.Parallel()
	spec := func(typ, source string) map[string]any {
		var decoded map[string]any
		body := `{"TaskTemplate":{"ContainerSpec":{"Mounts":[{"Type":"` + typ + `","Source":"` + source + `","Target":"/d"}]}}}`
		if err := json.Unmarshal([]byte(body), &decoded); err != nil {
			t.Fatal(err)
		}
		return decoded
	}
	tests := []struct {
		name      string
		typ       string
		source    string
		wantGroup bool
	}{
		{"group source", "cluster", "group:fast", true},
		{"bare prefix is a group reference", "cluster", "group:", true},
		{"case-variant prefix", "cluster", "GROUP:fast", true},
		{"padded prefix", "cluster", "  group:fast", true},
		{"one byte short of the prefix", "cluster", "group", false},
		{"plain cluster volume", "cluster", "data", false},
		{"local volume named like a group", "volume", "group:fast", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, _, _, group := collectServiceEmbeddedReferencesWithTemplates(spec(tt.typ, tt.source))
			if (group != "") != tt.wantGroup {
				t.Fatalf("group = %q, want refusal = %v", group, tt.wantGroup)
			}
		})
	}

	r := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(
		`{"Name":"svc","TaskTemplate":{"ContainerSpec":{"Mounts":[{"Type":"cluster","Source":"group:fast"}]}}}`))
	refs, err := mutateOwnershipRequest(r, "/services/create", Options{Owner: "job-123", LabelKey: "com.sockguard.owner"})
	if err != nil {
		t.Fatal(err)
	}
	if refs == nil || !strings.Contains(refs.denyReason, "cluster volume group") {
		t.Fatalf("denyReason = %+v, want a cluster volume group refusal", refs)
	}
}

func TestNetworkAttachmentFilterPassesThrough3xxUntouched(t *testing.T) {
	t.Parallel()
	fi := attachInspector()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusMultipleChoices)
		_, _ = io.WriteString(w, "not json")
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/networks/shared", nil))
	if rec.Code != http.StatusMultipleChoices || rec.Body.String() != "not json" {
		t.Fatalf("status = %d body = %q, want the 300 forwarded as is", rec.Code, rec.Body.String())
	}
}

func TestVolumeCreateOwnerCheckSkips3xxResponses(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	fi := fakeInspector{}
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusMultipleChoices)
		_, _ = io.WriteString(w, `{"Name":"v","Labels":{"com.sockguard.owner":"job-999"}}`)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/volumes/create", strings.NewReader(`{"Name":"v"}`)))
	if rec.Code != http.StatusMultipleChoices {
		t.Fatalf("status = %d, want the 300 forwarded without an owner check", rec.Code)
	}
}

// With no owner configured the label comparison is "" == "", which an
// unlabeled resource would satisfy. Attachments must only be kept for
// resources that carry a label at all.
func TestNetworkAttachmentsDropUnlabeledResourcesWhenOwnerIsEmpty(t *testing.T) {
	t.Parallel()
	inspect := func(_ context.Context, _ dockerresource.Kind, _ string) (map[string]string, bool, error) {
		return map[string]string{}, true, nil
	}
	body := `{"Name":"n","Containers":{"c1":{"Name":"c"}},"Services":{"s1":{"VIP":"10.0.0.1/24","Tasks":[]}}}`
	rec := httptest.NewRecorder()
	w := newOwnerFilterWriter(rec)
	if _, err := w.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := w.flushNetworkAttachments(t.Context(), Options{LabelKey: "com.sockguard.owner"}, inspect); err != nil {
		t.Fatal(err)
	}
	out := rec.Body.String()
	if strings.Contains(out, `"c1"`) || strings.Contains(out, `"s1"`) {
		t.Fatalf("unlabeled attachments kept for an empty owner: %s", out)
	}
}

func TestNarrowAttachmentValueIdentifierSpellings(t *testing.T) {
	t.Parallel()
	var asked []string
	owned := func(id string) (bool, error) {
		asked = append(asked, id)
		return true, nil
	}
	out, err := narrowAttachmentValue(json.RawMessage(`[{"Id":"a"},{"ID":"b"},{"id":"c"},{"Name":"no-id"}]`), owned)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(asked, ",") != "a,b,c" {
		t.Errorf("owned asked about %v, want [a b c] and nothing for the entry with no ID", asked)
	}
	var kept []map[string]string
	if err := json.Unmarshal(out, &kept); err != nil || len(kept) != 3 {
		t.Fatalf("kept = %s (%v), want the three entries that name an ID", out, err)
	}
}

func TestNarrowAttachmentValueRejectsEmptyValue(t *testing.T) {
	t.Parallel()
	owned := func(string) (bool, error) { return true, nil }
	for _, raw := range []string{"", "  "} {
		if _, err := narrowAttachmentValue(json.RawMessage(raw), owned); err == nil {
			t.Errorf("narrowAttachmentValue(%q) = nil error, want a decode error", raw)
		}
	}
}

func TestDecodeVolumeNamespacesAcceptsABodyOfExactlyTheLimit(t *testing.T) {
	t.Parallel()
	prefix := `{"Volumes":[{"Name":"data","Labels":{"k":"o"}}],"pad":"`
	suffix := `"}`
	body := prefix + strings.Repeat("x", maxOwnershipBodyBytes-len(prefix)-len(suffix)) + suffix
	if len(body) != maxOwnershipBodyBytes {
		t.Fatalf("body is %d bytes, want %d", len(body), maxOwnershipBodyBytes)
	}
	labels, found, err := decodeVolumeNamespaces(strings.NewReader(body), "data", "k")
	if err != nil || !found || labels["k"] != "o" {
		t.Fatalf("labels=%v found=%v err=%v, want the volume decoded", labels, found, err)
	}
}
