package ownership

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

const (
	batchImageID      = "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111"
	batchOtherImageID = "bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222"
)

func ownedImage(id, owner string) string {
	return `{"Id":"sha256:` + id + `","Config":{"Labels":{"com.sockguard.owner":"` + owner + `"}}}`
}

func serveImageBatch(t *testing.T, daemon *queueDaemon, target string) ownedOutcome {
	t.Helper()
	return serveOwned(t, daemon, http.MethodDelete, target)
}

func TestImageBatchRemovalBindsIDPrefixesAndKeepsNames(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		target    string
		inspects  map[string][]string
		wantQuery string
	}{
		{
			name:      "short id is forwarded as the full inspected id",
			target:    "/libpod/images/remove?noprune=true&images=aaaa1111&x=y%20z",
			inspects:  map[string][]string{"/images/aaaa1111/json": {ownedImage(batchImageID, "job-123")}},
			wantQuery: "noprune=true&images=" + batchImageID + "&x=y+z",
		},
		{
			name:   "case variant key and several members rewrite only the id prefix",
			target: "/libpod/images/remove?noprune=true&Images=aaaa&images=mine%3A1&IMAGES=bbbb2222",
			inspects: map[string][]string{
				"/images/aaaa/json":     {ownedImage(batchImageID, "job-123")},
				"/images/mine:1/json":   {ownedImage(batchOtherImageID, "job-123")},
				"/images/bbbb2222/json": {ownedImage(batchOtherImageID, "job-123")},
			},
			wantQuery: "noprune=true&Images=" + batchImageID + "&images=mine%3A1&IMAGES=" + batchOtherImageID,
		},
		{
			name:      "tag is forwarded byte for byte so an untag stays an untag",
			target:    "/libpod/images/remove?noprune=true&images=registry.example%2Fteam%2Fapp%3A1&images=mine",
			inspects:  map[string][]string{"/images/registry.example%2Fteam%2Fapp:1/json": {ownedImage(batchImageID, "job-123")}, "/images/mine/json": {ownedImage(batchOtherImageID, "job-123")}},
			wantQuery: "noprune=true&images=registry.example%2Fteam%2Fapp%3A1&images=mine",
		},
		{
			name:      "full id is already immutable",
			target:    "/libpod/images/remove?noprune=true&images=" + batchImageID,
			inspects:  map[string][]string{"/images/" + batchImageID + "/json": {ownedImage(batchImageID, "job-123")}},
			wantQuery: "noprune=true&images=" + batchImageID,
		},
		{
			name:      "a hex reference that resolved by name is not rewritten",
			target:    "/libpod/images/remove?noprune=true&images=cafe",
			inspects:  map[string][]string{"/images/cafe/json": {ownedImage(batchImageID, "job-123")}},
			wantQuery: "noprune=true&images=cafe",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			out := serveImageBatch(t, &queueDaemon{queues: tt.inspects}, tt.target)
			if !out.reached || out.status != http.StatusNoContent {
				t.Fatalf("status = %d reached = %v; body: %s", out.status, out.reached, out.body)
			}
			if out.gotQuery != tt.wantQuery {
				t.Fatalf("forwarded query = %q, want %q", out.gotQuery, tt.wantQuery)
			}
		})
	}
}

// TestImageBatchRemovalPrefixFollowsInspectedImage is the race for an ID
// prefix: a later lookup of the prefix would find another owner's image, but
// the forwarded request names the one the owner check read.
func TestImageBatchRemovalPrefixFollowsInspectedImage(t *testing.T) {
	t.Parallel()
	daemon := &queueDaemon{queues: map[string][]string{
		"/images/aaaa/json": {ownedImage(batchImageID, "job-123"), ownedImage(batchOtherImageID, "other")},
	}}
	out := serveImageBatch(t, daemon, "/libpod/images/remove?noprune=true&images=aaaa")
	if !out.reached || out.gotQuery != "noprune=true&images="+batchImageID {
		t.Fatalf("reached = %v query = %q status = %d; body: %s", out.reached, out.gotQuery, out.status, out.body)
	}
}

func TestImageBatchRemovalRefusesForeignAndMissingMembers(t *testing.T) {
	t.Parallel()
	daemon := &queueDaemon{queues: map[string][]string{
		"/images/aaaa/json":   {ownedImage(batchImageID, "job-123")},
		"/images/theirs/json": {ownedImage(batchOtherImageID, "other")},
	}}
	if out := serveImageBatch(t, daemon, "/libpod/images/remove?noprune=true&images=aaaa&images=theirs"); out.reached || out.status != http.StatusForbidden {
		t.Fatalf("foreign member: status = %d reached = %v", out.status, out.reached)
	}
}

func TestPinImageBatchRemoval(t *testing.T) {
	t.Parallel()
	const image = string(dockerresource.KindImage)
	tests := []struct {
		name       string
		method     string
		path       string
		rawQuery   string
		record     func(*logging.RequestMeta)
		noMeta     bool
		wantOK     bool
		wantQuery  string
		wantStatus int
	}{
		{name: "other route is untouched", method: http.MethodGet, path: "/libpod/images/export", rawQuery: "references=aaaa", wantOK: true, wantQuery: "references=aaaa"},
		{name: "nothing inspected passes unchanged", method: http.MethodDelete, path: "/libpod/images/remove", rawQuery: "images=aaaa", wantOK: true, wantQuery: "images=aaaa"},
		{name: "missing request meta passes unchanged", method: http.MethodDelete, path: "/libpod/images/remove", rawQuery: "images=aaaa", noMeta: true, wantOK: true, wantQuery: "images=aaaa"},
		{
			name: "prefix with an id that is not sha256 hex stays as sent", method: http.MethodDelete, path: "/libpod/images/remove", rawQuery: "images=aaaa",
			record: func(m *logging.RequestMeta) { m.RecordInspectedIdentity(image, "aaaa", "aaaa-not-hex", true) },
			wantOK: true, wantQuery: "images=aaaa",
		},
		{
			name: "prefix with an empty digest id stays as sent", method: http.MethodDelete, path: "/libpod/images/remove", rawQuery: "images=aaaa",
			record: func(m *logging.RequestMeta) { m.RecordInspectedIdentity(image, "aaaa", "sha256:", true) },
			wantOK: true, wantQuery: "images=aaaa",
		},
		{
			name: "found without an id is refused", method: http.MethodDelete, path: "/libpod/images/remove", rawQuery: "images=mine%3A1",
			record:     func(m *logging.RequestMeta) { m.RecordInspectedIdentity(image, "mine:1", "", true) },
			wantStatus: http.StatusBadGateway,
		},
		{
			name: "a name two inspects disagree on is refused", method: http.MethodDelete, path: "/libpod/images/remove", rawQuery: "images=mine%3A1",
			record: func(m *logging.RequestMeta) {
				m.RecordInspectedIdentity(image, "mine:1", batchImageID, true)
				m.RecordInspectedIdentity(image, "mine:1", batchOtherImageID, true)
			},
			wantStatus: http.StatusBadGateway,
		},
		{
			name: "not found is refused", method: http.MethodDelete, path: "/libpod/images/remove", rawQuery: "images=mine%3A1",
			record:     func(m *logging.RequestMeta) { m.RecordInspectedIdentity(image, "mine:1", "", false) },
			wantStatus: http.StatusBadGateway,
		},
		{
			name: "unusable id is refused", method: http.MethodDelete, path: "/libpod/images/remove", rawQuery: "images=mine%3A1",
			record:     func(m *logging.RequestMeta) { m.RecordInspectedIdentity(image, "mine:1", "a/b", true) },
			wantStatus: http.StatusBadGateway,
		},
		{name: "malformed query is refused", method: http.MethodDelete, path: "/libpod/images/remove", rawQuery: "images=%zz", wantStatus: http.StatusBadGateway},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(tt.method, tt.path+"?"+tt.rawQuery, nil)
			req.URL.RawQuery = tt.rawQuery
			if !tt.noMeta {
				meta := &logging.RequestMeta{}
				if tt.record != nil {
					tt.record(meta)
				}
				req = req.WithContext(logging.WithMeta(req.Context(), meta))
			}
			rec := httptest.NewRecorder()
			ok := pinImageBatchRemoval(testLogger(), rec, req, tt.path)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v (status %d)", ok, tt.wantOK, rec.Code)
			}
			if ok && req.URL.RawQuery != tt.wantQuery {
				t.Fatalf("query = %q, want %q", req.URL.RawQuery, tt.wantQuery)
			}
			if !ok && rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
		})
	}
}

func TestImageBatchRemovalLockKeys(t *testing.T) {
	t.Parallel()
	image := func(name string) lockKey { return lockKey{kind: dockerresource.KindImage, name: name} }
	tests := []struct {
		name string
		refs []string
		want []lockKey
	}{
		{"short name locks the spelled and the stored name", []string{"alpine"}, []lockKey{image("docker.io/library/alpine:latest"), image("localhost/alpine:latest")}},
		{"registry name locks one key", []string{"registry.example/team/app:1"}, []lockKey{image("registry.example/team/app:1")}},
		{"docker hub aliases share a key with a pull", []string{"index.docker.io/library/alpine:3"}, []lockKey{image("docker.io/library/alpine:3")}},
		{"duplicate spellings are one key", []string{"alpine", "alpine:latest"}, []lockKey{image("docker.io/library/alpine:latest"), image("localhost/alpine:latest")}},
		{"full id locks nothing", []string{batchImageID}, nil},
		{"bare digest locks nothing", []string{"sha256:" + batchImageID}, nil},
		{"name at digest locks nothing", []string{"registry.example/app@sha256:" + batchImageID}, nil},
		{"short hex may be a name and is locked", []string{"cafe"}, []lockKey{image("docker.io/library/cafe:latest"), image("localhost/cafe:latest")}},
		{"a reference the daemon parser refuses locks nothing", []string{"mine:1,theirs:1", "UPPER/Case:1"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := imageBatchRemovalLockKeys(tt.refs)
			if len(got) != len(tt.want) {
				t.Fatalf("keys = %v, want %v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Fatalf("keys = %v, want %v", got, tt.want)
				}
			}
		})
	}
}

func TestImageBatchRemovalDeniedBatchesTakeNoLocks(t *testing.T) {
	t.Parallel()
	r := httptest.NewRequest(http.MethodDelete, "/libpod/images/remove?force=true&images=mine%3A1", nil)
	batch, err := parseImageBatchOwnershipReferences(r, libpodPrefix+"images/remove")
	if err != nil || batch.denialReason == "" || len(batch.lockKeys) != 0 {
		t.Fatalf("batch = %+v err = %v, want a denial without lock keys", batch, err)
	}
	r = httptest.NewRequest(http.MethodGet, "/libpod/images/export?references=mine%3A1", nil)
	batch, err = parseImageBatchOwnershipReferences(r, libpodPrefix+"images/export")
	if err != nil || len(batch.lockKeys) != 0 {
		t.Fatalf("export batch = %+v err = %v, want no lock keys", batch, err)
	}
}

// TestImageBatchRemovalHoldsTheTagAgainstARetag is the tag race: while a batch
// removal of mine:1 is in flight, a retag that would move the name onto
// another owner's image is held off and refused, and it goes through once the
// removal is done.
func TestImageBatchRemovalHoldsTheTagAgainstARetag(t *testing.T) {
	t.Parallel()
	locks := NewKeyedLocks(0, 0)
	daemon := &queueDaemon{queues: map[string][]string{"/images/mine:1/json": {ownedImage(batchImageID, "job-123")}}}
	entered, unblock, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	resume := func() { once.Do(func() { close(unblock) }) }
	defer func() { resume(); <-done }()

	remover := MiddlewareWithRoundTripper(daemon, testLogger(), Options{Owner: "job-123", LabelKey: "com.sockguard.owner", Locks: locks})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-unblock
		w.WriteHeader(http.StatusNoContent)
	}))
	first := httptest.NewRecorder()
	go func() {
		defer close(done)
		remover.ServeHTTP(first, httptest.NewRequest(http.MethodDelete, "/libpod/images/remove?noprune=true&images=mine%3A1", nil))
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("removal did not reach the daemon")
	}

	forwarded := false
	retagger := MiddlewareWithRoundTripper(&queueDaemon{queues: map[string][]string{}}, testLogger(), Options{Owner: "other", LabelKey: "com.sockguard.owner", Locks: locks})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		forwarded = true
		w.WriteHeader(http.StatusCreated)
	}))
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	second := httptest.NewRecorder()
	retagger.ServeHTTP(second, httptest.NewRequest(http.MethodPost, "/libpod/images/src/tag?repo=localhost/mine&tag=1", nil).WithContext(ctx))
	if second.Code != http.StatusServiceUnavailable || forwarded {
		t.Fatalf("retag during removal = %d forwarded=%v, want a locked 503", second.Code, forwarded)
	}

	resume()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("removal did not finish")
	}
	if first.Code != http.StatusNoContent || locks.size() != 0 {
		t.Fatalf("removal status = %d, remaining lock keys = %d", first.Code, locks.size())
	}
}

func TestImageBatchRemovalLocksRefuseOversizedTagBatches(t *testing.T) {
	t.Parallel()
	var target strings.Builder
	target.WriteString("/libpod/images/remove?noprune=true")
	queues := map[string][]string{}
	for i := 0; i < maxLockKeysPerRequest; i++ {
		name := "registry.example/app" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ":1"
		target.WriteString("&images=" + name)
		queues["/images/"+strings.ReplaceAll(name, "/", "%2F")+"/json"] = []string{ownedImage(batchImageID, "job-123")}
	}
	req := httptest.NewRequest(http.MethodDelete, target.String(), nil)
	// 64 registry-qualified tags are 64 keys: at the bound, accepted.
	rec := httptest.NewRecorder()
	reached := false
	MiddlewareWithRoundTripper(&queueDaemon{queues: queues}, testLogger(), Options{Owner: "job-123", LabelKey: "com.sockguard.owner", Locks: NewKeyedLocks(0, 0)})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(rec, req)
	if !reached || rec.Code != http.StatusNoContent {
		t.Fatalf("64 tags: status = %d reached = %v; body: %s", rec.Code, reached, rec.Body.String())
	}

	// One more tag is 65 keys and is refused rather than half locked.
	target.WriteString("&images=registry.example/extra:1")
	rec = httptest.NewRecorder()
	reached = false
	MiddlewareWithRoundTripper(&queueDaemon{queues: queues}, testLogger(), Options{Owner: "job-123", LabelKey: "com.sockguard.owner", Locks: NewKeyedLocks(0, 0)})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
	})).ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, target.String(), nil))
	if reached || rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("65 tags: status = %d reached = %v, want 503 refusal", rec.Code, reached)
	}
}

func TestImageBatchRemovalConcurrentBatchesSerializeOnSharedTags(t *testing.T) {
	t.Parallel()
	locks := NewKeyedLocks(5*time.Second, 0)
	var mu sync.Mutex
	inFlight, maxInFlight := 0, 0
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		inFlight++
		maxInFlight = max(maxInFlight, inFlight)
		mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		mu.Lock()
		inFlight--
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			daemon := &queueDaemon{queues: map[string][]string{
				"/images/mine:1/json": {ownedImage(batchImageID, "job-123")},
				"/images/mine:2/json": {ownedImage(batchOtherImageID, "job-123")},
			}}
			rec := httptest.NewRecorder()
			MiddlewareWithRoundTripper(daemon, testLogger(), Options{Owner: "job-123", LabelKey: "com.sockguard.owner", Locks: locks})(next).
				ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/libpod/images/remove?noprune=true&images=mine%3A1&images=mine%3A2", nil))
			if rec.Code != http.StatusNoContent {
				t.Errorf("status = %d; body: %s", rec.Code, rec.Body.String())
			}
		}()
	}
	wg.Wait()
	if maxInFlight != 1 || locks.size() != 0 {
		t.Fatalf("max concurrent removals of the same tags = %d, remaining keys = %d, want 1 and 0", maxInFlight, locks.size())
	}
}
