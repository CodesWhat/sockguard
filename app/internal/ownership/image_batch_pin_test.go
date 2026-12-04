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

// ownedImageNamed is ownedImage with the repo tags the compat inspect lists.
func ownedImageNamed(id, owner string, repoTags ...string) string {
	tags := make([]string, len(repoTags))
	for i, tag := range repoTags {
		tags[i] = `"` + tag + `"`
	}
	return `{"Id":"sha256:` + id + `","RepoTags":[` + strings.Join(tags, ",") + `],"Config":{"Labels":{"com.sockguard.owner":"` + owner + `"}}}`
}

func serveImageBatch(t *testing.T, daemon *queueDaemon, target string) ownedOutcome {
	t.Helper()
	return serveOwned(t, daemon, http.MethodDelete, target)
}

func TestImageBatchRemovalBindsIDPrefixesAndQualifiedNames(t *testing.T) {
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
				"/images/mine:1/json":   {ownedImageNamed(batchOtherImageID, "job-123", "localhost/mine:1")},
				"/images/bbbb2222/json": {ownedImage(batchOtherImageID, "job-123")},
			},
			wantQuery: "noprune=true&Images=" + batchImageID + "&images=localhost%2Fmine%3A1&IMAGES=" + batchOtherImageID,
		},
		{
			name:      "a registry-qualified tag is forwarded byte for byte and a bare name takes its stored name",
			target:    "/libpod/images/remove?noprune=true&images=registry.example%2Fteam%2Fapp%3A1&images=mine",
			inspects:  map[string][]string{"/images/registry.example%2Fteam%2Fapp:1/json": {ownedImage(batchImageID, "job-123")}, "/images/mine/json": {ownedImageNamed(batchOtherImageID, "job-123", "localhost/mine:latest")}},
			wantQuery: "noprune=true&images=registry.example%2Fteam%2Fapp%3A1&images=localhost%2Fmine%3Alatest",
		},
		{
			name:      "full id is already immutable",
			target:    "/libpod/images/remove?noprune=true&images=" + batchImageID,
			inspects:  map[string][]string{"/images/" + batchImageID + "/json": {ownedImage(batchImageID, "job-123")}},
			wantQuery: "noprune=true&images=" + batchImageID,
		},
		{
			name:      "a hex reference that resolved by name goes as the name, not the id",
			target:    "/libpod/images/remove?noprune=true&images=aaaa",
			inspects:  map[string][]string{"/images/aaaa/json": {ownedImageNamed(batchImageID, "job-123", "localhost/aaaa:latest")}},
			wantQuery: "noprune=true&images=localhost%2Faaaa%3Alatest",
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
			ok := pinImageBatchRemoval(testLogger(), rec, req, tt.path, nil)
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
		{"sha512 spelled as a name is not a digest and locks nothing it can read", []string{"sha512:latest"}, nil},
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
	daemon := &queueDaemon{queues: map[string][]string{"/images/mine:1/json": {ownedImageNamed(batchImageID, "job-123", "localhost/mine:1")}}}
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
				"/images/mine:1/json": {ownedImageNamed(batchImageID, "job-123", "localhost/mine:1")},
				"/images/mine:2/json": {ownedImageNamed(batchOtherImageID, "job-123", "localhost/mine:2")},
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

const (
	batchBindDenied = "libpod owner policy denied image batch removal by a short name that does not bind to one stored name of the inspected image"
	batchNoPrune    = "/libpod/images/remove?noprune=true"
)

func TestImageBatchRemovalBindsShortNames(t *testing.T) {
	t.Parallel()
	hub := "docker.io/library/alpine:3"
	tests := []struct {
		name      string
		target    string
		inspects  map[string][]string
		wantQuery string
	}{
		{
			name:      "short tag on its localhost name",
			target:    batchNoPrune + "&images=app%3A1",
			inspects:  map[string][]string{"/images/app:1/json": {ownedImageNamed(batchImageID, "job-123", "localhost/app:1", "localhost/app:2")}},
			wantQuery: "noprune=true&images=localhost%2Fapp%3A1",
		},
		{
			name:      "bare name takes the default tag",
			target:    batchNoPrune + "&images=mine",
			inspects:  map[string][]string{"/images/mine/json": {ownedImageNamed(batchImageID, "job-123", "localhost/mine:latest")}},
			wantQuery: "noprune=true&images=localhost%2Fmine%3Alatest",
		},
		{
			name:      "short tag on its docker hub name",
			target:    batchNoPrune + "&images=alpine%3A3",
			inspects:  map[string][]string{"/images/alpine:3/json": {ownedImageNamed(batchImageID, "job-123", hub)}},
			wantQuery: "noprune=true&images=docker.io%2Flibrary%2Falpine%3A3",
		},
		{
			name:      "familiar form repo tags still bind to the qualified name",
			target:    batchNoPrune + "&images=alpine%3A3",
			inspects:  map[string][]string{"/images/alpine:3/json": {ownedImageNamed(batchImageID, "job-123", "alpine:3")}},
			wantQuery: "noprune=true&images=docker.io%2Flibrary%2Falpine%3A3",
		},
		{
			name:      "namespaced short name under localhost",
			target:    batchNoPrune + "&images=team%2Fapp%3Av1",
			inspects:  map[string][]string{"/images/team%2Fapp:v1/json": {ownedImageNamed(batchImageID, "job-123", "localhost/team/app:v1")}},
			wantQuery: "noprune=true&images=localhost%2Fteam%2Fapp%3Av1",
		},
		{
			name:      "namespaced short name under docker hub",
			target:    batchNoPrune + "&images=team%2Fapp%3Av1",
			inspects:  map[string][]string{"/images/team%2Fapp:v1/json": {ownedImageNamed(batchImageID, "job-123", "docker.io/team/app:v1")}},
			wantQuery: "noprune=true&images=docker.io%2Fteam%2Fapp%3Av1",
		},
		{
			name:      "localhost qualified tag is forwarded byte for byte",
			target:    batchNoPrune + "&images=localhost%2Fapp%3A1",
			inspects:  map[string][]string{"/images/localhost%2Fapp:1/json": {ownedImage(batchImageID, "job-123")}},
			wantQuery: "noprune=true&images=localhost%2Fapp%3A1",
		},
		{
			name:      "all=true with a list is admitted and the name is bound",
			target:    batchNoPrune + "&all=true&images=app%3A1&x=y",
			inspects:  map[string][]string{"/images/app:1/json": {ownedImageNamed(batchImageID, "job-123", "localhost/app:1")}},
			wantQuery: "noprune=true&all=true&images=localhost%2Fapp%3A1&x=y",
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

func TestImageBatchRemovalRefusesShortNamesItCannotBind(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		target   string
		inspects map[string][]string
	}{
		{
			name:     "image carries both candidates",
			target:   batchNoPrune + "&images=app%3A1",
			inspects: map[string][]string{"/images/app:1/json": {ownedImageNamed(batchImageID, "job-123", "localhost/app:1", "docker.io/library/app:1")}},
		},
		{
			name:     "resolved through another registry",
			target:   batchNoPrune + "&images=app%3A1",
			inspects: map[string][]string{"/images/app:1/json": {ownedImageNamed(batchImageID, "job-123", "quay.io/team/app:1")}},
		},
		{
			name:     "inspect without repo tags",
			target:   batchNoPrune + "&images=app%3A1",
			inspects: map[string][]string{"/images/app:1/json": {ownedImage(batchImageID, "job-123")}},
		},
		{
			name:     "sha512 spelled as a repository",
			target:   batchNoPrune + "&images=sha512%3Alatest",
			inspects: map[string][]string{"/images/sha512:latest/json": {ownedImageNamed(batchImageID, "job-123", "localhost/sha512:latest")}},
		},
		{
			name:   "one unbindable name refuses a mixed list",
			target: batchNoPrune + "&Images=app%3A1&images=registry.example%2Fteam%2Fapp%3A1&IMAGES=aaaa&images=sha256%3A" + batchImageID + "&images=other%3A1",
			inspects: map[string][]string{
				"/images/app:1/json":                           {ownedImageNamed(batchImageID, "job-123", "localhost/app:1")},
				"/images/registry.example%2Fteam%2Fapp:1/json": {ownedImage(batchImageID, "job-123")},
				"/images/aaaa/json":                            {ownedImage(batchImageID, "job-123")},
				"/images/sha256:" + batchImageID + "/json":     {ownedImage(batchImageID, "job-123")},
				"/images/other:1/json":                         {ownedImageNamed(batchOtherImageID, "job-123", "quay.io/other:1")},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			out := serveImageBatch(t, &queueDaemon{queues: tt.inspects}, tt.target)
			if out.reached || out.status != http.StatusForbidden || !strings.Contains(out.body, batchBindDenied) {
				t.Fatalf("status = %d reached = %v, want a 403 naming the short name refusal; body: %s", out.status, out.reached, out.body)
			}
		})
	}
}

func TestImageBatchRemovalContentReferencesNeedNoRepoTags(t *testing.T) {
	t.Parallel()
	digest := "sha256:" + batchOtherImageID
	tests := []struct {
		name      string
		reference string
		inspect   string
		wantQuery string
	}{
		{"qualified name at digest", "registry.example%2Fapp%40" + digest, "registry.example/app@" + digest, "images=registry.example%2Fapp%40" + digest},
		{"short name at digest", "app%40" + digest, "app@" + digest, "images=app%40" + digest},
		{"bare digest", digest, digest, "images=" + digest},
		{"full id", batchOtherImageID, batchOtherImageID, "images=" + batchOtherImageID},
		{"id prefix goes as the full id", "bbbb2222", "bbbb2222", "images=" + batchOtherImageID},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			daemon := &queueDaemon{queues: map[string][]string{
				"/images/" + strings.ReplaceAll(strings.ReplaceAll(tt.inspect, "/", "%2F"), "@", "@") + "/json": {ownedImage(batchOtherImageID, "job-123")},
			}}
			out := serveImageBatch(t, daemon, "/libpod/images/remove?noprune=true&"+"images="+tt.reference)
			if !out.reached || out.status != http.StatusNoContent {
				t.Fatalf("status = %d reached = %v; body: %s", out.status, out.reached, out.body)
			}
			if want := "noprune=true&" + tt.wantQuery; out.gotQuery != want {
				t.Fatalf("forwarded query = %q, want %q", out.gotQuery, want)
			}
		})
	}
}

func TestImageBatchRemovalMixedListRewritesEachKind(t *testing.T) {
	t.Parallel()
	daemon := &queueDaemon{queues: map[string][]string{
		"/images/app:1/json":                               {ownedImageNamed(batchImageID, "job-123", "localhost/app:1")},
		"/images/registry.example%2Fteam%2Fapp:1/json":     {ownedImage(batchImageID, "job-123")},
		"/images/bbbb2222/json":                            {ownedImage(batchOtherImageID, "job-123")},
		"/images/lib%2Fx@sha256:" + batchImageID + "/json": {ownedImage(batchImageID, "job-123")},
		"/images/" + batchImageID + "/json":                {ownedImage(batchImageID, "job-123")},
	}}
	target := batchNoPrune + "&Images=app%3A1&images=registry.example%2Fteam%2Fapp%3A1&IMAGES=bbbb2222&images=lib%2Fx%40sha256%3A" + batchImageID + "&images=" + batchImageID
	out := serveImageBatch(t, daemon, target)
	want := "noprune=true&Images=localhost%2Fapp%3A1&images=registry.example%2Fteam%2Fapp%3A1&IMAGES=" + batchOtherImageID + "&images=lib%2Fx%40sha256%3A" + batchImageID + "&images=" + batchImageID
	if !out.reached || out.status != http.StatusNoContent || out.gotQuery != want {
		t.Fatalf("status = %d reached = %v query = %q, want %q; body: %s", out.status, out.reached, out.gotQuery, want, out.body)
	}
}

func TestImageBatchRemovalForceWithShortNameIsDeniedBeforeAnyInspect(t *testing.T) {
	t.Parallel()
	daemon := &queueDaemon{queues: map[string][]string{"/images/app:1/json": {ownedImageNamed(batchImageID, "job-123", "localhost/app:1")}}}
	out := serveImageBatch(t, daemon, batchNoPrune+"&force=true&images=app%3A1")
	if out.reached || out.status != http.StatusForbidden || len(daemon.lookups) != 0 {
		t.Fatalf("status = %d reached = %v lookups = %v, want a 403 with no lookups", out.status, out.reached, daemon.lookups)
	}
}

// TestImageBatchRemovalShortNameFollowsInspectedImage is the first-match race:
// a later lookup of app:1 would find another owner's image, but the forwarded
// request names the stored name of the image the owner check read.
func TestImageBatchRemovalShortNameFollowsInspectedImage(t *testing.T) {
	t.Parallel()
	daemon := &queueDaemon{queues: map[string][]string{
		"/images/app:1/json": {
			ownedImageNamed(batchImageID, "job-123", "localhost/app:1"),
			ownedImageNamed(batchOtherImageID, "other", "registry.b/team/app:1"),
		},
	}}
	out := serveImageBatch(t, daemon, batchNoPrune+"&images=app%3A1")
	if !out.reached || out.gotQuery != "noprune=true&images=localhost%2Fapp%3A1" {
		t.Fatalf("reached = %v query = %q status = %d; body: %s", out.reached, out.gotQuery, out.status, out.body)
	}
}

func TestImageBatchRemovalUnboundShortNameUnderRollout(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"warn", "audit"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			daemon := &queueDaemon{queues: map[string][]string{"/images/app:1/json": {ownedImageNamed(batchImageID, "job-123", "quay.io/team/app:1")}}}
			meta := &logging.RequestMeta{RolloutMode: mode}
			req := httptest.NewRequest(http.MethodDelete, batchNoPrune+"&images=app%3A1", nil)
			req = req.WithContext(logging.WithMeta(req.Context(), meta))
			meta.NormPath = "/libpod/images/remove"
			gotQuery, reached := "", false
			rec := httptest.NewRecorder()
			MiddlewareWithRoundTripper(daemon, testLogger(), Options{Owner: "job-123", LabelKey: "com.sockguard.owner"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached, gotQuery = true, r.URL.RawQuery
				w.WriteHeader(http.StatusNoContent)
			})).ServeHTTP(rec, req)
			if !reached || rec.Code != http.StatusNoContent || gotQuery != "noprune=true&images=app%3A1" {
				t.Fatalf("status = %d reached = %v query = %q; body: %s", rec.Code, reached, gotQuery, rec.Body.String())
			}
			if meta.Decision != logging.DecisionWouldDeny || meta.ReasonCode != reasonCodeOwnerPolicyDeniedAccess {
				t.Fatalf("decision = %q code = %q, want would_deny %q", meta.Decision, meta.ReasonCode, reasonCodeOwnerPolicyDeniedAccess)
			}
		})
	}
}

// TestImageBatchRemovalDialsTheInspectDespiteTheLabelMemo covers the label memo
// keeping no repo tags: a removal batch fetches its own inspect.
func TestImageBatchRemovalDialsTheInspectDespiteTheLabelMemo(t *testing.T) {
	t.Parallel()
	meta := &logging.RequestMeta{}
	meta.RecordInspectedLabels(string(dockerresource.KindImage), "app:1", map[string]string{"com.sockguard.owner": "job-123"}, true)
	ctx := logging.WithMeta(t.Context(), meta)
	dials := 0
	inspect := reuseRequestInspect(func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error) {
		dials++
		return map[string]string{"com.sockguard.owner": "job-123"}, true, nil
	})
	if _, _, err := inspect(ctx, dockerresource.KindImage, "app:1"); err != nil || dials != 0 {
		t.Fatalf("plain inspect dials = %d err = %v, want the memo", dials, err)
	}
	removalCtx, _ := withImageBatchInspects(ctx)
	if _, _, err := inspect(removalCtx, dockerresource.KindImage, "app:1"); err != nil || dials != 1 {
		t.Fatalf("removal inspect dials = %d err = %v, want a dial", dials, err)
	}
}

func TestBindImageBatchRemovalName(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		reference string
		inspected imageBatchInspect
		wantBound string
		wantDeny  bool
	}{
		{"full id", batchImageID, imageBatchInspect{}, "", false},
		{"digest", "sha256:" + batchImageID, imageBatchInspect{}, "", false},
		{"name at digest", "app@sha256:" + batchImageID, imageBatchInspect{}, "", false},
		{"registry qualified", "registry.example/app:1", imageBatchInspect{}, "", false},
		{"localhost qualified", "localhost/app:1", imageBatchInspect{}, "", false},
		{"short on localhost", "app:1", imageBatchInspect{repoTags: []string{"localhost/app:1"}}, "localhost/app:1", false},
		{"short on docker hub", "app:1", imageBatchInspect{repoTags: []string{"docker.io/library/app:1"}}, "docker.io/library/app:1", false},
		{"both candidates", "app:1", imageBatchInspect{repoTags: []string{"localhost/app:1", "app:1"}}, "", true},
		{"neither candidate", "app:1", imageBatchInspect{repoTags: []string{"quay.io/app:1"}}, "", true},
		{"no tags", "app:1", imageBatchInspect{}, "", true},
		{"hex prefix of the id", "aaaa", imageBatchInspect{id: "sha256:" + batchImageID}, "", false},
		{"hex not a prefix of the id", "cafe", imageBatchInspect{id: "sha256:" + batchImageID}, "", true},
		{"hex that is also a name", "aaaa", imageBatchInspect{id: "sha256:" + batchImageID, repoTags: []string{"localhost/aaaa:latest"}}, "localhost/aaaa:latest", false},
		{"sha384 name", "sha384:latest", imageBatchInspect{id: "sha256:" + batchImageID}, "", true},
		{"unreadable name", "UPPER/Case:1", imageBatchInspect{id: "sha256:" + batchImageID}, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			bound, deny := bindImageBatchRemovalName(tt.reference, tt.inspected)
			if bound != tt.wantBound || (deny != "") != tt.wantDeny {
				t.Fatalf("bound = %q deny = %q, want bound %q deny %v", bound, deny, tt.wantBound, tt.wantDeny)
			}
			if deny != "" && deny != imageBatchDenyUnboundName {
				t.Fatalf("deny = %q, want the shared reason", deny)
			}
		})
	}
}

func TestImageBatchInspectsRecordKeepsAnEmptyEntryOnABadBody(t *testing.T) {
	t.Parallel()
	_, sink := withImageBatchInspects(t.Context())
	sink.record("app:1", []byte(`{"Id":"sha256:`+batchImageID+`","RepoTags":["localhost/app:1"]}`))
	sink.record("bad", []byte(`not json`))
	if got := sink.byReference["app:1"]; got.id != "sha256:"+batchImageID || len(got.repoTags) != 1 {
		t.Fatalf("recorded = %+v", got)
	}
	if got, ok := sink.byReference["bad"]; !ok || got.id != "" || got.repoTags != nil {
		t.Fatalf("bad body recorded = %+v, %v, want an empty entry", got, ok)
	}
	if imageBatchInspectsFrom(t.Context()) != nil {
		t.Fatal("a plain context has no sink")
	}
}

func TestPinImageBatchRemovalSwapsBoundNames(t *testing.T) {
	t.Parallel()
	const image = string(dockerresource.KindImage)
	batch := &imageBatchOwnershipReferences{boundNames: map[string]string{"app:1": "localhost/app:1"}}
	meta := &logging.RequestMeta{}
	meta.RecordInspectedIdentity(image, "app:1", batchImageID, true)
	req := httptest.NewRequest(http.MethodDelete, "/libpod/images/remove?images=app%3A1&images=other", nil)
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	if !pinImageBatchRemoval(testLogger(), httptest.NewRecorder(), req, "/libpod/images/remove", batch) {
		t.Fatal("pin refused a bound batch")
	}
	if want := "images=localhost%2Fapp%3A1&images=other"; req.URL.RawQuery != want {
		t.Fatalf("query = %q, want %q", req.URL.RawQuery, want)
	}

	// An identity the inspect could not establish is refused before the name
	// is swapped.
	meta = &logging.RequestMeta{}
	meta.RecordInspectedIdentity(image, "app:1", "", true)
	req = httptest.NewRequest(http.MethodDelete, "/libpod/images/remove?images=app%3A1", nil)
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	rec := httptest.NewRecorder()
	if pinImageBatchRemoval(testLogger(), rec, req, "/libpod/images/remove", batch) || rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want a 502 refusal", rec.Code)
	}
}
