package filter

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"testing"
	"time"
)

func spoolTestRequest(size int) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/build", bytes.NewReader(make([]byte, size)))
	r.ContentLength = int64(size)
	return r
}

func budgetUsed(b *spoolBudget) int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

func TestSpoolBudgetIsSharedAcrossConcurrentSpools(t *testing.T) {
	t.Parallel()
	const mib = 1 << 20
	budget := newSpoolBudget(3 * mib)
	deps := defaultIODeps()
	deps.SpoolBudget = budget

	first := spoolTestRequest(2 * mib)
	if _, size, err := deps.spoolRequestBodyToTempFile(first, "sockguard-test-", 8*mib); err != nil || size != 2*mib {
		t.Fatalf("first spool = size %d, err %v; want 2 MiB, nil", size, err)
	}
	if used := budgetUsed(budget); used != 2*mib {
		t.Fatalf("budget used after first spool = %d, want exactly the bytes spooled (%d)", used, 2*mib)
	}

	second := spoolTestRequest(2 * mib)
	_, _, err := deps.spoolRequestBodyToTempFile(second, "sockguard-test-", 8*mib)
	rejection, ok := requestRejectionFromError(err)
	if !ok {
		t.Fatalf("second spool err = %v, want a request rejection", err)
	}
	if rejection.status != http.StatusServiceUnavailable || rejection.reasonCode != reasonCodeSpoolBudgetExceeded || !rejection.hard {
		t.Fatalf("rejection = %+v, want a hard 503 under %q", rejection, reasonCodeSpoolBudgetExceeded)
	}
	if used := budgetUsed(budget); used != 2*mib {
		t.Fatalf("a refused spool left budget at %d, want it back at %d", used, 2*mib)
	}

	// Releasing the first request's file makes room again.
	if err := first.Body.Close(); err != nil {
		t.Fatalf("closing the first spool: %v", err)
	}
	if err := first.Body.Close(); err != nil {
		t.Fatalf("closing the first spool twice: %v", err)
	}
	if used := budgetUsed(budget); used != 0 {
		t.Fatalf("budget used after close = %d, want 0 (and a second Close must not release twice)", used)
	}
	third := spoolTestRequest(2 * mib)
	if _, _, err := deps.spoolRequestBodyToTempFile(third, "sockguard-test-", 8*mib); err != nil {
		t.Fatalf("spool after release: %v", err)
	}
	_ = third.Body.Close()
	if used := budgetUsed(budget); used != 0 {
		t.Fatalf("budget used at end = %d, want 0", used)
	}
}

func TestSpoolBudgetReleasedWhenTheBodyReadFails(t *testing.T) {
	t.Parallel()
	budget := newSpoolBudget(8 << 20)
	deps := defaultIODeps()
	deps.SpoolBudget = budget

	readErr := errors.New("client went away")
	r := httptest.NewRequest(http.MethodPost, "/build", io.MultiReader(bytes.NewReader(make([]byte, 3<<20)), errReader{readErr}))
	if _, _, err := deps.spoolRequestBodyToTempFile(r, "sockguard-test-", 4<<20); !errors.Is(err, readErr) {
		t.Fatalf("spool err = %v, want the read error", err)
	}
	if used := budgetUsed(budget); used != 0 {
		t.Fatalf("budget used after a failed spool = %d, want 0", used)
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestSpoolBudgetHoldsOnlyWhatArrived(t *testing.T) {
	t.Parallel()
	budget := newSpoolBudget(64 << 20)
	deps := defaultIODeps()
	deps.SpoolBudget = budget

	// A tiny body declared against a large limit reserves its own size, not
	// the limit.
	r := spoolTestRequest(1000)
	if _, _, err := deps.spoolRequestBodyToTempFile(r, "sockguard-test-", 512<<20); err != nil {
		t.Fatal(err)
	}
	if used := budgetUsed(budget); used != 1000 {
		t.Fatalf("budget used = %d, want 1000", used)
	}
	_ = r.Body.Close()
}

func TestSpoolBudgetTooLargeBodyStillReleasesOnClose(t *testing.T) {
	t.Parallel()
	budget := newSpoolBudget(64 << 20)
	deps := defaultIODeps()
	deps.SpoolBudget = budget

	r := spoolTestRequest(3 << 20)
	spool, _, err := deps.spoolRequestBodyToTempFile(r, "sockguard-test-", 2<<20)
	if err != nil || !spool.tooLarge {
		t.Fatalf("spool = %+v, err %v; want a too-large spool", spool, err)
	}
	if used := budgetUsed(budget); used != 2<<20+1 {
		t.Fatalf("budget used = %d, want limit+1 (%d)", used, 2<<20+1)
	}
	_ = r.Body.Close()
	if used := budgetUsed(budget); used != 0 {
		t.Fatalf("budget used after close = %d, want 0", used)
	}
}

func TestBuildSpoolShareLeavesRoomForOthers(t *testing.T) {
	t.Parallel()
	all := newSpoolBudget(10)
	builds := all.share(6)

	if !builds.reserve(6) || builds.reserve(1) {
		t.Fatal("builds should get their share and no more")
	}
	if !all.reserve(4) || all.reserve(1) {
		t.Fatal("others should get what builds can't have, and no more")
	}
	builds.release(2)
	if !all.reserve(2) {
		t.Fatal("what a build releases should go back to everyone")
	}
	if builds.reserve(1) {
		t.Fatal("a build got space the whole budget doesn't have")
	}
	builds.release(4)
	all.release(6)
	if all.used != 0 || builds.used != 0 {
		t.Fatalf("still reserved: all = %d, builds = %d", all.used, builds.used)
	}
}

func TestBuildsDrawFromTheirShare(t *testing.T) {
	t.Parallel()
	if got := (ioDeps{}).forBuild().spoolBudget(); got != processBuildSpoolBudget || got.parent != processSpoolBudget {
		t.Error("a build should draw from the build share of the process budget")
	}
	if got := (ioDeps{}).spoolBudget(); got != processSpoolBudget {
		t.Error("other uploads should draw from the whole budget")
	}
	if maxBuildSpoolBytes+DefaultImageLoadMaxBodyBytes > defaultSpoolBudgetBytes {
		t.Error("builds at their limit leave no room for an image load")
	}
}

// The proxy's transport closes a body once it's sent, so an upload's space comes
// back while the daemon is still working on the request.
func TestSpoolSpaceReturnsOnceTheBodyIsSent(t *testing.T) {
	t.Parallel()
	sent, finish := make(chan struct{}), make(chan struct{})
	daemon := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(sent)
		<-finish
	}))
	defer daemon.Close()
	target, err := url.Parse(daemon.URL)
	if err != nil {
		t.Fatal(err)
	}

	budget := newSpoolBudget(1 << 20)
	r := spoolTestRequest(1000)
	deps := defaultIODeps()
	deps.SpoolBudget = budget
	if _, _, err := deps.spoolRequestBodyToTempFile(r, "sockguard-test-", 1<<20); err != nil {
		t.Fatal(err)
	}
	if budgetUsed(budget) == 0 {
		t.Fatal("the spool reserved nothing")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		httputil.NewSingleHostReverseProxy(target).ServeHTTP(httptest.NewRecorder(), r)
	}()
	<-sent
	returned := false
	for range 500 {
		if returned = budgetUsed(budget) == 0; returned {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(finish)
	<-done
	if !returned {
		t.Error("the space was still held after the body was sent")
	}
}
