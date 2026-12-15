package filter

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// boundedCtxDeadline is how long a build-body inspection may take in a test.
// The bodies are a few hundred bytes, so a real run finishes in microseconds.
// The bound is only there so a reader that stops advancing ends the test with
// a failure instead of spinning until the package timeout.
const boundedCtxDeadline = 5 * time.Second

// boundedCtxStalled is set the first time any bounded context runs out. Every
// context handed out afterwards is already expired, so the rest of a package
// run that is hitting the same stall fails at once instead of waiting out the
// deadline once per test.
var boundedCtxStalled atomic.Bool

// boundedCtx returns a context that fails the test when it runs out before the
// test ends. The code under test reads its body through ctxReader and
// ctxReadSeeker, which only stop early once ctx is done, so a stall there shows
// up as the context expiring rather than as the call returning an error.
func boundedCtx(t testing.TB) context.Context {
	t.Helper()
	deadline := time.Now().Add(boundedCtxDeadline)
	if boundedCtxStalled.Load() {
		deadline = time.Now().Add(-time.Second)
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	stop := context.AfterFunc(ctx, func() {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			boundedCtxStalled.Store(true)
		}
	})
	t.Cleanup(func() {
		expired := errors.Is(ctx.Err(), context.DeadlineExceeded)
		stop()
		cancel()
		if expired {
			t.Errorf("a build body read did not finish within %s, a reader is not making progress", boundedCtxDeadline)
		}
	})
	return ctx
}

// boundedRequest is httptest.NewRequest with a boundedCtx request context.
func boundedRequest(t testing.TB, method, target string, body io.Reader) *http.Request {
	t.Helper()
	return httptest.NewRequest(method, target, body).WithContext(boundedCtx(t))
}

// fuzzBoundedRequest is boundedRequest for fuzz targets. Go reuses a fuzz
// worker across inputs without resetting package globals, so it must not read
// or set boundedCtxStalled: each input gets its own deadline and is judged on
// its own, and a replay in a fresh process behaves the same.
func fuzzBoundedRequest(t testing.TB, method, target string, body io.Reader) *http.Request {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), boundedCtxDeadline)
	t.Cleanup(func() {
		expired := errors.Is(ctx.Err(), context.DeadlineExceeded)
		cancel()
		if expired {
			t.Errorf("a build body read did not finish within %s, a reader is not making progress", boundedCtxDeadline)
		}
	})
	return httptest.NewRequest(method, target, body).WithContext(ctx)
}
