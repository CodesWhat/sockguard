package credentialstream

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// testClock is a wall clock the test moves. Its timers fire after a
// millisecond whatever was asked for, so a jump of the clock is noticed the
// way a real re-check would notice it, and every requested wait is recorded.
type testClock struct {
	now    atomic.Int64
	mu     sync.Mutex
	waits  []time.Duration
	active atomic.Int32
}

var testBase = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

var testCredential = Credential{ID: "team-a", Profile: "ci"}

func expiresAt(d time.Duration) Lifetime {
	return Lifetime{Expires: testBase.Add(d), HasExpiry: true}
}

// newTestStream is a stream of testCredential, which expires in an hour of the
// test clock.
func newTestStream() (*Stream, *testClock, *Store) {
	c := &testClock{}
	c.now.Store(testBase.UnixNano())
	store := NewStore()
	store.Now = func() time.Time { return time.Unix(0, c.now.Load()) }
	stream := &Stream{
		State:        store.State(testCredential, expiresAt(time.Hour)),
		Profile:      testCredential.Profile,
		CredentialID: testCredential.ID,
		Now:          func() time.Time { return time.Unix(0, c.now.Load()) },
		NewTimer:     c.timer,
	}
	return stream, c, store
}

// stopBeing makes the test credential no longer good for the given cause.
func stopBeing(cause Cause, clock *testClock, store *Store) {
	if cause == CauseRemoved {
		store.Apply(nil)
		return
	}
	clock.jump(time.Hour)
}

var causes = []Cause{CauseExpired, CauseRemoved}

func (c *testClock) timer(d time.Duration) (<-chan time.Time, func()) {
	c.mu.Lock()
	c.waits = append(c.waits, d)
	c.mu.Unlock()
	c.active.Add(1)
	t := time.NewTimer(time.Millisecond)
	return t.C, func() { t.Stop(); c.active.Add(-1) }
}

func (c *testClock) jump(d time.Duration) { c.now.Add(int64(d)) }

func (c *testClock) requested() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.waits...)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestWatch(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		start time.Duration // clock jump before Watch
		jump  time.Duration // clock jump while watching
		want  bool
	}{
		{name: "not yet"},
		{name: "short of the expiry", jump: 59 * time.Minute},
		{name: "reaches the expiry", jump: time.Hour, want: true},
		{name: "jumps far past it", jump: 72 * time.Hour, want: true},
		{name: "already expired", start: 2 * time.Hour, want: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e, clock, _ := newTestStream()
			clock.jump(tt.start)
			var ran atomic.Int32
			stop := e.Watch(func(cause Cause) {
				if cause != CauseExpired {
					t.Errorf("cause = %q, want %q", cause, CauseExpired)
				}
				ran.Add(1)
			})
			if tt.jump != 0 {
				clock.jump(tt.jump)
			}
			if tt.want {
				waitFor(t, "end", func() bool { return ran.Load() == 1 })
			} else {
				time.Sleep(10 * time.Millisecond)
			}
			stop()
			stop()
			want := int32(0)
			if tt.want {
				want = 1
			}
			if ran.Load() != want {
				t.Fatalf("end ran %d times, want %d", ran.Load(), want)
			}
			for _, d := range clock.requested() {
				if d <= 0 || d > time.Minute {
					t.Fatalf("waited %s, want a re-check at least once a minute", d)
				}
			}
		})
	}
}

func TestWatchRealTimer(t *testing.T) {
	t.Parallel()
	store := NewStore()
	e := &Stream{State: store.State(testCredential, Lifetime{Expires: time.Now().Add(20 * time.Millisecond).Round(0), HasExpiry: true})}
	ended := make(chan struct{})
	stop := e.Watch(func(Cause) { close(ended) })
	defer stop()
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Fatal("end never ran")
	}
}

// Not parallel: it counts goroutines.
func TestWatchLeavesNothingBehind(t *testing.T) {
	baseline := runtime.NumGoroutine()
	e, clock, _ := newTestStream()
	stops := make([]func(), 50)
	for i := range stops {
		stops[i] = e.Watch(func(Cause) {})
	}
	for _, stop := range stops {
		stop()
	}
	waitFor(t, "goroutines to drain", func() bool { return runtime.NumGoroutine() <= baseline })
	if active := clock.active.Load(); active != 0 {
		t.Fatalf("%d timers were never released", active)
	}
	before := len(clock.requested())
	time.Sleep(10 * time.Millisecond)
	if after := len(clock.requested()); after != before {
		t.Fatalf("timers still being created after stop: %d then %d", before, after)
	}
}

type serveCase struct {
	server  *httptest.Server
	clock   *testClock
	store   *Store
	errors  *lockedBuffer
	ended   atomic.Int32
	handled chan struct{}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func newServeCase(t *testing.T, h2 bool, handler http.HandlerFunc) *serveCase {
	t.Helper()
	e, clock, store := newTestStream()
	c := &serveCase{clock: clock, store: store, errors: &lockedBuffer{}, handled: make(chan struct{})}
	e.OnStreamEnd = func(string, string, Cause) { c.ended.Add(1) }
	c.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(c.handled)
		e.Serve(w, r, handler)
	}))
	c.server.Config.ErrorLog = log.New(c.errors, "", 0)
	if h2 {
		c.server.EnableHTTP2 = true
		c.server.StartTLS()
	} else {
		c.server.Start()
	}
	c.server.Client().Timeout = 10 * time.Second
	t.Cleanup(c.server.Close)
	return c
}

func (c *serveCase) wait(t *testing.T) {
	t.Helper()
	select {
	case <-c.handled:
	case <-time.After(3 * time.Second):
		t.Fatal("the handler did not return after the stream was ended")
	}
}

func TestServeCutsAStartedResponse(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		h2    bool
		clean bool // the handler returns normally once canceled
	}{
		{name: "http/1.1"},
		{name: "http/1.1 handler returns cleanly", clean: true},
		{name: "http/2", h2: true},
		{name: "http/2 handler returns cleanly", h2: true, clean: true},
	} {
		for _, cause := range causes {
			t.Run(tt.name+" "+string(cause), func(t *testing.T) {
				t.Parallel()
				c := newServeCase(t, tt.h2, func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.WriteString(w, "first")
					_ = http.NewResponseController(w).Flush()
					<-r.Context().Done()
					if !tt.clean {
						panic(http.ErrAbortHandler)
					}
				})
				resp, err := c.server.Client().Get(c.server.URL)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = resp.Body.Close() }()
				if tt.h2 != (resp.ProtoMajor == 2) {
					t.Fatalf("protocol = %s", resp.Proto)
				}
				if _, err := io.ReadFull(resp.Body, make([]byte, 5)); err != nil {
					t.Fatal(err)
				}
				stopBeing(cause, c.clock, c.store)
				if _, err := io.ReadAll(resp.Body); err == nil {
					t.Fatal("the response ended cleanly, want a cut stream")
				}
				c.wait(t)
				if c.ended.Load() != 1 {
					t.Fatalf("OnStreamEnd ran %d times, want 1", c.ended.Load())
				}
				if strings.Contains(c.errors.String(), "panic") {
					t.Fatalf("server logged a panic: %s", c.errors.String())
				}
			})
		}
	}
}

// A client that stops reading leaves the handler blocked in Write, which
// canceling a context can't reach.
func TestServeUnblocksAWriterToAStalledClient(t *testing.T) {
	t.Parallel()
	for _, h2 := range []bool{false, true} {
		started := make(chan struct{})
		var once sync.Once
		var written atomic.Int64
		c := newServeCase(t, h2, func(w http.ResponseWriter, _ *http.Request) {
			chunk := make([]byte, 64<<10)
			for {
				n, err := w.Write(chunk)
				once.Do(func() { close(started) })
				written.Add(int64(n))
				if err != nil {
					return
				}
			}
		})
		resp, err := c.server.Client().Get(c.server.URL)
		if err != nil {
			t.Fatal(err)
		}
		<-started
		var last int64
		waitFor(t, "the writer to block", func() bool {
			time.Sleep(50 * time.Millisecond)
			now := written.Load()
			blocked := now == last
			last = now
			return blocked
		})
		c.store.Apply(nil)
		c.wait(t)
		_ = resp.Body.Close()
	}
}

func TestServeBeforeTheResponseHead(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		early   bool // no longer good when the request arrives
		handler func(w http.ResponseWriter, r *http.Request)
		calls   int32
	}{
		{name: "gone on arrival", early: true, handler: func(http.ResponseWriter, *http.Request) {}},
		{name: "handler answers 502", calls: 1, handler: func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
			w.Header().Set("X-Upstream", "1")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, "upstream failed")
		}},
		{name: "handler answers 200 and aborts", calls: 1, handler: func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
			if _, err := io.WriteString(w, "data"); err != nil {
				panic(http.ErrAbortHandler)
			}
		}},
		{name: "handler writes nothing", calls: 1, handler: func(_ http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}},
		{name: "upload still arriving", calls: 1, handler: func(_ http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
		}},
		{name: "hijack refused", calls: 1, handler: func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
			if _, _, err := http.NewResponseController(w).Hijack(); err == nil {
				panic("hijacked an ended request")
			}
		}},
	} {
		for _, cause := range causes {
			t.Run(tt.name+" "+string(cause), func(t *testing.T) {
				t.Parallel()
				var calls atomic.Int32
				arrived := make(chan struct{})
				c := newServeCase(t, false, func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					close(arrived)
					tt.handler(w, r)
				})
				if tt.early {
					stopBeing(cause, c.clock, c.store)
				}
				body, upload := io.Pipe()
				defer func() { _ = upload.Close() }()
				var reqBody io.Reader
				if tt.name == "upload still arriving" {
					reqBody = body
				}
				req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, c.server.URL, reqBody)
				if err != nil {
					t.Fatal(err)
				}
				if tt.calls > 0 {
					go func() { <-arrived; stopBeing(cause, c.clock, c.store) }()
				}
				resp, err := c.server.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = resp.Body.Close() }()
				got, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatal(err)
				}
				if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(got), RejectedMessage) {
					t.Fatalf("status = %d body = %q, want the credential 401", resp.StatusCode, got)
				}
				if resp.Header.Get("WWW-Authenticate") != challenge || resp.Header.Get("X-Upstream") != "" {
					t.Fatalf("headers = %v", resp.Header)
				}
				c.wait(t)
				if calls.Load() != tt.calls {
					t.Fatalf("handler calls = %d, want %d", calls.Load(), tt.calls)
				}
				// Refused before the handler ran is an ordinary denial. A
				// request the handler had is reported once.
				if got := c.ended.Load(); got != tt.calls {
					t.Fatalf("ended streams = %d, want %d", got, tt.calls)
				}
			})
		}
	}
}

// The head is refused even when the handler writes it before the watcher has
// woken: a removal is seen at once.
func TestServeRefusesAHeadWrittenRightAfterRemoval(t *testing.T) {
	t.Parallel()
	for _, hijack := range []bool{false, true} {
		for range 50 {
			stream, _, store := newTestStream()
			rec := httptest.NewRecorder()
			stream.Serve(rec, httptest.NewRequest(http.MethodGet, "/events", nil), func(w http.ResponseWriter, _ *http.Request) {
				store.Apply(nil)
				if hijack {
					if _, _, err := http.NewResponseController(w).Hijack(); !errors.Is(err, errStreamEnded) {
						t.Errorf("Hijack() error = %v, want %v", err, errStreamEnded)
					}
				}
				w.WriteHeader(http.StatusOK)
			})
			if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), RejectedMessage) {
				t.Fatalf("status = %d body = %q, want the credential 401", rec.Code, rec.Body)
			}
		}
	}
}

func TestServeLeavesAFinishedRequestAlone(t *testing.T) {
	t.Parallel()
	c := newServeCase(t, false, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "done")
	})
	resp, err := c.server.Client().Get(c.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "done" || c.ended.Load() != 0 {
		t.Fatalf("body = %q err = %v ended = %d", body, err, c.ended.Load())
	}
}

func TestTrackClosesAtOnceOnAnEndedGuard(t *testing.T) {
	t.Parallel()
	g := &Guard{ResponseWriter: httptest.NewRecorder(), cancel: func() {}}
	g.end(CauseRemoved)
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	Track(g, a)
	if _, err := a.Write([]byte("x")); err == nil {
		t.Fatal("Track left the connection open")
	}
}
