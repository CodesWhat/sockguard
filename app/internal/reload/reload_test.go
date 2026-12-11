package reload

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
)

// fakeWatcher implements Watcher for tests so we can drive event delivery
// deterministically without standing up a real inotify / kqueue watch.
type fakeWatcher struct {
	events chan fsnotify.Event
	errors chan error

	// closeErr, when set, is returned by Close() instead of nil — used to
	// exercise the watcher.Close() error-logging branch in Run()'s defer.
	closeErr error

	mu      sync.Mutex
	closed  bool
	watched map[string]struct{}
}

func newFakeWatcher() *fakeWatcher {
	return &fakeWatcher{
		events:  make(chan fsnotify.Event, 16),
		errors:  make(chan error, 8),
		watched: make(map[string]struct{}),
	}
}

func (f *fakeWatcher) Add(path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return errors.New("fake watcher closed")
	}
	f.watched[path] = struct{}{}
	return nil
}

func (f *fakeWatcher) Remove(path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.watched, path)
	return nil
}

func (f *fakeWatcher) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	f.closed = true
	close(f.events)
	close(f.errors)
	return f.closeErr
}

func (f *fakeWatcher) Events() <-chan fsnotify.Event { return f.events }
func (f *fakeWatcher) Errors() <-chan error          { return f.errors }

type pollReadyWatcher struct {
	*fakeWatcher
	ready chan struct{}
	once  sync.Once
}

func (f *pollReadyWatcher) Events() <-chan fsnotify.Event {
	f.once.Do(func() { close(f.ready) })
	return f.fakeWatcher.Events()
}

// emit sends an event into the channel — blocking is fine for tests since
// the buffer is sized generously.
func (f *fakeWatcher) emit(ev fsnotify.Event) {
	f.events <- ev
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// syncBuffer is a concurrency-safe io.Writer wrapping a bytes.Buffer, used
// to capture slog output for assertions on which log lines a
// mutation-covered branch produces (the loop and safeOnReload write from a
// background goroutine while the test reads).
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// capturingLogger returns a *slog.Logger writing plain text to a
// concurrency-safe buffer tests can inspect for specific log lines.
func capturingLogger() (*slog.Logger, *syncBuffer) {
	buf := &syncBuffer{}
	return slog.New(slog.NewTextHandler(buf, nil)), buf
}

// TestNewRejectsMissingPath / OnReload covers the construction guards.
func TestNewRejectsMissingPath(t *testing.T) {
	t.Parallel()
	_, err := New(Options{OnReload: func() {}})
	if err == nil {
		t.Fatal("expected error when Path is empty")
	}
}

func TestNewRejectsMissingOnReload(t *testing.T) {
	t.Parallel()
	_, err := New(Options{Path: "/tmp/cfg.yaml"})
	if err == nil {
		t.Fatal("expected error when OnReload is nil")
	}
}

func TestNewAbsolvesPath(t *testing.T) {
	t.Parallel()
	r, err := New(Options{Path: "cfg.yaml", OnReload: func() {}})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	if !filepath.IsAbs(r.opts.Path) {
		t.Fatalf("Path = %q, want absolute", r.opts.Path)
	}
}

// TestTriggerInvokesOnReloadAfterDebounce verifies the manual trigger
// path: a single Trigger() should fire OnReload exactly once after the
// debounce window elapses.
// TestDebouncerArmRespectsPositiveInterval covers the interval<=0 clamp in
// debouncer.arm(): a positive duration must be used as given, not clamped
// to the 1-microsecond floor that arm() reserves for duration<=0. Arming
// with 300ms must therefore stay quiet inside a much shorter window and
// only fire once the real window elapses.
func TestDebouncerArmRespectsPositiveInterval(t *testing.T) {
	t.Parallel()

	d := newDebouncer(300 * time.Millisecond)
	defer d.close()
	d.arm()

	select {
	case <-d.fired():
		t.Fatal("debounce fired early")
	case <-time.After(50 * time.Millisecond):
	}

	select {
	case <-d.fired():
	case <-time.After(2 * time.Second):
		t.Fatal("debounce did not fire within deadline")
	}
}

func TestTriggerInvokesOnReloadAfterDebounce(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte("rules: []"), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	fw := newFakeWatcher()
	reloadCount := atomic.Int64{}
	fired := make(chan struct{}, 4)

	r, err := New(Options{
		Path:     cfgPath,
		Debounce: 30 * time.Millisecond,
		Logger:   discardLogger(),
		NewWatcher: func() (Watcher, error) {
			return fw, nil
		},
		SignalNotify: func(c chan<- os.Signal, _ ...os.Signal) {},
		SignalStop:   func(c chan<- os.Signal) {},
		OnReload: func() {
			reloadCount.Add(1)
			fired <- struct{}{}
		},
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = r.Run(ctx)
	}()

	r.Trigger()
	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("OnReload did not fire within 1s after Trigger")
	}

	cancel()
	<-done
	if got := reloadCount.Load(); got != 1 {
		t.Fatalf("OnReload count = %d, want 1", got)
	}
}

// TestMultipleTriggersCoalesce verifies the debounce contract — three
// triggers inside the window collapse to a single OnReload call.
func TestMultipleTriggersCoalesce(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte(""), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	fw := newFakeWatcher()
	reloadCount := atomic.Int64{}
	fired := make(chan struct{}, 8)

	r, err := New(Options{
		Path:     cfgPath,
		Debounce: 50 * time.Millisecond,
		Logger:   discardLogger(),
		NewWatcher: func() (Watcher, error) {
			return fw, nil
		},
		SignalNotify: func(c chan<- os.Signal, _ ...os.Signal) {},
		SignalStop:   func(c chan<- os.Signal) {},
		OnReload: func() {
			reloadCount.Add(1)
			fired <- struct{}{}
		},
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); _ = r.Run(ctx) }()

	r.Trigger()
	r.Trigger()
	r.Trigger()

	select {
	case <-fired:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("OnReload did not fire")
	}

	// Wait long enough for a second OnReload to land if one were going
	// to. 100ms is twice the debounce window with margin.
	select {
	case <-fired:
		t.Fatal("OnReload fired again — bursts did not coalesce")
	case <-time.After(100 * time.Millisecond):
	}

	cancel()
	<-done
	if got := reloadCount.Load(); got != 1 {
		t.Fatalf("OnReload count = %d, want 1 (coalesced)", got)
	}
}

// TestFileWriteEventTriggersReload exercises the fsnotify path: a Write
// event targeting the configured file fires OnReload after debouncing.
func TestFileWriteEventTriggersReload(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte(""), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	fw := newFakeWatcher()
	fired := make(chan struct{}, 4)

	r, err := New(Options{
		Path:     cfgPath,
		Debounce: 30 * time.Millisecond,
		Logger:   discardLogger(),
		NewWatcher: func() (Watcher, error) {
			return fw, nil
		},
		SignalNotify: func(c chan<- os.Signal, _ ...os.Signal) {},
		SignalStop:   func(c chan<- os.Signal) {},
		OnReload:     func() { fired <- struct{}{} },
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); _ = r.Run(ctx) }()

	fw.emit(fsnotify.Event{Name: cfgPath, Op: fsnotify.Write})

	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("OnReload did not fire after file write event")
	}
	cancel()
	<-done
}

// TestFileEventForOtherFileIsIgnored verifies that events for sibling
// files in the watched dir don't trigger spurious reloads.
func TestFileEventForOtherFileIsIgnored(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte(""), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	fw := newFakeWatcher()
	fired := make(chan struct{}, 4)

	r, err := New(Options{
		Path:         cfgPath,
		Debounce:     30 * time.Millisecond,
		Logger:       discardLogger(),
		NewWatcher:   func() (Watcher, error) { return fw, nil },
		SignalNotify: func(c chan<- os.Signal, _ ...os.Signal) {},
		SignalStop:   func(c chan<- os.Signal) {},
		OnReload:     func() { fired <- struct{}{} },
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); _ = r.Run(ctx) }()

	fw.emit(fsnotify.Event{Name: filepath.Join(dir, "other.yaml"), Op: fsnotify.Write})

	select {
	case <-fired:
		t.Fatal("OnReload fired for unrelated file")
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	<-done
}

// TestSignalTriggersReload checks the SIGHUP path through an injected
// signal source. The injected SignalNotify wires the reloader's channel
// to a test-controlled producer.
func TestSignalTriggersReload(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte(""), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	fw := newFakeWatcher()
	fired := make(chan struct{}, 4)

	var captured chan<- os.Signal
	captureMu := sync.Mutex{}
	notify := func(c chan<- os.Signal, _ ...os.Signal) {
		captureMu.Lock()
		captured = c
		captureMu.Unlock()
	}
	stop := func(chan<- os.Signal) {}

	r, err := New(Options{
		Path:         cfgPath,
		Debounce:     30 * time.Millisecond,
		Logger:       discardLogger(),
		NewWatcher:   func() (Watcher, error) { return fw, nil },
		SignalNotify: notify,
		SignalStop:   stop,
		OnReload:     func() { fired <- struct{}{} },
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); _ = r.Run(ctx) }()

	// Wait for installSignalHandler to register the channel.
	deadline := time.Now().Add(time.Second)
	for {
		captureMu.Lock()
		c := captured
		captureMu.Unlock()
		if c != nil {
			c <- syscall.SIGHUP
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("signal channel was never registered")
		}
		time.Sleep(time.Millisecond)
	}

	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("OnReload did not fire after signal")
	}
	cancel()
	<-done
}

// TestWatcherErrorDoesNotKillLoop confirms a transient watcher error is
// logged but the loop continues to serve subsequent triggers.
func TestWatcherErrorDoesNotKillLoop(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte(""), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	fw := newFakeWatcher()
	fired := make(chan struct{}, 4)

	r, err := New(Options{
		Path:         cfgPath,
		Debounce:     30 * time.Millisecond,
		Logger:       discardLogger(),
		NewWatcher:   func() (Watcher, error) { return fw, nil },
		SignalNotify: func(c chan<- os.Signal, _ ...os.Signal) {},
		SignalStop:   func(chan<- os.Signal) {},
		OnReload:     func() { fired <- struct{}{} },
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); _ = r.Run(ctx) }()

	fw.errors <- errors.New("transient watcher hiccup")

	// Loop must still process triggers after surfacing the error.
	r.Trigger()
	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("OnReload did not fire after watcher error")
	}
	cancel()
	<-done
}

// TestContextCancelExitsCleanly verifies the loop returns when ctx is
// canceled and that any in-flight OnReload completes first.
func TestContextCancelExitsCleanly(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte(""), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	fw := newFakeWatcher()
	r, err := New(Options{
		Path:         cfgPath,
		Debounce:     time.Millisecond,
		Logger:       discardLogger(),
		NewWatcher:   func() (Watcher, error) { return fw, nil },
		SignalNotify: func(c chan<- os.Signal, _ ...os.Signal) {},
		SignalStop:   func(chan<- os.Signal) {},
		OnReload:     func() {},
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run() = %v, want nil after cancel", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run() did not return after context cancel")
	}
}

// watchReadyWatcher wraps a real fsnotify Watcher and closes a ready
// channel the first time Add succeeds, giving tests a clean signal that
// the watch is active before they mutate the filesystem.
type watchReadyWatcher struct {
	Watcher
	once  sync.Once
	ready chan struct{}
}

func (w *watchReadyWatcher) Add(path string) error {
	err := w.Watcher.Add(path)
	if err == nil {
		w.once.Do(func() { close(w.ready) })
	}
	return err
}

// TestRealFsnotifyEndToEnd is a smoke test against the real fsnotify
// watcher. Touching the file should trigger a reload. Skipped on
// platforms where filesystem notifications are not available.
func TestRealFsnotifyEndToEnd(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte("rules: []\n"), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	watchReady := make(chan struct{})
	fired := make(chan struct{}, 4)
	r, err := New(Options{
		Path:         cfgPath,
		Debounce:     30 * time.Millisecond,
		Logger:       discardLogger(),
		SignalNotify: func(c chan<- os.Signal, _ ...os.Signal) {},
		SignalStop:   func(chan<- os.Signal) {},
		OnReload:     func() { fired <- struct{}{} },
		NewWatcher: func() (Watcher, error) {
			w, err := fsnotify.NewWatcher()
			if err != nil {
				return nil, err
			}
			return &watchReadyWatcher{
				Watcher: &fsnotifyWatcher{w: w},
				ready:   watchReady,
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); _ = r.Run(ctx) }()

	// Wait for fsnotify to register the watch before mutating the file.
	select {
	case <-watchReady:
	case <-time.After(5 * time.Second):
		t.Fatal("fsnotify watch was never registered")
	}

	if err := os.WriteFile(cfgPath, []byte("rules: [{match: {method: GET, path: /foo}, action: allow}]\n"), 0o600); err != nil {
		t.Fatalf("rewrite cfg: %v", err)
	}

	select {
	case <-fired:
	case <-time.After(3 * time.Second):
		t.Fatal("OnReload did not fire after real file write")
	}
	cancel()
	<-done
}

// TestRenameEventTriggersReload verifies that an fsnotify.Rename event
// targeting the config file arms the debounce and fires OnReload. Atomic
// rename (mv tempfile → cfg.yaml) is the dominant safe-write pattern used
// by editors, Ansible, kustomize, and Helm.
func TestRenameEventTriggersReload(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte(""), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	fw := newFakeWatcher()
	fired := make(chan struct{}, 4)

	r, err := New(Options{
		Path:         cfgPath,
		Debounce:     30 * time.Millisecond,
		Logger:       discardLogger(),
		NewWatcher:   func() (Watcher, error) { return fw, nil },
		SignalNotify: func(c chan<- os.Signal, _ ...os.Signal) {},
		SignalStop:   func(chan<- os.Signal) {},
		OnReload:     func() { fired <- struct{}{} },
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); _ = r.Run(ctx) }()

	fw.emit(fsnotify.Event{Name: cfgPath, Op: fsnotify.Rename})

	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("OnReload did not fire after fsnotify.Rename event")
	}
	cancel()
	<-done
}

// TestCreateEventTriggersReload verifies that a standalone fsnotify.Create
// event fires OnReload. This matches the "file first appears" scenario and
// the second half of an atomic-rename sequence on macOS kqueue.
func TestCreateEventTriggersReload(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte(""), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	fw := newFakeWatcher()
	fired := make(chan struct{}, 4)

	r, err := New(Options{
		Path:         cfgPath,
		Debounce:     30 * time.Millisecond,
		Logger:       discardLogger(),
		NewWatcher:   func() (Watcher, error) { return fw, nil },
		SignalNotify: func(c chan<- os.Signal, _ ...os.Signal) {},
		SignalStop:   func(chan<- os.Signal) {},
		OnReload:     func() { fired <- struct{}{} },
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); _ = r.Run(ctx) }()

	fw.emit(fsnotify.Event{Name: cfgPath, Op: fsnotify.Create})

	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("OnReload did not fire after fsnotify.Create event")
	}
	cancel()
	<-done
}

// TestRemoveThenCreateEventSequenceTriggersReload verifies that a Remove
// followed by a Create on the same path (the macOS kqueue atomic-rename
// teardown-and-restore sequence) debounces into exactly one OnReload call.
func TestRemoveThenCreateEventSequenceTriggersReload(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte(""), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	fw := newFakeWatcher()
	reloadCount := atomic.Int64{}
	fired := make(chan struct{}, 8)

	r, err := New(Options{
		Path:     cfgPath,
		Debounce: 30 * time.Millisecond,
		Logger:   discardLogger(),
		NewWatcher: func() (Watcher, error) {
			return fw, nil
		},
		SignalNotify: func(c chan<- os.Signal, _ ...os.Signal) {},
		SignalStop:   func(chan<- os.Signal) {},
		OnReload: func() {
			reloadCount.Add(1)
			fired <- struct{}{}
		},
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); _ = r.Run(ctx) }()

	// Emit Remove then Create in quick succession — should coalesce.
	fw.emit(fsnotify.Event{Name: cfgPath, Op: fsnotify.Remove})
	fw.emit(fsnotify.Event{Name: cfgPath, Op: fsnotify.Create})

	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("OnReload did not fire after Remove+Create sequence")
	}

	// Allow time for a second spurious fire to surface before asserting count.
	select {
	case <-fired:
		t.Fatal("OnReload fired a second time — Remove+Create was not debounced")
	case <-time.After(100 * time.Millisecond):
	}

	cancel()
	<-done
	if got := reloadCount.Load(); got != 1 {
		t.Fatalf("OnReload count = %d, want 1 (debounced)", got)
	}
}

// TestContextCancelReleasesSignalHandler verifies that canceling the
// context causes Run to exit and releases the goroutines it started
// (the event loop and the signal handler). The goroutine count after
// shutdown must return to the pre-Run baseline within a small tolerance.
func TestContextCancelReleasesSignalHandler(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte(""), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	fw := newFakeWatcher()

	// Capture the signal channel so we can verify stop is called, but
	// keep a no-op implementation to avoid touching real OS signals.
	stopCalled := make(chan struct{}, 1)
	r, err := New(Options{
		Path:         cfgPath,
		Debounce:     time.Millisecond,
		Logger:       discardLogger(),
		NewWatcher:   func() (Watcher, error) { return fw, nil },
		SignalNotify: func(c chan<- os.Signal, _ ...os.Signal) {},
		SignalStop: func(c chan<- os.Signal) {
			select {
			case stopCalled <- struct{}{}:
			default:
			}
		},
		OnReload: func() {},
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}

	// Allow any background runtime goroutines to settle before we baseline.
	runtime.Gosched()
	baseline := runtime.NumGoroutine()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()

	// Cancel and wait for Run to return.
	cancel()
	select {
	case runErr := <-done:
		if runErr != nil {
			t.Fatalf("Run() = %v, want nil", runErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run() did not return after context cancel")
	}

	// Confirm signal handler was stopped.
	select {
	case <-stopCalled:
	case <-time.After(time.Second):
		t.Fatal("SignalStop was not called after context cancel")
	}

	// Poll until goroutine count settles back to baseline (±1 to tolerate
	// transient runtime goroutines), up to a 2-second deadline.
	deadline := time.Now().Add(2 * time.Second)
	for {
		current := runtime.NumGoroutine()
		if current <= baseline+1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine leak: started with %d, now have %d after Run exit", baseline, current)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// TestPollFallbackFiresOnMtimeChange exercises the stat-based fallback used
// on inotify-unreliable backends (Synology / DSM btrfs bind-mounts, some
// FUSE setups). The fsnotify channel is left idle; the loop only learns
// the file changed by re-statting it.
func TestPollFallbackFiresOnMtimeChange(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte("v1"), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	fw := &pollReadyWatcher{fakeWatcher: newFakeWatcher(), ready: make(chan struct{})}
	reloadCount := atomic.Int64{}
	fired := make(chan struct{}, 4)

	r, err := New(Options{
		Path:         cfgPath,
		Debounce:     -1, // immediate fire so tests don't wait for debounce
		PollInterval: 20 * time.Millisecond,
		Logger:       discardLogger(),
		NewWatcher: func() (Watcher, error) {
			return fw, nil
		},
		SignalNotify: func(c chan<- os.Signal, _ ...os.Signal) {},
		SignalStop:   func(c chan<- os.Signal) {},
		OnReload: func() {
			reloadCount.Add(1)
			fired <- struct{}{}
		},
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); _ = r.Run(ctx) }()

	t.Cleanup(func() { cancel(); <-done })

	// Events is first evaluated by loop's select after setupPoller seeds the
	// baseline. Wait for that point before changing the file.
	select {
	case <-fw.ready:
	case <-time.After(2 * time.Second):
		t.Fatal("reload loop did not reach its first select")
	}

	// Rewrite the file with new content + advance mtime so size, mtime, and
	// inode all move. Truncate+write keeps inode but bumps size and mtime;
	// chtimes guarantees mtime moves even on coarse filesystems.
	if err := os.WriteFile(cfgPath, []byte("v2-with-more-bytes"), 0o600); err != nil {
		t.Fatalf("write cfg v2: %v", err)
	}
	future := time.Now().Add(time.Second)
	if err := os.Chtimes(cfgPath, future, future); err != nil {
		t.Fatalf("chtimes: %v", err)
	}

	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("poll fallback did not fire reload within 1s after file mutation")
	}
	cancel()
	<-done
	if got := reloadCount.Load(); got < 1 {
		t.Fatalf("OnReload count = %d, want at least 1", got)
	}
}

// TestPollFallbackIdleWhenFileUnchanged confirms the poll path does not
// arm reload when the file hasn't moved. Without this guard, the periodic
// stat would generate spurious reload work on every tick.
func TestPollFallbackIdleWhenFileUnchanged(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte("static"), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	fw := newFakeWatcher()
	reloadCount := atomic.Int64{}

	r, err := New(Options{
		Path:         cfgPath,
		Debounce:     -1,
		PollInterval: 20 * time.Millisecond,
		Logger:       discardLogger(),
		NewWatcher: func() (Watcher, error) {
			return fw, nil
		},
		SignalNotify: func(c chan<- os.Signal, _ ...os.Signal) {},
		SignalStop:   func(c chan<- os.Signal) {},
		OnReload:     func() { reloadCount.Add(1) },
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); _ = r.Run(ctx) }()

	// Allow several poll ticks to pass without mutating the file, then cancel.
	// Replaced time.Sleep(150ms) with a poll loop (5ms ticks, 2s cap) to make
	// the wait adaptive: exits after ≥8 PollInterval ticks on fast machines
	// and is bounded by a 2s deadline on slow CI. We don't gate on a signal
	// here because the negative case (no reload) has no observable event; we
	// simply give the poller enough iterations to prove it stays quiet.
	{
		const soak = 8 * 20 * time.Millisecond // 8 × PollInterval ≈ 160ms
		deadline := time.Now().Add(2 * time.Second)
		start := time.Now()
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for time.Since(start) < soak {
			if time.Now().After(deadline) {
				break
			}
			<-tick.C
		}
	}
	cancel()
	<-done

	if got := reloadCount.Load(); got != 0 {
		t.Fatalf("OnReload fired %d times on an unchanged file, want 0 (poll fallback should be quiet)", got)
	}
}

// TestFileSnapshotChangedFrom unit-tests the diff predicate so a future
// edit to size/mtime/inode handling doesn't silently regress the poll path.
func TestFileSnapshotChangedFrom(t *testing.T) {
	t.Parallel()
	base := fileSnapshot{known: true, size: 100, mtime: time.Unix(1700000000, 0), inode: 42}

	cases := []struct {
		name string
		next fileSnapshot
		want bool
	}{
		{"equal", base, false},
		{"size changed", fileSnapshot{known: true, size: 200, mtime: base.mtime, inode: base.inode}, true},
		{"mtime changed", fileSnapshot{known: true, size: base.size, mtime: base.mtime.Add(time.Second), inode: base.inode}, true},
		{"inode changed", fileSnapshot{known: true, size: base.size, mtime: base.mtime, inode: 99}, true},
		{"unknown baseline", base, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prev := base
			if tc.name == "unknown baseline" {
				prev = fileSnapshot{known: false}
			}
			if got := tc.next.changedFrom(prev); got != tc.want {
				t.Fatalf("changedFrom(%+v vs %+v) = %v, want %v", tc.next, prev, got, tc.want)
			}
		})
	}
}

// TestNewLoggerAndDebounceDefaults covers the two "only default when unset"
// guards in New(): a caller-supplied Logger/Debounce must survive
// construction untouched, and a zero value must be replaced by the
// documented default (slog.Default() / DefaultDebounce).
func TestNewLoggerAndDebounceDefaults(t *testing.T) {
	t.Parallel()

	t.Run("nil logger defaults to slog.Default", func(t *testing.T) {
		t.Parallel()
		r, err := New(Options{Path: "cfg.yaml", OnReload: func() {}})
		if err != nil {
			t.Fatalf("New(): %v", err)
		}
		if r.opts.Logger != slog.Default() {
			t.Fatal("Logger was not defaulted to slog.Default()")
		}
	})

	t.Run("provided logger is preserved", func(t *testing.T) {
		t.Parallel()
		custom := discardLogger()
		r, err := New(Options{Path: "cfg.yaml", OnReload: func() {}, Logger: custom})
		if err != nil {
			t.Fatalf("New(): %v", err)
		}
		if r.opts.Logger != custom {
			t.Fatal("New() overwrote a caller-supplied Logger")
		}
	})

	t.Run("zero debounce defaults to DefaultDebounce", func(t *testing.T) {
		t.Parallel()
		r, err := New(Options{Path: "cfg.yaml", OnReload: func() {}})
		if err != nil {
			t.Fatalf("New(): %v", err)
		}
		if r.opts.Debounce != DefaultDebounce {
			t.Fatalf("Debounce = %v, want %v", r.opts.Debounce, DefaultDebounce)
		}
	})

	t.Run("nonzero debounce is preserved", func(t *testing.T) {
		t.Parallel()
		want := 7 * time.Second
		r, err := New(Options{Path: "cfg.yaml", OnReload: func() {}, Debounce: want})
		if err != nil {
			t.Fatalf("New(): %v", err)
		}
		if r.opts.Debounce != want {
			t.Fatalf("Debounce = %v, want %v (New() must not overwrite a set value)", r.opts.Debounce, want)
		}
	})
}

// TestRunClosesWatcherAndLogsCloseError covers the closeErr != nil branch in
// Run()'s deferred watcher.Close() handling: a close failure must produce a
// warning log line, and a clean close must not.
func TestRunClosesWatcherAndLogsCloseError(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, closeErr error) string {
		t.Helper()
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "cfg.yaml")
		if err := os.WriteFile(cfgPath, []byte(""), 0o600); err != nil {
			t.Fatalf("write cfg: %v", err)
		}

		fw := newFakeWatcher()
		fw.closeErr = closeErr
		logger, buf := capturingLogger()

		r, err := New(Options{
			Path:         cfgPath,
			Debounce:     time.Millisecond,
			Logger:       logger,
			NewWatcher:   func() (Watcher, error) { return fw, nil },
			SignalNotify: func(c chan<- os.Signal, _ ...os.Signal) {},
			SignalStop:   func(chan<- os.Signal) {},
			OnReload:     func() {},
		})
		if err != nil {
			t.Fatalf("New(): %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); _ = r.Run(ctx) }()
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("Run() did not return after context cancel")
		}
		return buf.String()
	}

	t.Run("close error is logged", func(t *testing.T) {
		t.Parallel()
		out := run(t, errors.New("boom"))
		if !strings.Contains(out, "close watcher") {
			t.Fatalf("log output = %q, want it to contain %q", out, "close watcher")
		}
	})

	t.Run("clean close is not logged", func(t *testing.T) {
		t.Parallel()
		out := run(t, nil)
		if strings.Contains(out, "close watcher") {
			t.Fatalf("log output = %q, want no %q line on a clean close", out, "close watcher")
		}
	})
}

// TestWatcherErrorsChannelLogging covers the err != nil guard in the
// watcher.Errors() case of loop(): only a non-nil error should produce a
// warning log line.
func TestWatcherErrorsChannelLogging(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, sendErr error) string {
		t.Helper()
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "cfg.yaml")
		if err := os.WriteFile(cfgPath, []byte(""), 0o600); err != nil {
			t.Fatalf("write cfg: %v", err)
		}

		fw := newFakeWatcher()
		logger, buf := capturingLogger()
		fired := make(chan struct{}, 1)

		r, err := New(Options{
			Path:         cfgPath,
			Debounce:     -1, // immediate fire, no wait for debounce
			Logger:       logger,
			NewWatcher:   func() (Watcher, error) { return fw, nil },
			SignalNotify: func(c chan<- os.Signal, _ ...os.Signal) {},
			SignalStop:   func(chan<- os.Signal) {},
			OnReload:     func() { fired <- struct{}{} },
		})
		if err != nil {
			t.Fatalf("New(): %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); _ = r.Run(ctx) }()

		fw.errors <- sendErr

		// Use a subsequent Trigger to know the loop is still alive and
		// making progress after the errors-channel send. This does NOT by
		// itself prove the errors-channel case was the one processed
		// first: fw.errors and r.trigger are both buffered, so select can
		// legally service either ready case first, and the debounce fire
		// that delivers to fired could in principle beat the errors-branch
		// log write to the buffer.
		r.Trigger()
		select {
		case <-fired:
		case <-time.After(time.Second):
			t.Fatal("OnReload did not fire after trigger following the errors-channel send")
		}

		// For the "logged" case, don't trust ordering: poll the log
		// buffer for the expected line with a bounded deadline before
		// cancel() and the final read, so the assertion below can't race
		// the loop goroutine's still-in-flight Warn() call.
		if sendErr != nil {
			deadline := time.Now().Add(2 * time.Second)
			for !strings.Contains(buf.String(), "config watcher error") {
				if time.Now().After(deadline) {
					t.Fatal("timed out waiting for \"config watcher error\" to appear in the log")
				}
				time.Sleep(5 * time.Millisecond)
			}
		}

		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("Run() did not return after context cancel")
		}
		return buf.String()
	}

	t.Run("non-nil error is logged", func(t *testing.T) {
		t.Parallel()
		out := run(t, errors.New("transient watcher hiccup"))
		if !strings.Contains(out, "config watcher error") {
			t.Fatalf("log output = %q, want it to contain %q", out, "config watcher error")
		}
	})

	t.Run("nil error is not logged", func(t *testing.T) {
		t.Parallel()
		out := run(t, nil)
		if strings.Contains(out, "config watcher error") {
			t.Fatalf("log output = %q, want no %q line for a nil error", out, "config watcher error")
		}
	})
}

// TestSafeOnReloadLogsOnlyOnPanic covers the recover() != nil guard in
// safeOnReload: only a panicking OnReload should produce an error log line.
func TestSafeOnReloadLogsOnlyOnPanic(t *testing.T) {
	t.Parallel()

	t.Run("no panic produces no log", func(t *testing.T) {
		t.Parallel()
		logger, buf := capturingLogger()
		r, err := New(Options{
			Path:     "cfg.yaml",
			Logger:   logger,
			OnReload: func() {},
		})
		if err != nil {
			t.Fatalf("New(): %v", err)
		}
		r.safeOnReload()
		if out := buf.String(); strings.Contains(out, "panicked") {
			t.Fatalf("log output = %q, want no panic log when OnReload does not panic", out)
		}
	})

	t.Run("panic produces an error log", func(t *testing.T) {
		t.Parallel()
		logger, buf := capturingLogger()
		r, err := New(Options{
			Path:     "cfg.yaml",
			Logger:   logger,
			OnReload: func() { panic("intentional") },
		})
		if err != nil {
			t.Fatalf("New(): %v", err)
		}
		r.safeOnReload()
		if out := buf.String(); !strings.Contains(out, "panicked") {
			t.Fatalf("log output = %q, want a panic log when OnReload panics", out)
		}
	})
}

// TestSymlinkSwapEventsTriggerReload covers the Kubernetes ConfigMap and
// Secret volume layout: the config path is a symlink through ..data, and an
// update swaps ..data to a new timestamped directory without ever emitting
// an event named after the config file.
func TestSymlinkSwapEventsTriggerReload(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlink layout needs unprivileged symlinks")
	}

	setup := func(t *testing.T) (string, string) {
		t.Helper()
		dir := t.TempDir()
		ts1 := filepath.Join(dir, "..TS1")
		if err := os.Mkdir(ts1, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(ts1, "sockguard.yaml"), []byte("a"), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := os.Symlink("..TS1", filepath.Join(dir, "..data")); err != nil {
			t.Fatalf("symlink data: %v", err)
		}
		cfgPath := filepath.Join(dir, "sockguard.yaml")
		if err := os.Symlink(filepath.Join("..data", "sockguard.yaml"), cfgPath); err != nil {
			t.Fatalf("symlink cfg: %v", err)
		}
		return dir, cfgPath
	}

	swap := func(t *testing.T, dir, name string) {
		t.Helper()
		next := filepath.Join(dir, name)
		if err := os.Mkdir(next, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(next, "sockguard.yaml"), []byte(name), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		tmp := filepath.Join(dir, "..data_tmp")
		if err := os.Symlink(name, tmp); err != nil {
			t.Fatalf("symlink tmp: %v", err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, "..data")); err != nil {
			t.Fatalf("rename: %v", err)
		}
	}

	start := func(t *testing.T, cfgPath string) (*fakeWatcher, chan struct{}) {
		t.Helper()
		fw := &pollReadyWatcher{fakeWatcher: newFakeWatcher(), ready: make(chan struct{})}
		fired := make(chan struct{}, 4)
		r, err := New(Options{
			Path:         cfgPath,
			Debounce:     30 * time.Millisecond,
			Logger:       discardLogger(),
			NewWatcher:   func() (Watcher, error) { return fw, nil },
			SignalNotify: func(c chan<- os.Signal, _ ...os.Signal) {},
			SignalStop:   func(c chan<- os.Signal) {},
			OnReload:     func() { fired <- struct{}{} },
		})
		if err != nil {
			t.Fatalf("New(): %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); _ = r.Run(ctx) }()
		t.Cleanup(func() { cancel(); <-done })
		// Events is first read after Run seeds its baseline; wait for that
		// before the swap happens.
		select {
		case <-fw.ready:
		case <-time.After(2 * time.Second):
			t.Fatal("reload loop did not reach its first select")
		}
		return fw.fakeWatcher, fired
	}

	t.Run("data swap fires once per update", func(t *testing.T) {
		t.Parallel()
		dir, cfgPath := setup(t)
		fw, fired := start(t, cfgPath)
		for i, name := range []string{"..TS2", "..TS3"} {
			swap(t, dir, name)
			fw.emit(fsnotify.Event{Name: filepath.Join(dir, "..data_tmp"), Op: fsnotify.Rename})
			fw.emit(fsnotify.Event{Name: filepath.Join(dir, "..data"), Op: fsnotify.Create})
			select {
			case <-fired:
			case <-time.After(time.Second):
				t.Fatalf("OnReload did not fire for swap %d", i+1)
			}
		}
		select {
		case <-fired:
			t.Fatal("OnReload fired more than once per swap")
		case <-time.After(100 * time.Millisecond):
		}
	})

	t.Run("exact-name event advances the symlink baseline", func(t *testing.T) {
		t.Parallel()
		dir, cfgPath := setup(t)
		fw, fired := start(t, cfgPath)
		waitFired := func(what string) {
			t.Helper()
			select {
			case <-fired:
			case <-time.After(time.Second):
				t.Fatalf("OnReload did not fire for %s", what)
			}
		}
		swap(t, dir, "..TS2")
		fw.emit(fsnotify.Event{Name: cfgPath, Op: fsnotify.Write})
		waitFired("exact-name event")
		// ..data returns to the original target. The baseline must have moved
		// to TS2 on the exact-name event, so this counts as a change.
		tmp := filepath.Join(dir, "..data_tmp")
		if err := os.Symlink("..TS1", tmp); err != nil {
			t.Fatalf("symlink tmp: %v", err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, "..data")); err != nil {
			t.Fatalf("rename: %v", err)
		}
		fw.emit(fsnotify.Event{Name: filepath.Join(dir, "..data"), Op: fsnotify.Create})
		waitFired("swap back to the original target")
	})

	t.Run("unrelated sibling with unchanged target is ignored", func(t *testing.T) {
		t.Parallel()
		dir, cfgPath := setup(t)
		fw, fired := start(t, cfgPath)
		fw.emit(fsnotify.Event{Name: filepath.Join(dir, "other.yaml"), Op: fsnotify.Create})
		fw.emit(fsnotify.Event{Name: filepath.Join(dir, "..data"), Op: fsnotify.Chmod})
		select {
		case <-fired:
			t.Fatal("OnReload fired for unrelated sibling event")
		case <-time.After(100 * time.Millisecond):
		}
	})
}
