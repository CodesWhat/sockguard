package filter

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const filterTestDirPrefix = "sockguard-filter-test-"

// staleFilterTempDirAge is well past the default 10m go test timeout, so a
// concurrent live run's directory is never swept.
const staleFilterTempDirAge = 2 * time.Hour

// sweepStaleFilterTempDirs removes sockguard-filter-test-* directories under
// parent whose mtime is older than maxAge. A killed run or a go test timeout
// panic skips TestMain's cleanup and leaves its spools behind. Errors are
// ignored: this is best-effort housekeeping.
func sweepStaleFilterTempDirs(parent string, maxAge time.Duration) {
	entries, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-maxAge)
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), filterTestDirPrefix) {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.ModTime().Before(cutoff) {
			continue
		}
		_ = os.RemoveAll(filepath.Join(parent, e.Name()))
	}
}

// TestMain points TMPDIR at a directory removed after the run. Inspectors now
// leave their spool for the caller to close, and many tests call one directly
// without closing req.Body, so without this each run would leave its spools
// (one of them 512 MiB) in the shared temp directory. Stale directories from
// killed runs are swept first, and SIGINT/SIGTERM remove the directory too.
func TestMain(m *testing.M) {
	sweepStaleFilterTempDirs(os.TempDir(), staleFilterTempDirAge)

	dir, err := os.MkdirTemp("", filterTestDirPrefix)
	if err != nil {
		fmt.Fprintf(os.Stderr, "create test temp dir: %v\n", err)
		os.Exit(1)
	}
	if err := os.Setenv("TMPDIR", dir); err != nil {
		fmt.Fprintf(os.Stderr, "set TMPDIR: %v\n", err)
		os.Exit(1)
	}

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	go func() {
		if _, ok := <-sigs; ok {
			_ = os.RemoveAll(dir)
			os.Exit(1)
		}
	}()

	code := m.Run()
	signal.Stop(sigs)
	close(sigs)
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func TestSweepStaleFilterTempDirs(t *testing.T) {
	parent := t.TempDir()
	mk := func(name string, age time.Duration) string {
		p := filepath.Join(parent, name)
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
		ts := time.Now().Add(-age)
		if err := os.Chtimes(p, ts, ts); err != nil {
			t.Fatal(err)
		}
		return p
	}
	old := mk(filterTestDirPrefix+"old", 3*time.Hour)
	fresh := mk(filterTestDirPrefix+"fresh", time.Minute)
	other := mk("unrelated-old", 3*time.Hour)

	sweepStaleFilterTempDirs(parent, staleFilterTempDirAge)

	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Errorf("old dir should be removed, stat err = %v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Errorf("fresh dir should be kept: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("non-matching dir should be kept: %v", err)
	}
}
