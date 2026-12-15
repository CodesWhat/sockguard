//go:build unix

package cmd

import (
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"
)

const appendWriteHelperEnv = "SOCKGUARD_TEST_APPEND_WRITE_HELPER"

// TestAppendSnippetWriteFailureHelper is the child half of
// TestAppendSnippetReportsAFailedWriteOnAnyUnix. It only runs when the parent
// sets appendWriteHelperEnv to 1 and runs in a scratch directory, and it never fails the test binary: the parent
// reads what it printed.
func TestAppendSnippetWriteFailureHelper(t *testing.T) {
	if os.Getenv(appendWriteHelperEnv) != "1" {
		t.Skip("child process of TestAppendSnippetReportsAFailedWriteOnAnyUnix")
	}
	// Cap the file size at a few bytes so the write runs out of room. The
	// signal is ignored so the kernel returns EFBIG instead of killing the child.
	signal.Ignore(syscall.SIGXFSZ)
	limit := &syscall.Rlimit{Cur: 4, Max: 4}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, limit); err != nil {
		os.Stdout.WriteString("SETRLIMIT_FAILED " + err.Error() + "\n")
		os.Exit(0)
	}
	if err := appendSnippet("rules.yaml", "rules: []\n"); err != nil {
		os.Stdout.WriteString("WRITE_FAILED\n")
		os.Exit(0)
	}
	os.Stdout.WriteString("WRITE_OK\n")
	os.Exit(0)
}

// appendSnippet returns a failed write instead of swallowing it. The sibling
// test that uses /dev/full skips where that device is missing, so this one
// runs the same check in a child process whose file size limit is a few bytes,
// which works on every unix.
func TestAppendSnippetReportsAFailedWriteOnAnyUnix(t *testing.T) {
	// os.Executable, not os.Args[0]: the child runs in a different directory,
	// so a relative test binary path would not resolve there.
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(self, "-test.run=^TestAppendSnippetWriteFailureHelper$")
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), appendWriteHelperEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child process: %v\n%s", err, out)
	}
	got := string(out)
	if strings.Contains(got, "SETRLIMIT_FAILED") {
		t.Skipf("cannot cap the file size here: %s", got)
	}
	if !strings.Contains(got, "WRITE_FAILED") {
		t.Fatalf("appendSnippet did not report the failed write, child said:\n%s", got)
	}
}
