package cmd

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// report.go runReport: a selected config path that does not exist is refused
// at the preflight with the filesystem's error, not by the later load fallback.
func TestReportMissingSelectedConfigFailsAtThePreflightStat(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.yaml")
	_, _, err := executeRootCommand(t, "-c", missing, "report", "-o", "json")
	if err == nil {
		t.Fatal("report on a missing selected config returned nil")
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("error = %q, want it to wrap the stat error", err)
	}
	if !strings.HasPrefix(err.Error(), "config preflight: config file: stat ") {
		t.Errorf("error = %q, want the preflight stat error", err)
	}
}
