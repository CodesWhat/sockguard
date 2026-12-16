package tlsbootstrap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRejectFileNameCollisionsAcceptsNoNames(t *testing.T) {
	// A size hint computed by division would panic on an empty list.
	for _, names := range [][]string{nil, {}} {
		if err := rejectFileNameCollisions(names); err != nil {
			t.Errorf("rejectFileNameCollisions(%v) = %v, want nil", names, err)
		}
	}
}

func TestLoadOrCreateCARefusesAHalfPresentPairEitherWay(t *testing.T) {
	tests := []struct {
		name string
		keep string
	}{
		{"only the certificate", CAFileName},
		{"only the key", CAKeyFileName},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, tt.keep), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			_, _, _, err := loadOrCreateCA(dir)
			if err == nil || !strings.Contains(err.Error(), "must exist together") {
				t.Errorf("err = %v, want a must-exist-together error", err)
			}
		})
	}
}

func TestCommitRollsBackEarlierRenamesWhenALaterStepFails(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return string(b)
	}
	exists := func(name string) bool {
		_, err := os.Lstat(filepath.Join(dir, name))
		return err == nil
	}

	// a and b both exist. A directory squats on b's backup path, so moving b
	// aside fails after a was already replaced.
	write("a.pem", "a-old")
	write("b.pem", "b-old")
	if err := os.Mkdir(filepath.Join(dir, "b.pem.bootstrap-old"), 0o700); err != nil {
		t.Fatal(err)
	}

	err := commit(dir, []file{{"a.pem", []byte("a-new")}, {"b.pem", []byte("b-new")}})
	if err == nil || !strings.Contains(err.Error(), "replace b.pem") {
		t.Fatalf("err = %v, want a replace b.pem error", err)
	}
	if got := read("a.pem"); got != "a-old" {
		t.Errorf("a.pem = %q, want the original restored", got)
	}
	if got := read("b.pem"); got != "b-old" {
		t.Errorf("b.pem = %q, want it untouched", got)
	}
	if exists("a.pem.bootstrap-old") {
		t.Error("a.pem backup left behind after rollback")
	}
	matches, _ := filepath.Glob(filepath.Join(dir, ".bootstrap-*.tmp"))
	if len(matches) != 0 {
		t.Errorf("staged temp files left behind: %v", matches)
	}

	// a is new this time, so rollback has no backup to restore and must
	// remove the file it installed.
	dir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir2, "b.pem"), []byte("b-old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir2, "b.pem.bootstrap-old"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := commit(dir2, []file{{"a.pem", []byte("a-new")}, {"b.pem", []byte("b-new")}}); err == nil {
		t.Fatal("commit succeeded, want a replace error")
	}
	if _, err := os.Lstat(filepath.Join(dir2, "a.pem")); !os.IsNotExist(err) {
		t.Errorf("a.pem still present after rollback (err=%v)", err)
	}
}
