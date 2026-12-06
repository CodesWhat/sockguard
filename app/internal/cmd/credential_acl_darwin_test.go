package cmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCredentialOutputRefusesMacOSDirectoryACL(t *testing.T) {
	dir := secureTempDir(t)
	setCredentialTestACL(t, dir, "everyone allow list")
	path := filepath.Join(dir, "credential.txt")
	stdout, _, err := runCredentialNewCmd(t, "--profile", "ci", "--no-expiry", "--out", path)
	if err == nil || !strings.Contains(err.Error(), "extended ACL") || stdout != "" {
		t.Errorf("output written = %t, error = %v; want an ACL error and no output", stdout != "", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("output file existence check = %v, want not exist", err)
	}
}

func TestCredentialOutputChecksMacOSFileACLThroughDescriptor(t *testing.T) {
	path := filepath.Join(secureTempDir(t), "output")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if err := checkCredentialACL(f); err != nil {
		t.Fatalf("plain file ACL check: %v", err)
	}
	setCredentialTestACL(t, path, "everyone allow read")
	if err := checkCredentialACL(f); err == nil || !strings.Contains(err.Error(), "extended ACL") {
		t.Fatalf("file ACL check = %v, want extended ACL error", err)
	}
}

func setCredentialTestACL(t *testing.T, path, entry string) {
	t.Helper()
	cmd := exec.Command("/bin/chmod", "+a", entry, path)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("set test ACL: %v: %s", err, output)
	}
}
