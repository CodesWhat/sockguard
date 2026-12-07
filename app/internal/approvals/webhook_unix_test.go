//go:build !windows

package approvals

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A FIFO as secret_file would block os.Open forever, outside the post timeout.
func TestReadWebhookSecretRefusesFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := ReadWebhookSecret(p)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("error = %v, want a regular file refusal", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ReadWebhookSecret blocked on a FIFO")
	}
	_, err := NewWebhook(WebhookConfig{URL: "https://hooks.example.com/x", SecretFile: p})
	if err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("NewWebhook error = %v, want a regular file refusal", err)
	}
}
