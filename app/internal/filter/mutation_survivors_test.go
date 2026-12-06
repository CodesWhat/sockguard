package filter

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// A chunked start with an empty body has no body to refuse. Only a body that
// actually carries bytes is checked against the fixed-length framing rule.
func TestContainerStartChunkedEmptyBodyIsAllowed(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/containers/abc/start", io.NopCloser(strings.NewReader("")))
	req.ContentLength = -1
	req.TransferEncoding = []string{"chunked"}
	reason, err := newContainerStartPolicy().inspect(nil, req, "/containers/abc/start")
	if err != nil || reason != "" {
		t.Fatalf("inspect() = %q, %v, want no opinion for an empty chunked body", reason, err)
	}
}

// The archive policy keeps an injected temp-file factory and only falls back
// to the real one when none is set.
func TestContainerArchivePolicyUsesInjectedTempFile(t *testing.T) {
	sentinel := errors.New("create temp failed")
	policy := newContainerArchivePolicy(ContainerArchiveOptions{})
	calls := 0
	policy.io.CreateTempFile = func(string, string) (*os.File, error) {
		calls++
		return nil, sentinel
	}
	req := httptest.NewRequest(http.MethodPut, "/containers/abc/archive?path=/tmp", strings.NewReader("not empty"))
	_, err := policy.inspect(nil, req, "/containers/abc/archive")
	if !errors.Is(err, sentinel) {
		t.Fatalf("inspect() error = %v, want the injected temp-file error", err)
	}
	if calls != 1 {
		t.Fatalf("injected CreateTempFile calls = %d, want 1", calls)
	}
}

func TestContainerArchivePolicyZeroIOFallsBackToDefaults(t *testing.T) {
	policy := containerArchivePolicy{}
	req := httptest.NewRequest(http.MethodPut, "/containers/abc/archive?path=/tmp", strings.NewReader(""))
	t.Cleanup(func() { _ = req.Body.Close() })
	if _, err := policy.inspect(nil, req, "/containers/abc/archive"); err != nil {
		t.Fatalf("inspect() with zero io deps error = %v, want nil", err)
	}
}
