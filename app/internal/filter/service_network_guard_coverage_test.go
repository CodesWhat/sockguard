package filter

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

func runServiceGuardWithBody(t *testing.T, w http.ResponseWriter, body io.Reader, opts ResourceLimitGuardOptions) (forwarded bool) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/services/create", body)
	req = req.WithContext(logging.WithMeta(req.Context(), &logging.RequestMeta{}))
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { forwarded = true })
	ResourceLimitGuardWithOptions(testLogger(), opts)(next).ServeHTTP(w, req)
	return forwarded
}

func TestServiceNetworkGuardBodyReadFailuresDenyWithoutForwarding(t *testing.T) {
	t.Parallel()

	opts := ResourceLimitGuardOptions{DenyResponseVerbosity: DenyResponseVerbosityVerbose, InspectNetwork: func(_ context.Context, _ string) (NetworkInspectResult, bool, error) {
		return NetworkInspectResult{Name: "tenant-net", Driver: "overlay"}, true, nil
	}}
	tests := []struct {
		name       string
		body       io.Reader
		wantStatus int
		wantBody   string
	}{
		{"oversized body", strings.NewReader(strings.Repeat(" ", maxServiceBodyBytes+1)), http.StatusRequestEntityTooLarge, "exceeds"},
		{"unreadable body", iotest.ErrReader(errors.New("read boom")), http.StatusBadRequest, "could not be read"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec := httptest.NewRecorder()
			if runServiceGuardWithBody(t, rec, tt.body, opts) {
				t.Fatal("request was forwarded")
			}
			if rec.Code != tt.wantStatus || !strings.Contains(rec.Body.String(), tt.wantBody) {
				t.Fatalf("status=%d body=%q, want %d containing %q", rec.Code, rec.Body.String(), tt.wantStatus, tt.wantBody)
			}
		})
	}
}

func TestServiceGuardDenialStaysDeniedWhenResponseWriteFails(t *testing.T) {
	t.Parallel()

	w := &failingResponseWriter{}
	body := strings.NewReader(`{"TaskTemplate":{"Networks":[{"Target":"host"}]}}`)
	if runServiceGuardWithBody(t, w, body, ResourceLimitGuardOptions{}) {
		t.Fatal("request was forwarded after the denial could not be written")
	}
	if w.status != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", w.status, http.StatusForbidden)
	}
}
