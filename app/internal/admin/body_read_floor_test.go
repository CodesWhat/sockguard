package admin

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// deadlineRecorder is a ResponseRecorder whose SetReadDeadline behavior is
// scripted per call, so the body-read deadline paths can be driven directly.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	setErr   error
	clearErr error
	calls    int
}

func (d *deadlineRecorder) SetReadDeadline(t time.Time) error {
	d.calls++
	if t.IsZero() {
		return d.clearErr
	}
	return d.setErr
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestAdminBodyReadFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		readErr     error
		timeout     time.Duration
		wantStatus  int
		wantMessage string
	}{
		{"generic read error", errors.New("boom"), 0, http.StatusBadRequest, "failed to read request body"},
		{"generic read error with timeout set", io.ErrUnexpectedEOF, time.Second, http.StatusBadRequest, "failed to read request body"},
		{"deadline exceeded with timeout", os.ErrDeadlineExceeded, time.Second, http.StatusRequestTimeout, "request body read timed out"},
		{"deadline exceeded without timeout is a plain read failure", os.ErrDeadlineExceeded, 0, http.StatusBadRequest, "failed to read request body"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			validated := false
			handler := NewValidateInterceptor(Options{
				Path:            testPath,
				BodyReadTimeout: tt.timeout,
				Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
				Validate: func([]byte) ValidateResponse {
					validated = true
					return ValidateResponse{OK: true}
				},
			})(noopHandler())

			req := httptest.NewRequest(http.MethodPost, testPath, nil)
			req.Body = io.NopCloser(errReader{err: tt.readErr})
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tt.wantStatus, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), tt.wantMessage) {
				t.Fatalf("body = %q, want message %q", rec.Body.String(), tt.wantMessage)
			}
			if validated {
				t.Fatal("validator must not run when the body read fails")
			}
		})
	}
}

func TestAdminBodyReadDeadlineErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		setErr   error
		clearErr error
		wantLog  string
		wantCall int
	}{
		{"set deadline unsupported is silent", http.ErrNotSupported, nil, "", 1},
		{"set deadline failure is logged and body still read", errors.New("set failed"), nil, "failed to set body read deadline", 1},
		{"clear deadline failure is logged", nil, errors.New("clear failed"), "failed to clear body read deadline", 2},
		{"both succeed", nil, nil, "", 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			handler := NewValidateInterceptor(Options{
				Path:            testPath,
				BodyReadTimeout: time.Second,
				Logger:          logger,
				Validate:        newOKValidator(),
			})(noopHandler())

			rec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder(), setErr: tt.setErr, clearErr: tt.clearErr}
			req := httptest.NewRequest(http.MethodPost, testPath, strings.NewReader("a: b"))
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if rec.calls != tt.wantCall {
				t.Fatalf("SetReadDeadline calls = %d, want %d", rec.calls, tt.wantCall)
			}
			got := logs.String()
			if tt.wantLog == "" && got != "" {
				t.Fatalf("unexpected log output: %q", got)
			}
			if tt.wantLog != "" && !strings.Contains(got, tt.wantLog) {
				t.Fatalf("log = %q, want it to contain %q", got, tt.wantLog)
			}
		})
	}
}
