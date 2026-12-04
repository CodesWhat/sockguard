package cmd

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

type fullDuplexRecorder struct {
	*httptest.ResponseRecorder
	enabled bool
}

func (f *fullDuplexRecorder) EnableFullDuplex() error {
	f.enabled = true
	return nil
}

// A wrapper that loses Unwrap() silently brings back the half-duplex build
// upload failure, because the full-duplex call's error is ignored.
func TestHijackTrackingWriterUnwrapsToFullDuplex(t *testing.T) {
	t.Parallel()
	inner := &fullDuplexRecorder{ResponseRecorder: httptest.NewRecorder()}
	tw := &hijackTrackingWriter{ResponseWriter: inner}
	if err := http.NewResponseController(tw).EnableFullDuplex(); err != nil {
		t.Fatalf("EnableFullDuplex: %v", err)
	}
	if !inner.enabled {
		t.Fatal("EnableFullDuplex did not reach the wrapped writer")
	}
}
