package metrics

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
func TestResponseWriterUnwrapsToFullDuplex(t *testing.T) {
	t.Parallel()
	inner := &fullDuplexRecorder{ResponseRecorder: httptest.NewRecorder()}
	mw := acquireResponseWriter(inner, httptest.NewRequest(http.MethodPost, "/build", nil))
	defer releaseResponseWriter(mw)
	if err := http.NewResponseController(mw).EnableFullDuplex(); err != nil {
		t.Fatalf("EnableFullDuplex: %v", err)
	}
	if !inner.enabled {
		t.Fatal("EnableFullDuplex did not reach the wrapped writer")
	}
}
