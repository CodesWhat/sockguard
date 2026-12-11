package proxy

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
)

// BenchmarkProxyLargeBody measures a proxied response with a body far larger
// than one copy buffer, so the per-request buffer allocation in the reverse
// proxy's copy loop shows up in allocs/op and B/op.
func BenchmarkProxyLargeBody(b *testing.B) {
	payload := bytes.Repeat([]byte("x"), 4<<20)
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer upstreamSrv.Close()

	rp := NewWithTransport(roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		out := req.Clone(req.Context())
		out.URL.Scheme = "http"
		out.URL.Host = upstreamSrv.Listener.Addr().String()
		out.RequestURI = ""
		return http.DefaultTransport.RoundTrip(out)
	}), slog.New(slog.DiscardHandler), Options{})

	req := httptest.NewRequest(http.MethodGet, "/containers/abc/export", nil)
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for b.Loop() {
		w := &discardResponseWriter{header: http.Header{}}
		rp.ServeHTTP(w, req)
		if w.status != http.StatusOK {
			b.Fatalf("status = %d, want 200", w.status)
		}
		if w.written != int64(len(payload)) {
			b.Fatalf("copied %d bytes, want %d", w.written, len(payload))
		}
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// discardResponseWriter drops the body, so the benchmark does not measure a
// recorder's buffer growth, but counts what was written and keeps the status.
type discardResponseWriter struct {
	header  http.Header
	status  int
	written int64
}

func (d *discardResponseWriter) Header() http.Header { return d.header }

func (d *discardResponseWriter) WriteHeader(code int) {
	if d.status == 0 {
		d.status = code
	}
}

func (d *discardResponseWriter) Write(p []byte) (int, error) {
	if d.status == 0 {
		d.status = http.StatusOK
	}
	d.written += int64(len(p))
	return len(p), nil
}

func (d *discardResponseWriter) Flush() {}
