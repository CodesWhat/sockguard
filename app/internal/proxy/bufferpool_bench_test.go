package proxy

import (
	"bytes"
	"io"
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
		rec := httptest.NewRecorder()
		rec.Body = nil
		rp.ServeHTTP(discardResponseWriter{rec}, req)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// discardResponseWriter drops the body so the benchmark does not measure the
// recorder's own buffer growth.
type discardResponseWriter struct{ *httptest.ResponseRecorder }

func (d discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (d discardResponseWriter) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(io.Discard, r)
}
