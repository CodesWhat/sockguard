package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
)

// trailerRecordingTransport records the trailer the proxy would send upstream.
type trailerRecordingTransport struct {
	trailer http.Header
	called  bool
}

func (rt *trailerRecordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.called = true
	rt.trailer = req.Trailer.Clone()
	return &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: http.NoBody, Request: req}, nil
}

// TestReverseProxyStripsCredentialTrailerBeforeForwarding covers the late
// trailer: net/http fills the request trailer map when the body reaches EOF,
// which happens after the carrier layer ran (body matching reads to the end),
// so the credential can reappear by the time the proxy clones the request.
func TestReverseProxyStripsCredentialTrailerBeforeForwarding(t *testing.T) {
	t.Parallel()

	for name, key := range map[string]string{
		"canonical": headercredential.HeaderName,
		"lowercase": strings.ToLower(headercredential.HeaderName),
		"uppercase": strings.ToUpper(headercredential.HeaderName),
	} {
		t.Run(name, func(t *testing.T) {
			transport := &trailerRecordingTransport{}
			rp := NewWithTransport(transport, testLogger(), Options{})
			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader("{}"))
			req.Trailer = http.Header{key: {"sgc1_canary_late"}, "X-Keep": {"kept"}}

			rec := httptest.NewRecorder()
			rp.ServeHTTP(rec, req)

			if !transport.called {
				t.Fatalf("the request never reached the transport; status %d", rec.Code)
			}
			for k := range transport.trailer {
				if strings.EqualFold(k, headercredential.HeaderName) {
					t.Fatalf("the credential trailer %q was forwarded upstream", k)
				}
			}
			if got := transport.trailer.Get("X-Keep"); got != "kept" {
				t.Fatalf("an unrelated trailer was dropped: %q", got)
			}
		})
	}
}
