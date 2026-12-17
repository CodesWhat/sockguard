package logging

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzRequestMiddlewareChain runs hostile client-controlled request fields
// (method, path, remote address, X-Request-Id, Traceparent, Tracestate)
// through the request-ID, access-log and trace-context middleware, the first
// place client bytes meet the logs. Whatever the client sends: the access log
// stays one record on one line in both the JSON and text formats, the request
// ID the proxy stamps is its own 32-character hex ID and never the client's,
// the client's ID is kept apart as client_request_id, and the traceparent
// forwarded upstream is always a valid one that keeps a valid incoming trace
// ID and flags and starts a fresh root when the incoming value is not valid.
func FuzzRequestMiddlewareChain(f *testing.F) {
	const goodTraceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	f.Add("GET", "/containers/json", "@", "", "", "")
	f.Add("POST", "/v1.45/containers/create", "192.0.2.10:4242", "req-1", goodTraceparent, "vendor=a,other=b")
	f.Add("GET", "/containers/json\nlevel=ERROR msg=forged", "", "id\r\nX-Injected: 1", "", "")
	f.Add("GET\r\n", "/x\r", "10.0.0.1:1\n", "\x1b[31mred", "00-00000000000000000000000000000000-00f067aa0ba902b7-01", "")
	f.Add("DELETE", "/images/%0a%0d", "[::1]:80", strings.Repeat("a", 4096), "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01", "x=y")
	f.Add("GET", "/\xff\xfe", "\xff", "\xff", goodTraceparent+"-extra", "t=\n")
	f.Add("", "", "", "", "", "")

	f.Fuzz(func(t *testing.T, method, path, remote, clientID, traceparent, tracestate string) {
		if len(method)+len(path)+len(remote)+len(clientID)+len(traceparent)+len(tracestate) > 1<<16 {
			t.Skip()
		}

		for _, format := range []string{"json", "text"} {
			var buf bytes.Buffer
			var handler slog.Handler
			if format == "json" {
				handler = slog.NewJSONHandler(&buf, nil)
			} else {
				handler = slog.NewTextHandler(&buf, nil)
			}

			var upstream *http.Request
			chain := RequestIDMiddleware()(AccessLogMiddleware(slog.New(handler))(
				TraceContextMiddleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					upstream = r
				}))))

			req := &http.Request{
				Method:     method,
				URL:        &url.URL{Path: path},
				Header:     make(http.Header),
				RemoteAddr: remote,
			}
			if clientID != "" {
				req.Header.Set("X-Request-Id", clientID)
			}
			if traceparent != "" {
				req.Header.Set("Traceparent", traceparent)
			}
			if tracestate != "" {
				req.Header.Set("Tracestate", tracestate)
			}
			rec := httptest.NewRecorder()
			chain.ServeHTTP(rec, req)

			if upstream == nil {
				t.Fatal("middleware chain never reached the handler")
			}

			line := buf.String()
			if strings.Count(line, "\n") != 1 || !strings.HasSuffix(line, "\n") {
				t.Fatalf("%s access log is not exactly one line for method=%q path=%q remote=%q id=%q: %q", format, method, path, remote, clientID, line)
			}

			requestID := upstream.Header.Get("X-Request-Id")
			if len(requestID) != requestIDEncodedBytes || !isLowerHexString(requestID) {
				t.Fatalf("proxy request ID %q is not %d lowercase hex characters", requestID, requestIDEncodedBytes)
			}
			if rec.Header().Get("X-Request-Id") != requestID {
				t.Fatalf("response X-Request-Id %q differs from the forwarded %q", rec.Header().Get("X-Request-Id"), requestID)
			}

			forwarded := upstream.Header.Get("Traceparent")
			traceID, _, flags, ok := parseTraceparent(forwarded)
			if !ok {
				t.Fatalf("forwarded traceparent %q is not valid (incoming %q)", forwarded, traceparent)
			}
			if rec.Header().Get("Traceparent") != forwarded {
				t.Fatalf("response traceparent %q differs from the forwarded %q", rec.Header().Get("Traceparent"), forwarded)
			}
			inTrace, _, inFlags, inOK := parseTraceparent(traceparent)
			if inOK {
				if traceID != inTrace || flags != inFlags {
					t.Fatalf("incoming %q was not carried: forwarded %q", traceparent, forwarded)
				}
				if got := upstream.Header.Get("Tracestate"); got != tracestate {
					t.Fatalf("tracestate %q rewritten to %q for a valid traceparent", tracestate, got)
				}
			} else {
				if flags != traceFlagsNone {
					t.Fatalf("fresh root from %q carries flags %q", traceparent, flags)
				}
				if upstream.Header.Get("Tracestate") != "" {
					t.Fatalf("tracestate %q survived a fresh root", upstream.Header.Get("Tracestate"))
				}
			}

			if format != "json" {
				continue
			}
			var record map[string]any
			if err := json.Unmarshal([]byte(line), &record); err != nil {
				t.Fatalf("access log is not valid JSON: %v: %q", err, line)
			}
			if record["request_id"] != requestID {
				t.Fatalf("logged request_id %v, want the proxy ID %q", record["request_id"], requestID)
			}
			if clientID != "" && utf8.ValidString(clientID) && record["client_request_id"] != SafeString(clientID) {
				t.Fatalf("logged client_request_id %v, want %q", record["client_request_id"], SafeString(clientID))
			}
			if clientID == "" {
				if _, present := record["client_request_id"]; present {
					t.Fatalf("client_request_id logged with no client ID: %v", record["client_request_id"])
				}
			}
			if utf8.ValidString(path) && record["path"] != SafeString(path) {
				t.Fatalf("logged path %v, want %q", record["path"], SafeString(path))
			}
			if utf8.ValidString(method) && record["method"] != SafeString(method) {
				t.Fatalf("logged method %v, want %q", record["method"], SafeString(method))
			}
			if record["trace_id"] != traceID {
				t.Fatalf("logged trace_id %v, want %q", record["trace_id"], traceID)
			}
		}
	})
}
