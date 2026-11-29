package logging

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
)

const decisionAllowForTest = "allow"

// serveRecovering runs h and reports the value it panicked with, like
// net/http's per-connection recover does.
func serveRecovering(h http.Handler, w http.ResponseWriter, r *http.Request) (recovered any) {
	defer func() { recovered = recover() }()
	h.ServeHTTP(w, r)
	return nil
}

func TestLogMiddlewaresRecordARequestWhoseHandlerUnwinds(t *testing.T) {
	var accessBuf, auditBuf bytes.Buffer
	accessLogger := slog.New(slog.NewJSONHandler(&accessBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	auditLogger := NewAuditLogger(&auditBuf)

	handler := AccessLogMiddleware(accessLogger)(
		AuditLogMiddleware(auditLogger, AuditOptions{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			meta := MetaFromResponseWriter(w)
			meta.Decision = decisionAllowForTest
			meta.ReasonCode = "matched_allow_rule"
			meta.NormPath = "/containers/json"
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("partial"))
			panic(http.ErrAbortHandler)
		})),
	)

	rec := httptest.NewRecorder()
	recovered := serveRecovering(handler, rec, httptest.NewRequest(http.MethodGet, "/containers/json", nil))
	closeAuditLogger(t, auditLogger)

	if !errors.Is(asError(recovered), http.ErrAbortHandler) {
		t.Fatalf("recovered = %v, want http.ErrAbortHandler to keep propagating", recovered)
	}

	var event map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(auditBuf.Bytes()), &event); err != nil {
		t.Fatalf("audit event missing or invalid: %v\nbody: %q", err, auditBuf.String())
	}
	if event["response_interrupted"] != true {
		t.Fatalf("response_interrupted = %#v, want true", event["response_interrupted"])
	}
	if event["decision"] != decisionAllowForTest || event["normalized_path"] != "/containers/json" {
		t.Fatalf("audit event lost the policy decision: %v", event)
	}
	if got := event["status"]; got != float64(http.StatusOK) {
		t.Fatalf("status = %#v, want 200 (what was sent before the abort)", got)
	}

	var access map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(accessBuf.Bytes()), &access); err != nil {
		t.Fatalf("access entry missing or invalid: %v\nbody: %q", err, accessBuf.String())
	}
	if access["response_interrupted"] != true || access["decision"] != decisionAllowForTest {
		t.Fatalf("access entry = %v, want response_interrupted=true and the allow decision", access)
	}
}

func TestLogMiddlewaresDoNotMarkACompletedRequestInterrupted(t *testing.T) {
	var accessBuf, auditBuf bytes.Buffer
	accessLogger := slog.New(slog.NewJSONHandler(&accessBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	auditLogger := NewAuditLogger(&auditBuf)

	handler := AccessLogMiddleware(accessLogger)(
		AuditLogMiddleware(auditLogger, AuditOptions{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			MetaFromResponseWriter(w).Decision = decisionAllowForTest
			w.WriteHeader(http.StatusNoContent)
		})),
	)
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_ping", nil))
	closeAuditLogger(t, auditLogger)

	if strings.Contains(auditBuf.String(), "response_interrupted") || strings.Contains(accessBuf.String(), "response_interrupted") {
		t.Fatalf("completed request marked interrupted\naudit: %s\naccess: %s", auditBuf.String(), accessBuf.String())
	}
}

// TestLogMiddlewaresRecordAReverseProxyCopyFailure drives the production
// shape: a real server, httputil.ReverseProxy, and a daemon that cuts the
// response short.
func TestLogMiddlewaresRecordAReverseProxyCopyFailure(t *testing.T) {
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("short"))
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer daemon.Close()
	target, err := url.Parse(daemon.URL)
	if err != nil {
		t.Fatal(err)
	}

	var accessBuf, auditBuf bytes.Buffer
	accessLogger := slog.New(slog.NewJSONHandler(&accessBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	auditLogger := NewAuditLogger(&auditBuf)

	proxy := httputil.NewSingleHostReverseProxy(target)
	handler := AccessLogMiddleware(accessLogger)(
		AuditLogMiddleware(auditLogger, AuditOptions{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			meta := MetaFromResponseWriter(w)
			meta.Decision = decisionAllowForTest
			meta.ReasonCode = "matched_allow_rule"
			proxy.ServeHTTP(w, r)
		})),
	)

	front := httptest.NewUnstartedServer(handler)
	front.Config.ErrorLog = log.New(io.Discard, "", 0)
	front.Start()
	defer front.Close()

	resp, err := http.Get(front.URL + "/containers/json")
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	// The server finishes logging after the client sees the abort; closing the
	// front server waits for the handler to return.
	front.Close()
	closeAuditLogger(t, auditLogger)

	var event map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(auditBuf.Bytes()), &event); err != nil {
		t.Fatalf("no audit event for the interrupted response: %v\nbody: %q", err, auditBuf.String())
	}
	if event["response_interrupted"] != true || event["decision"] != decisionAllowForTest {
		t.Fatalf("audit event = %v, want response_interrupted=true and the allow decision", event)
	}
	if !strings.Contains(accessBuf.String(), `"response_interrupted":true`) {
		t.Fatalf("access log missing the interrupted entry: %q", accessBuf.String())
	}
}

func asError(v any) error {
	err, _ := v.(error)
	return err
}
