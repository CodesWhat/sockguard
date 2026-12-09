package clientacl

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

func TestACLDenialBodyReasonCodeMatchesAccessLog(t *testing.T) {
	var access bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&access, nil))
	handler := logging.AccessLogMiddleware(logger)(middlewareWithDeps(testLogger(), Options{
		AllowedCIDRs: []string{"10.0.0.0/8"},
	}, fakeResolver{}.resolveClient)(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("denied request reached upstream") }),
	))
	req := httptest.NewRequest(http.MethodGet, "/_ping", nil)
	req.RemoteAddr = "192.0.2.10:12345"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}

	var body struct {
		Message    string `json:"message"`
		ReasonCode string `json:"reason_code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	var logged struct {
		ReasonCode string `json:"reason_code"`
	}
	if err := json.Unmarshal(access.Bytes(), &logged); err != nil {
		t.Fatalf("decode access log %q: %v", access.String(), err)
	}
	if logged.ReasonCode != reasonCodeClientIPNotAllowed {
		t.Fatalf("logged reason_code = %q, want %q", logged.ReasonCode, reasonCodeClientIPNotAllowed)
	}
	if body.ReasonCode != logged.ReasonCode || body.Message == "" {
		t.Fatalf("body = %+v, want reason_code %q and a message", body, logged.ReasonCode)
	}
}
