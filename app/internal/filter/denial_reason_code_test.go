package filter

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// decodeReasonCodes returns the reason_code in the response body and the one
// the access log recorded for the same request.
func decodeReasonCodes(t *testing.T, body, access *bytes.Buffer) (bodyCode, loggedCode string) {
	t.Helper()
	var resp map[string]any
	if err := json.Unmarshal(body.Bytes(), &resp); err != nil {
		t.Fatalf("decode body %q: %v", body.String(), err)
	}
	if _, ok := resp["message"]; !ok {
		t.Fatalf("body %q lost the docker-compat message field", body.String())
	}
	bodyCode, _ = resp["reason_code"].(string)
	var logged struct {
		ReasonCode string `json:"reason_code"`
	}
	if err := json.Unmarshal(access.Bytes(), &logged); err != nil {
		t.Fatalf("decode access log %q: %v", access.String(), err)
	}
	return bodyCode, logged.ReasonCode
}

func TestDenialBodyReasonCodeMatchesAccessLog(t *testing.T) {
	allowCreate, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/create", Action: ActionAllow, Index: 0})
	denyRule, _ := CompileRule(Rule{Methods: []string{http.MethodDelete}, Pattern: "/containers/**", Action: ActionDeny, Reason: "no deletes", Index: 1})

	tests := []struct {
		name      string
		verbosity DenyResponseVerbosity
		method    string
		path      string
		body      []byte
		wantCode  string
		wantHTTP  int
	}{
		{"matched deny rule", DenyResponseVerbosityVerbose, http.MethodDelete, "/containers/abc", nil, reasonCodeMatchedDenyRule, http.StatusForbidden},
		{"no matching allow rule", DenyResponseVerbosityVerbose, http.MethodGet, "/images/json", nil, reasonCodeNoMatchingAllowRule, http.StatusForbidden},
		{"body inspection 413", DenyResponseVerbosityVerbose, http.MethodPost, "/containers/create", bytes.Repeat([]byte{'x'}, maxContainerCreateBodyBytes+1), reasonCodeRequestBodyTooLarge, http.StatusRequestEntityTooLarge},
		{"body inspection malformed body", DenyResponseVerbosityVerbose, http.MethodPost, "/containers/create", []byte("{not json"), "", http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var access bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&access, nil))
			mw := MiddlewareWithOptions([]*CompiledRule{allowCreate, denyRule}, logger, Options{
				PolicyConfig: PolicyConfig{DenyResponseVerbosity: tt.verbosity},
			})
			handler := logging.AccessLogMiddleware(logger)(mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("denied request reached the upstream handler")
			})))

			req := httptest.NewRequest(tt.method, tt.path, bytes.NewReader(tt.body))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != tt.wantHTTP {
				t.Fatalf("status = %d, want %d; body %s", rec.Code, tt.wantHTTP, rec.Body.String())
			}
			gotBody, gotLog := decodeReasonCodes(t, rec.Body, &access)
			if gotLog == "" {
				t.Fatal("access log recorded no reason_code")
			}
			if tt.wantCode != "" && gotLog != tt.wantCode {
				t.Fatalf("logged reason_code = %q, want %q", gotLog, tt.wantCode)
			}
			if gotBody != gotLog {
				t.Fatalf("body reason_code = %q, access log = %q", gotBody, gotLog)
			}
		})
	}
}

func TestMinimalDenialBodyOmitsReasonCodeButLogKeepsIt(t *testing.T) {
	denyRule, _ := CompileRule(Rule{Methods: []string{http.MethodDelete}, Pattern: "/containers/**", Action: ActionDeny, Reason: "no deletes", Index: 0})
	for _, tt := range []struct {
		name, method, path, wantCode string
	}{
		{"matched deny rule", http.MethodDelete, "/containers/abc", reasonCodeMatchedDenyRule},
		{"no matching allow rule", http.MethodGet, "/images/json", reasonCodeNoMatchingAllowRule},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var access bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&access, nil))
			mw := MiddlewareWithOptions([]*CompiledRule{denyRule}, logger, Options{
				PolicyConfig: PolicyConfig{DenyResponseVerbosity: DenyResponseVerbosityMinimal},
			})
			handler := logging.AccessLogMiddleware(logger)(mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("denied request reached the upstream handler")
			})))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, nil))
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rec.Code)
			}
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			if _, ok := body["reason_code"]; ok {
				t.Fatalf("minimal body %s leaks reason_code", rec.Body.String())
			}
			if body["message"] == nil {
				t.Fatalf("minimal body %s lost message", rec.Body.String())
			}
			var logged struct {
				ReasonCode string `json:"reason_code"`
			}
			if err := json.Unmarshal(access.Bytes(), &logged); err != nil {
				t.Fatal(err)
			}
			if logged.ReasonCode != tt.wantCode {
				t.Fatalf("logged reason_code = %q, want %q", logged.ReasonCode, tt.wantCode)
			}
		})
	}
}

func TestApprovalHoldDenialBodyReasonCodeMatchesMeta(t *testing.T) {
	t.Run("hold rule with approvals off", func(t *testing.T) {
		h := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond, policyConfig: PolicyConfig{DenyResponseVerbosity: DenyResponseVerbosityVerbose}, options: func(o *Options) { o.Approvals = nil }})
		res := h.do(holdCreateRequest(holdAlpineBody))
		assertBodyReasonCode(t, res, reasonCodeMatchedHoldRule)
	})
	t.Run("hold times out", func(t *testing.T) {
		h := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond})
		res := h.do(holdCreateRequest(holdAlpineBody))
		assertBodyReasonCode(t, res, res.meta.ReasonCode)
		if res.meta.ReasonCode == "" {
			t.Fatal("no reason code stamped on the held request")
		}
	})
}

func assertBodyReasonCode(t *testing.T, res holdResult, want string) {
	t.Helper()
	var body struct {
		Message    string `json:"message"`
		ReasonCode string `json:"reason_code"`
	}
	if err := json.Unmarshal(res.rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode %q: %v", res.rec.Body.String(), err)
	}
	if body.Message == "" {
		t.Fatalf("body %q has no message", res.rec.Body.String())
	}
	if res.meta.ReasonCode != want {
		t.Fatalf("meta reason code = %q, want %q", res.meta.ReasonCode, want)
	}
	if body.ReasonCode != res.meta.ReasonCode {
		t.Fatalf("body reason_code = %q, meta = %q", body.ReasonCode, res.meta.ReasonCode)
	}
}
