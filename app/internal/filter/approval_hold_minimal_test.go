package filter

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// minimalStamped returns req carrying the minimal deny verbosity stamp, as the
// serve chain applies it before any layer that can deny.
func minimalStamped(req *http.Request) *http.Request {
	var stamped *http.Request
	logging.MinimalDenyBodiesMiddleware(true, nil)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		stamped = r
	})).ServeHTTP(httptest.NewRecorder(), req)
	return stamped
}

func TestApprovalHoldBodyDropsReasonCodeUnderMinimalKeepsReason(t *testing.T) {
	for _, minimal := range []bool{false, true} {
		h := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond})
		req := holdCreateRequest(holdAlpineBody)
		if minimal {
			req = minimalStamped(req)
		}
		res := h.do(req)
		if res.status() != http.StatusForbidden {
			t.Fatalf("minimal=%v: status = %d, want 403", minimal, res.status())
		}
		var body map[string]any
		if err := json.Unmarshal(res.rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("minimal=%v: decode %q: %v", minimal, res.rec.Body.String(), err)
		}
		if res.meta.ReasonCode == "" {
			t.Fatalf("minimal=%v: access log code lost", minimal)
		}
		if body["reason"] != res.meta.ReasonCode {
			t.Fatalf("minimal=%v: reason = %v, want %q", minimal, body["reason"], res.meta.ReasonCode)
		}
		code, has := body["reason_code"]
		if has == minimal {
			t.Fatalf("minimal=%v: reason_code present = %v; body: %s", minimal, has, res.rec.Body.String())
		}
		if !minimal && code != res.meta.ReasonCode {
			t.Fatalf("verbose reason_code = %v, want %q", code, res.meta.ReasonCode)
		}
	}
}
