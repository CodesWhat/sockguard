package filter

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/schematest"
)

// TestApprovalHoldBodiesMatchRefusalSchema drives the hold middleware into each
// refusal it writes and validates the body against the published schema. The
// states that need the registry's clock moved are only reachable here; the
// rest of the refusals are covered on the full chain in internal/cmd.
func TestApprovalHoldBodiesMatchRefusalSchema(t *testing.T) {
	schema, err := schematest.Load(filepath.Join("..", "..", "..", "website", "public", "schema", "refusal.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, res holdResult, status int, reason, state string) {
		t.Helper()
		var body holdResponse
		if err := json.Unmarshal(res.rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode %s: %v", res.rec.Body.String(), err)
		}
		got := ""
		if body.Approval != nil {
			got = body.Approval.State
		}
		if res.status() != status || body.Reason != reason || got != state {
			t.Fatalf("got %d %s, want %d reason %q state %q", res.status(), res.rec.Body.String(), status, reason, state)
		}
		for _, problem := range schematest.Check(schema, res.rec.Body.Bytes()) {
			t.Errorf("%s: %s", res.rec.Body.String(), problem)
		}
	}
	distinct := func(i int) *http.Request {
		return holdCreateRequest(`{"Image":"alpine","Cmd":["` + strconv.Itoa(i) + `"]}`)
	}
	// parked starts a request that waits on its ask, and returns the ask.
	parked := func(h *holdHarness) (<-chan holdResult, approvals.Entry) {
		done := make(chan holdResult, 1)
		go func() { done <- h.do(holdCreateRequest(holdAlpineBody)) }()
		e := h.waitPendingOrDone(done)
		h.waitForWaiter()
		return done, e
	}
	receive := func(t *testing.T, done <-chan holdResult) holdResult {
		t.Helper()
		select {
		case res := <-done:
			return res
		case <-time.After(holdSafetyNet):
			t.Fatal("the request never finished")
			return holdResult{}
		}
	}

	t.Run("pending and denied", func(t *testing.T) {
		h := newHoldHarness(t, holdHarnessConfig{wait: 0})
		res := h.do(distinct(0))
		check(t, res, http.StatusForbidden, reasonCodeApprovalPending, "pending")
		h.decide(res.approvalID(), false)
		check(t, h.do(distinct(0)), http.StatusForbidden, reasonCodeApprovalDenied, "denied")
	})
	t.Run("approved after the wait", func(t *testing.T) {
		h := newHoldHarness(t, holdHarnessConfig{wait: time.Minute})
		done, e := parked(h)
		h.clock.Advance(2 * time.Minute)
		h.decide(e.ID, true)
		check(t, receive(t, done), http.StatusForbidden, reasonCodeApprovalPending, "approved")
	})
	t.Run("expired", func(t *testing.T) {
		h := newHoldHarness(t, holdHarnessConfig{wait: time.Minute})
		done, e := parked(h)
		h.clock.Advance(11 * time.Minute)
		_, _ = h.reg.Get(e.ID) // the janitor is off, so a read expires the ask
		check(t, receive(t, done), http.StatusForbidden, reasonCodeApprovalExpired, "expired")
	})
	t.Run("canceled", func(t *testing.T) {
		h := newHoldHarness(t, holdHarnessConfig{wait: time.Minute})
		done, _ := parked(h)
		h.reg.Close()
		check(t, receive(t, done), http.StatusForbidden, reasonCodeApprovalCancelled, "canceled")
	})
	t.Run("queue full", func(t *testing.T) {
		h := newHoldHarness(t, holdHarnessConfig{wait: 0, perProfile: 1})
		h.do(distinct(0))
		check(t, h.do(distinct(1)), http.StatusTooManyRequests, reasonCodeApprovalQueueFull, "")
	})
	t.Run("rate limited", func(t *testing.T) {
		h := newHoldHarness(t, holdHarnessConfig{wait: 0, perHour: 1})
		h.do(distinct(0))
		check(t, h.do(distinct(1)), http.StatusTooManyRequests, reasonCodeApprovalRateLimited, "")
	})
	t.Run("not holdable", func(t *testing.T) {
		h := newHoldHarness(t, holdHarnessConfig{wait: 0})
		req := distinct(0)
		req.Header.Set("Content-Encoding", "gzip")
		check(t, h.do(req), http.StatusForbidden, reasonCodeApprovalNotHoldable, "")
	})
}
