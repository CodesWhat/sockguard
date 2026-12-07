package metrics

import (
	"strings"
	"testing"
)

func TestApprovalSeriesAbsentUntilRegistered(t *testing.T) {
	var nilRegistry *Registry
	nilRegistry.ObserveApproval("p", "approved")                                  // must not panic
	nilRegistry.ObserveApprovalDecision(1)                                        // must not panic
	nilRegistry.SetApprovalStats(func() ApprovalStats { return ApprovalStats{} }) // must not panic

	r := NewRegistry()
	r.SetApprovalStats(nil)
	r.ObserveApproval("p", "approved")
	if body := scrape(t, r); strings.Contains(body, "sockguard_approval") {
		t.Fatal("approval series exposed before a source was registered")
	}
}

func TestApprovalSeries(t *testing.T) {
	r := NewRegistry()
	r.SetApprovalStats(func() ApprovalStats {
		return ApprovalStats{PendingByProfile: map[string]int{"web": 2, "ci": 1}, GrantsUnused: 3, Waiters: 4}
	})
	r.ObserveApproval("web", "approved")
	r.ObserveApproval("web", "approved")
	r.ObserveApproval("ci", "queue_full")
	r.ObserveApprovalWebhook("sent")
	r.ObserveApprovalWebhook("sent")
	r.ObserveApprovalWebhook("failed")
	var nilRegistry *Registry
	nilRegistry.ObserveApprovalWebhook("sent") // must not panic
	r.ObserveApprovalDecision(0.5)
	r.ObserveApprovalDecision(45)
	r.ObserveApprovalDecision(-1) // ignored

	body := scrape(t, r)
	for _, want := range []string{
		`sockguard_approval_requests_total{outcome="approved",profile="web"} 2`,
		`sockguard_approval_requests_total{outcome="queue_full",profile="ci"} 1`,
		`sockguard_approval_webhook_total{result="sent"} 2`,
		`sockguard_approval_webhook_total{result="failed"} 1`,
		`sockguard_approvals_pending{profile="ci"} 1`,
		`sockguard_approvals_pending{profile="web"} 2`,
		`sockguard_approval_grants_unused 3`,
		`sockguard_approval_waiters 4`,
		`sockguard_approval_decision_seconds_bucket{le="1"} 1`,
		`sockguard_approval_decision_seconds_bucket{le="60"} 2`,
		`sockguard_approval_decision_seconds_bucket{le="+Inf"} 2`,
		`sockguard_approval_decision_seconds_sum 45.5`,
		`sockguard_approval_decision_seconds_count 2`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
}
