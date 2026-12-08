package metrics

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"sync"
)

// approvalDecisionBuckets are the upper bounds, in seconds, of the operator
// decision-time histogram. Decisions take people, not CPUs, so the buckets
// run from seconds to an hour instead of reusing the request-latency set.
var approvalDecisionBuckets = []float64{1, 5, 15, 30, 60, 120, 300, 600, 1800, 3600}

type approvalLabels struct {
	profile string
	outcome string
}

// ApprovalStats is a snapshot of the operator-approval registry's gauges.
type ApprovalStats struct {
	// PendingByProfile counts asks waiting for a decision, per profile.
	PendingByProfile map[string]int
	// GrantsUnused counts approvals no retry has claimed yet.
	GrantsUnused int
	// Waiters counts connections currently blocked on an ask.
	Waiters int
}

// approvalDecisionHistogram is a mutex-guarded histogram. A decision lands
// at human speed, once per ask, so a lock costs nothing here and the
// observation never touches the request hot path.
type approvalDecisionHistogram struct {
	mu      sync.Mutex
	buckets [10]uint64
	count   uint64
	sum     float64
}

func (h *approvalDecisionHistogram) observe(seconds float64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.count++
	h.sum += seconds
	for i, bound := range approvalDecisionBuckets {
		if seconds <= bound {
			h.buckets[i]++
		}
	}
}

func (h *approvalDecisionHistogram) snapshot() ([10]uint64, uint64, float64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.buckets, h.count, h.sum
}

// ObserveApproval counts one approval step for a profile. outcome is a
// registry event name (requested, deduplicated, approved, denied, expired,
// canceled, consumed, stale, queue_full, rate_limited) or not_holdable, which
// only the filter knows. Nil-safe.
func (r *Registry) ObserveApproval(profile, outcome string) {
	if r == nil {
		return
	}
	addCounter(&r.approvalRequests, approvalLabels{profile: profile, outcome: outcome})
}

// ObserveApprovalWebhook counts one webhook notification. result is sent,
// failed or dropped. Nil-safe.
func (r *Registry) ObserveApprovalWebhook(result string) {
	if r == nil {
		return
	}
	addCounter(&r.approvalWebhook, result)
}

// ObserveApprovalDecision records how long an ask waited for an operator
// decision. Nil-safe.
func (r *Registry) ObserveApprovalDecision(seconds float64) {
	if r == nil || seconds < 0 {
		return
	}
	r.approvalDecision.observe(seconds)
}

// SetApprovalStats registers the snapshot source for the sockguard_approvals_*
// gauges. The series stay absent until a source is registered, so a build with
// approvals off exposes nothing new. Nil-safe.
func (r *Registry) SetApprovalStats(fn func() ApprovalStats) {
	if r == nil || fn == nil {
		return
	}
	r.approvalStats.Store(&fn)
}

func (r *Registry) writeApprovalMetrics(w http.ResponseWriter) {
	src := r.approvalStats.Load()
	if src == nil {
		return
	}
	st := (*src)()

	fmt.Fprintln(w, "# HELP sockguard_approval_requests_total Requests that met a hold rule, by profile and outcome. outcome is a registry step (requested, deduplicated, approved, denied, expired, canceled, consumed, stale, queue_full or rate_limited) or not_holdable.")
	fmt.Fprintln(w, "# TYPE sockguard_approval_requests_total counter")
	counts := collectCounters[approvalLabels](&r.approvalRequests)
	keys := make([]approvalLabels, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b approvalLabels) int {
		return cmp.Or(cmp.Compare(a.profile, b.profile), cmp.Compare(a.outcome, b.outcome))
	})
	for _, key := range keys {
		fmt.Fprintf(w, "sockguard_approval_requests_total{outcome=%s,profile=%s} %d\n",
			labelValue(key.outcome), labelValue(key.profile), counts[key])
	}

	fmt.Fprintln(w, "# HELP sockguard_approval_webhook_total Webhook notifications for new asks, by result (sent, failed or dropped).")
	fmt.Fprintln(w, "# TYPE sockguard_approval_webhook_total counter")
	hooks := collectCounters[string](&r.approvalWebhook)
	results := make([]string, 0, len(hooks))
	for result := range hooks {
		results = append(results, result)
	}
	slices.Sort(results)
	for _, result := range results {
		fmt.Fprintf(w, "sockguard_approval_webhook_total{result=%s} %d\n", labelValue(result), hooks[result])
	}

	fmt.Fprintln(w, "# HELP sockguard_approvals_pending Asks waiting for an operator decision, per profile.")
	fmt.Fprintln(w, "# TYPE sockguard_approvals_pending gauge")
	profiles := make([]string, 0, len(st.PendingByProfile))
	for profile := range st.PendingByProfile {
		profiles = append(profiles, profile)
	}
	slices.Sort(profiles)
	for _, profile := range profiles {
		fmt.Fprintf(w, "sockguard_approvals_pending{profile=%s} %d\n", labelValue(profile), st.PendingByProfile[profile])
	}

	fmt.Fprintln(w, "# HELP sockguard_approval_grants_unused Approvals no retry has claimed yet.")
	fmt.Fprintln(w, "# TYPE sockguard_approval_grants_unused gauge")
	fmt.Fprintf(w, "sockguard_approval_grants_unused %d\n", st.GrantsUnused)

	fmt.Fprintln(w, "# HELP sockguard_approval_waiters Connections currently blocked waiting on an ask.")
	fmt.Fprintln(w, "# TYPE sockguard_approval_waiters gauge")
	fmt.Fprintf(w, "sockguard_approval_waiters %d\n", st.Waiters)

	buckets, count, sum := r.approvalDecision.snapshot()
	fmt.Fprintln(w, "# HELP sockguard_approval_decision_seconds Time an ask waited for an operator to approve or deny it.")
	fmt.Fprintln(w, "# TYPE sockguard_approval_decision_seconds histogram")
	for i, bound := range approvalDecisionBuckets {
		fmt.Fprintf(w, "sockguard_approval_decision_seconds_bucket{le=%s} %d\n", labelValue(formatBucket(bound)), buckets[i])
	}
	fmt.Fprintf(w, "sockguard_approval_decision_seconds_bucket{le=%s} %d\n", labelValue("+Inf"), count)
	fmt.Fprintf(w, "sockguard_approval_decision_seconds_sum %s\n", strconv.FormatFloat(sum, 'g', -1, 64))
	fmt.Fprintf(w, "sockguard_approval_decision_seconds_count %d\n", count)
}
