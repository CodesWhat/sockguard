package metrics

import (
	"strings"
	"testing"
)

// Kills the 12-10 survivors in approvals.go: the `seconds <= bound` bucket
// comparison and the `seconds < 0` guard in ObserveApprovalDecision.
func TestApprovalDecisionBoundaries(t *testing.T) {
	tests := []struct {
		name    string
		observe []float64
		want    []string
	}{
		{
			name:    "value equal to a bucket bound lands in that bucket",
			observe: []float64{1},
			want: []string{
				`sockguard_approval_decision_seconds_bucket{le="1"} 1`,
				`sockguard_approval_decision_seconds_bucket{le="5"} 1`,
				`sockguard_approval_decision_seconds_count 1`,
			},
		},
		{
			name:    "value just above a bucket bound skips it",
			observe: []float64{1.5},
			want: []string{
				`sockguard_approval_decision_seconds_bucket{le="1"} 0`,
				`sockguard_approval_decision_seconds_bucket{le="5"} 1`,
			},
		},
		{
			name:    "value equal to the top bound lands in the top bucket",
			observe: []float64{3600},
			want: []string{
				`sockguard_approval_decision_seconds_bucket{le="1800"} 0`,
				`sockguard_approval_decision_seconds_bucket{le="3600"} 1`,
			},
		},
		{
			name:    "value above the top bound lands only in +Inf",
			observe: []float64{3601},
			want: []string{
				`sockguard_approval_decision_seconds_bucket{le="3600"} 0`,
				`sockguard_approval_decision_seconds_bucket{le="+Inf"} 1`,
				`sockguard_approval_decision_seconds_count 1`,
			},
		},
		{
			name:    "zero seconds is recorded",
			observe: []float64{0},
			want: []string{
				`sockguard_approval_decision_seconds_bucket{le="1"} 1`,
				`sockguard_approval_decision_seconds_sum 0`,
				`sockguard_approval_decision_seconds_count 1`,
			},
		},
		{
			name:    "negative seconds is dropped",
			observe: []float64{-0.5},
			want: []string{
				`sockguard_approval_decision_seconds_bucket{le="1"} 0`,
				`sockguard_approval_decision_seconds_count 0`,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewRegistry()
			r.SetApprovalStats(func() ApprovalStats { return ApprovalStats{} })
			for _, s := range tt.observe {
				r.ObserveApprovalDecision(s)
			}
			body := scrape(t, r)
			lines := make(map[string]bool)
			for _, line := range strings.Split(body, "\n") {
				lines[line] = true
			}
			for _, want := range tt.want {
				if !lines[want] {
					t.Errorf("missing line %q in:\n%s", want, body)
				}
			}
		})
	}
}
