package approvals

import (
	"errors"
	"strings"
	"testing"
)

// A note or approver exactly at its cap is accepted; one byte over is refused.
func TestDecideAcceptsNoteAndApproverAtExactCap(t *testing.T) {
	r, _, _ := newTestRegistry(t, nil)
	e, _ := ask(t, r, "ci", "1")
	got, err := r.Decide(e.ID, Decision{
		Approve:  false,
		Note:     strings.Repeat("n", MaxNoteBytes),
		Approver: strings.Repeat("a", maxApproverLen),
	})
	if err != nil {
		t.Fatalf("Decide at exact caps error = %v, want nil", err)
	}
	if got.State == StatePending {
		t.Fatalf("state = %s, want a terminal state", got.State)
	}
}

func TestDecideRefusesNoteAndApproverOneOverCap(t *testing.T) {
	r, _, _ := newTestRegistry(t, nil)
	e, _ := ask(t, r, "ci", "1")
	if _, err := r.Decide(e.ID, Decision{Note: strings.Repeat("n", MaxNoteBytes+1)}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("note one over: error = %v, want ErrInvalid", err)
	}
	if _, err := r.Decide(e.ID, Decision{Approver: strings.Repeat("a", maxApproverLen+1)}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("approver one over: error = %v, want ErrInvalid", err)
	}
}

// Leaving pending must drop the profile's counter at zero instead of keeping a
// zero entry per profile that ever asked.
func TestLeavingPendingDropsEmptyProfileCounter(t *testing.T) {
	r, _, _ := newTestRegistry(t, nil)
	a, _ := ask(t, r, "ci", "1")
	b, _ := ask(t, r, "ci", "2")

	r.mu.Lock()
	if got := r.pendingByProfile["ci"]; got != 2 {
		r.mu.Unlock()
		t.Fatalf("pendingByProfile[ci] = %d, want 2", got)
	}
	r.mu.Unlock()

	if _, err := r.Decide(a.ID, Decision{Approve: false}); err != nil {
		t.Fatalf("Decide a: %v", err)
	}
	r.mu.Lock()
	if got := r.pendingByProfile["ci"]; got != 1 {
		r.mu.Unlock()
		t.Fatalf("pendingByProfile[ci] after one decision = %d, want 1", got)
	}
	r.mu.Unlock()

	if _, err := r.Decide(b.ID, Decision{Approve: false}); err != nil {
		t.Fatalf("Decide b: %v", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.pendingByProfile["ci"]; ok {
		t.Fatalf("pendingByProfile kept a zero counter: %v", r.pendingByProfile)
	}
}
