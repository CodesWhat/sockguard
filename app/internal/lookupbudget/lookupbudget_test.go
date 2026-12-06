package lookupbudget

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

func TestChargeStopsAtTheLimit(t *testing.T) {
	t.Parallel()
	b := New(3)
	for i := range 3 {
		if err := b.Charge(); err != nil {
			t.Fatalf("charge %d: %v", i+1, err)
		}
	}
	for range 2 {
		if err := b.Charge(); !errors.Is(err, ErrExceeded) {
			t.Fatalf("charge past the limit = %v, want ErrExceeded", err)
		}
	}
	if got := b.Used(); got != 3 {
		t.Fatalf("Used = %d, want 3", got)
	}
}

func TestNilBudgetAndBareContextAreUncapped(t *testing.T) {
	t.Parallel()
	var b *Budget
	if err := b.Charge(); err != nil {
		t.Fatalf("nil budget charge = %v", err)
	}
	if err := Charge(context.Background()); err != nil {
		t.Fatalf("bare context charge = %v", err)
	}
}

func TestAttachKeepsTheBudgetAlreadyOnTheRequest(t *testing.T) {
	t.Parallel()
	first := Attach(httptest.NewRequest(http.MethodGet, "/networks", nil))
	b := FromContext(first.Context())
	if b == nil || b.limit != DefaultLimit {
		t.Fatalf("attached budget = %+v, want limit %d", b, DefaultLimit)
	}
	if second := Attach(first); second != first || FromContext(second.Context()) != b {
		t.Fatal("second Attach replaced the request's budget")
	}
}

func TestChargeIsExactUnderConcurrency(t *testing.T) {
	t.Parallel()
	b := New(100)
	var granted atomic.Int64
	var wg sync.WaitGroup
	for range 500 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if b.Charge() == nil {
				granted.Add(1)
			}
		}()
	}
	wg.Wait()
	if granted.Load() != 100 {
		t.Fatalf("granted = %d, want exactly 100", granted.Load())
	}
}
