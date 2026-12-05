package approvals

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Many goroutines ask, wait, decide and consume at once, with the janitor
// running on the real clock. Run with -race.
func TestConcurrentAskDecideConsume(t *testing.T) {
	var events atomic.Int64
	cfg := testConfig(systemClock{}, nil)
	cfg.MaxPendingPerProfile = 64
	cfg.MaxPendingTotal = 256
	cfg.MaxNewPerHour = 10000
	cfg.AskTTL = time.Minute
	cfg.JanitorInterval = time.Millisecond
	cfg.Observer = func(Event) { events.Add(1) }
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	const workers = 16
	const perWorker = 20
	var consumed atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			profile := "p" + strconv.Itoa(w%4)
			for i := 0; i < perWorker; i++ {
				body := fmt.Sprintf("w%d-i%d", w, i)
				b := baseBinding()
				b.Profile, b.Body = profile, []byte(body)
				fp := r.Fingerprint(b)
				e, disp, err := r.Insert(NewAsk{Fingerprint: fp, Out: outDigest(body), Profile: profile, Render: []byte(body)})
				if err != nil {
					t.Errorf("Insert(%s) error = %v", body, err)
					return
				}
				if disp != Created {
					t.Errorf("Insert(%s) disposition = %v", body, disp)
				}

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				decided := make(chan struct{})
				var waited Entry
				var waitErr error
				go func() {
					defer close(decided)
					waited, waitErr = r.Wait(ctx, e.ID)
				}()

				if _, err := r.Decide(e.ID, Decision{Approve: true, Seen: e.RenderSHA256, Approver: "t"}); err != nil {
					cancel()
					<-decided
					t.Errorf("Decide(%s) error = %v", body, err)
					return
				}
				<-decided
				cancel()
				if waitErr != nil || waited.State != StateApproved {
					t.Errorf("Wait(%s) = %+v, %v", body, waited, waitErr)
				}

				// Two racing consumers: exactly one wins.
				var claimed atomic.Int64
				var inner sync.WaitGroup
				for c := 0; c < 2; c++ {
					inner.Add(1)
					go func() {
						defer inner.Done()
						if _, err := r.Consume(fp, outDigest(body)); err == nil {
							claimed.Add(1)
						} else if !errors.Is(err, ErrNotFound) {
							t.Errorf("Consume(%s) error = %v", body, err)
						}
					}()
				}
				inner.Wait()
				if claimed.Load() != 1 {
					t.Errorf("Consume(%s) succeeded %d times, want exactly once", body, claimed.Load())
				}
				consumed.Add(claimed.Load())
			}
		}(w)
	}

	// Readers and an epoch bump contend with the writers.
	stop := make(chan struct{})
	var readers sync.WaitGroup
	readers.Add(1)
	go func() {
		defer readers.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = r.Stats()
				_ = r.List()
				_ = r.Sweep()
			}
		}
	}()

	wg.Wait()
	close(stop)
	readers.Wait()

	if got := consumed.Load(); got != workers*perWorker {
		t.Fatalf("consumed %d approvals, want %d", got, workers*perWorker)
	}
	if s := r.Stats(); s.PendingTotal != 0 || s.GrantsUnused != 0 || s.Waiters != 0 {
		t.Fatalf("stats after the run = %+v", s)
	}
	if events.Load() == 0 {
		t.Fatal("the observer saw nothing")
	}
}

// An epoch activation racing inserts must leave no entry of an older epoch
// behind, whichever side wins.
func TestConcurrentEpochActivationLeavesNothingStale(t *testing.T) {
	r, _, _ := newTestRegistry(t, func(c *Config) {
		c.MaxPendingPerProfile = 1000
		c.MaxPendingTotal = 1000
		c.MaxEntries = 1000
		c.MaxNewPerHour = 1000
	})

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				b := baseBinding()
				b.Epoch = 1
				b.Body = []byte(fmt.Sprintf("%d-%d", i, j))
				_, _, err := r.Insert(NewAsk{Fingerprint: r.Fingerprint(b), Profile: "ci", Render: []byte("x")})
				if err != nil && !errors.Is(err, ErrStaleEpoch) {
					t.Errorf("Insert error = %v", err)
					return
				}
			}
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		time.Sleep(time.Millisecond)
		if err := r.ActivateEpoch(r.ReserveEpoch()); err != nil {
			t.Errorf("ActivateEpoch error = %v", err)
		}
	}()
	wg.Wait()

	for _, e := range r.List() {
		if e.Epoch < r.Epoch() {
			t.Fatalf("entry %s of epoch %d survived activation of epoch %d", e.ID, e.Epoch, r.Epoch())
		}
	}
}
