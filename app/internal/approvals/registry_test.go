package approvals

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNewValidatesConfig(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"valid", func(*Config) {}, ""},
		{"zero ask ttl", func(c *Config) { c.AskTTL = 0 }, "AskTTL"},
		{"negative grant ttl", func(c *Config) { c.GrantTTL = -time.Second }, "GrantTTL"},
		{"no per-profile cap", func(c *Config) { c.MaxPendingPerProfile = 0 }, "MaxPendingPerProfile"},
		{"no hourly budget", func(c *Config) { c.MaxNewPerHour = 0 }, "MaxNewPerHour"},
		{"negative total cap", func(c *Config) { c.MaxPendingTotal = -1 }, "caps"},
		{"short key", func(c *Config) { c.Key = []byte("short") }, "Key"},
		{"failing entropy source", func(c *Config) { c.Key = nil; c.Rand = errReader{} }, "fingerprint key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig(newFakeClock(), nil)
			tt.mutate(&cfg)
			r, err := New(cfg)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("New() error = %v", err)
				}
				r.Close()
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("New() error = %v, want one containing %q", err, tt.want)
			}
		})
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

func TestNewGeneratesAKeyWhenNoneIsGiven(t *testing.T) {
	a, _, _ := newTestRegistry(t, func(c *Config) { c.Key = nil })
	b, _, _ := newTestRegistry(t, func(c *Config) { c.Key = nil })
	if a.Fingerprint(baseBinding()).Digest == b.Fingerprint(baseBinding()).Digest {
		t.Fatal("two registries generated the same key")
	}
}

func TestInsertStoresAPendingAsk(t *testing.T) {
	r, clock, rec := newTestRegistry(t, nil)
	e, fp := ask(t, r, "ci", `{"Image":"alpine"}`)

	if len(e.ID) != 32 {
		t.Fatalf("ID = %q, want 32 hex characters", e.ID)
	}
	if e.State != StatePending || e.Profile != "ci" || e.Epoch != 1 {
		t.Fatalf("entry = %+v", e)
	}
	if want := clock.Now().Add(10 * time.Minute); !e.Expires.Equal(want) {
		t.Fatalf("Expires = %v, want %v", e.Expires, want)
	}
	if e.RenderSHA256 == "" || !bytes.Equal(e.Render, []byte(`render of {"Image":"alpine"}`)) {
		t.Fatalf("rendering not stored: %+v", e)
	}
	got, ok := r.Lookup(fp)
	if !ok || got.ID != e.ID {
		t.Fatalf("Lookup = %+v, %v", got, ok)
	}
	if rec.count(EventRequested) != 1 {
		t.Fatalf("events = %v, want one requested", rec.types())
	}
}

func TestInsertRefusals(t *testing.T) {
	r, _, _ := newTestRegistry(t, nil)
	good := r.Fingerprint(baseBinding())

	stale := baseBinding()
	stale.Epoch = 1
	future := baseBinding()
	future.Epoch = 99

	next := r.ReserveEpoch()
	if err := r.ActivateEpoch(next); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		in   NewAsk
		want error
	}{
		{"empty rendering", NewAsk{Fingerprint: good, Profile: "ci"}, ErrInvalid},
		{"epoch older than the active one", NewAsk{Fingerprint: r.Fingerprint(stale), Profile: "ci", Render: []byte("x")}, ErrStaleEpoch},
		{"epoch never reserved", NewAsk{Fingerprint: r.Fingerprint(future), Profile: "ci", Render: []byte("x")}, ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := r.Insert(tt.in)
			wantErr(t, err, tt.want)
			if got := r.Stats(); got.Entries != 0 {
				t.Fatalf("a refused insert left %d entries", got.Entries)
			}
		})
	}
}

func TestInsertFailsClosedWithoutEntropy(t *testing.T) {
	r, _, _ := newTestRegistry(t, func(c *Config) { c.Rand = errReader{} })
	_, _, err := r.Insert(NewAsk{Fingerprint: r.Fingerprint(baseBinding()), Profile: "ci", Render: []byte("x")})
	if err == nil || !strings.Contains(err.Error(), "generate id") {
		t.Fatalf("Insert() error = %v, want an id generation error", err)
	}
	if got := r.Stats(); got.Entries != 0 || got.PendingTotal != 0 {
		t.Fatalf("stats after a failed insert = %+v", got)
	}
}

func TestInsertDeduplicatesWithoutSpendingACap(t *testing.T) {
	r, _, rec := newTestRegistry(t, func(c *Config) { c.MaxPendingPerProfile = 1; c.MaxNewPerHour = 1 })
	first, fp := ask(t, r, "ci", "a")

	for i := 0; i < 5; i++ {
		got, disp, err := r.Insert(NewAsk{Fingerprint: fp, Out: outDigest("a"), Profile: "ci", Render: []byte("render of a")})
		if err != nil {
			t.Fatalf("duplicate %d error = %v, want it to bypass the per-profile cap and the budget", i, err)
		}
		if disp != Deduplicated || got.ID != first.ID {
			t.Fatalf("duplicate %d = %+v %v, want the first ask", i, got, disp)
		}
	}
	if rec.count(EventDeduplicated) != 5 || rec.count(EventRequested) != 1 {
		t.Fatalf("events = %v", rec.types())
	}
	if got := r.Stats(); got.PendingTotal != 1 {
		t.Fatalf("pending = %d, want 1", got.PendingTotal)
	}
}

func TestQueueCapsReturnTypedErrors(t *testing.T) {
	tests := []struct {
		name      string
		mutate    func(*Config)
		fill      func(t *testing.T, r *Registry)
		wantScope string
		wantErr   error
		// profile is the profile of the insert that must be refused, "ci"
		// unless the case needs a profile with room of its own.
		profile string
	}{
		{
			name:   "per-profile pending cap",
			mutate: func(c *Config) { c.MaxPendingPerProfile = 2 },
			fill: func(t *testing.T, r *Registry) {
				ask(t, r, "ci", "1")
				ask(t, r, "ci", "2")
			},
			wantScope: ScopeProfile,
			wantErr:   ErrQueueFull,
		},
		{
			name:   "global pending cap",
			mutate: func(c *Config) { c.MaxPendingPerProfile = 2; c.MaxPendingTotal = 3 },
			fill: func(t *testing.T, r *Registry) {
				ask(t, r, "ci", "1")
				ask(t, r, "ci", "2")
				ask(t, r, "deploy", "3")
			},
			wantScope: ScopeGlobal,
			wantErr:   ErrQueueFull,
			profile:   "other",
		},
		{
			name:   "registry entry cap with nothing to evict",
			mutate: func(c *Config) { c.MaxEntries = 2 },
			fill: func(t *testing.T, r *Registry) {
				for _, body := range []string{"1", "2"} {
					e, _ := ask(t, r, "ci", body)
					approve(t, r, e)
				}
			},
			wantScope: ScopeRegistry,
			wantErr:   ErrQueueFull,
		},
		{
			name:   "hourly budget",
			mutate: func(c *Config) { c.MaxNewPerHour = 2 },
			fill: func(t *testing.T, r *Registry) {
				for _, body := range []string{"1", "2"} {
					e, _ := ask(t, r, "ci", body)
					if _, err := r.Decide(e.ID, Decision{Seen: ""}); err != nil {
						t.Fatal(err)
					}
				}
			},
			wantScope: ScopeBudget,
			wantErr:   ErrRateLimited,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, _, rec := newTestRegistry(t, tt.mutate)
			tt.fill(t, r)
			before := r.Stats()
			profile := tt.profile
			if profile == "" {
				profile = "ci"
			}

			_, _, err := r.Insert(NewAsk{
				Fingerprint: r.Fingerprint(withBody(baseBinding(), "overflow")),
				Profile:     profile,
				Render:      []byte("x"),
			})
			wantErr(t, err, tt.wantErr)
			var limit *LimitError
			if !errors.As(err, &limit) || limit.Scope != tt.wantScope {
				t.Fatalf("error = %#v, want a *LimitError with scope %q", err, tt.wantScope)
			}
			if limit.RetryAfter <= 0 {
				t.Fatalf("RetryAfter = %v, want a positive hint", limit.RetryAfter)
			}
			if after := r.Stats(); after.Entries != before.Entries || after.PendingTotal != before.PendingTotal {
				t.Fatalf("a refused insert changed the registry: %+v -> %+v", before, after)
			}
			wantEvent := EventQueueFull
			if errors.Is(tt.wantErr, ErrRateLimited) {
				wantEvent = EventRateLimited
			}
			if rec.count(wantEvent) != 1 {
				t.Fatalf("events = %v, want one %s", rec.types(), wantEvent)
			}
		})
	}
}

func withBody(b Binding, body string) Binding {
	b.Body = []byte(body)
	return b
}

func TestPerProfileCapDoesNotCrowdOutAnotherProfile(t *testing.T) {
	r, _, _ := newTestRegistry(t, func(c *Config) { c.MaxPendingPerProfile = 1 })
	ask(t, r, "noisy", "1")
	if _, _, err := r.Insert(NewAsk{Fingerprint: r.Fingerprint(withBody(baseBinding(), "2")), Profile: "noisy", Render: []byte("x")}); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("second noisy ask error = %v, want queue full", err)
	}
	ask(t, r, "quiet", "3")
}

func TestDecidingFreesAPendingSlot(t *testing.T) {
	r, _, _ := newTestRegistry(t, func(c *Config) { c.MaxPendingPerProfile = 1 })
	e, _ := ask(t, r, "ci", "1")
	approve(t, r, e)
	ask(t, r, "ci", "2")
}

func TestBudgetWindowResetsAfterAnHour(t *testing.T) {
	r, clock, _ := newTestRegistry(t, func(c *Config) { c.MaxNewPerHour = 1; c.AskTTL = 2 * time.Hour })
	ask(t, r, "ci", "1")

	_, _, err := r.Insert(NewAsk{Fingerprint: r.Fingerprint(withBody(baseBinding(), "2")), Profile: "ci", Render: []byte("x")})
	var limit *LimitError
	if !errors.As(err, &limit) || !errors.Is(err, ErrRateLimited) {
		t.Fatalf("error = %v, want rate limited", err)
	}
	if limit.RetryAfter != time.Hour {
		t.Fatalf("RetryAfter = %v, want 1h", limit.RetryAfter)
	}

	clock.Advance(40 * time.Minute)
	_, _, err = r.Insert(NewAsk{Fingerprint: r.Fingerprint(withBody(baseBinding(), "2")), Profile: "ci", Render: []byte("x")})
	if !errors.As(err, &limit) || limit.RetryAfter != 20*time.Minute {
		t.Fatalf("RetryAfter after 40m = %v (%v), want 20m", limit.RetryAfter, err)
	}

	clock.Advance(20 * time.Minute)
	ask(t, r, "ci", "2")
}

func TestBudgetIsPerProfile(t *testing.T) {
	r, _, _ := newTestRegistry(t, func(c *Config) { c.MaxNewPerHour = 1 })
	ask(t, r, "ci", "1")
	ask(t, r, "deploy", "1")
}

// A full registry refuses the new ask with a queue-full error. It never
// forgets an unexpired denial to make room, or a flood of distinct asks could
// wash the memory of a refusal out of the registry.
func TestRegistryFullKeepsUnexpiredDenials(t *testing.T) {
	r, clock, _ := newTestRegistry(t, func(c *Config) { c.MaxEntries = 2 })
	first, firstFP := ask(t, r, "ci", "1")
	clock.Advance(time.Second)
	second, secondFP := ask(t, r, "ci", "2")
	if _, err := r.Decide(first.ID, Decision{Approve: false}); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Second)
	if _, err := r.Decide(second.ID, Decision{Approve: false}); err != nil {
		t.Fatal(err)
	}

	_, _, err := r.Insert(NewAsk{Fingerprint: r.Fingerprint(withBody(baseBinding(), "3")), Profile: "ci", Render: []byte("x")})
	var limit *LimitError
	if !errors.As(err, &limit) || !errors.Is(err, ErrQueueFull) || limit.Scope != ScopeRegistry {
		t.Fatalf("Insert into a full registry = %v, want a registry-scope queue full", err)
	}
	if _, ok := r.Lookup(firstFP); !ok {
		t.Fatal("the oldest denial was evicted")
	}
	if _, ok := r.Lookup(secondFP); !ok {
		t.Fatal("the newer denial was evicted")
	}

	// Once a denial runs out its slot is free again.
	clock.Advance(r.askTTL)
	ask(t, r, "ci", "3")
}

func TestRegistryCapNeverEvictsPendingOrApproved(t *testing.T) {
	r, _, _ := newTestRegistry(t, func(c *Config) { c.MaxEntries = 2 })
	pending, pendingFP := ask(t, r, "ci", "1")
	granted, grantedFP := ask(t, r, "ci", "2")
	approve(t, r, granted)

	_, _, err := r.Insert(NewAsk{Fingerprint: r.Fingerprint(withBody(baseBinding(), "3")), Profile: "ci", Render: []byte("x")})
	wantErr(t, err, ErrQueueFull)
	if _, ok := r.Lookup(pendingFP); !ok {
		t.Fatalf("pending ask %s was evicted", pending.ID)
	}
	if _, ok := r.Lookup(grantedFP); !ok {
		t.Fatal("an unused approval was evicted")
	}
}

func TestDecideStartsLifetimeAtCommit(t *testing.T) {
	for _, tt := range []struct {
		name     string
		approve  bool
		lifetime time.Duration
	}{
		{name: "approval", approve: true, lifetime: 5 * time.Minute},
		{name: "denial", lifetime: 10 * time.Minute},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, clock, _ := newTestRegistry(t, nil)
			e, _ := ask(t, r, "ci", "1")
			prepared := clock.Now()

			got, err := r.Decide(e.ID, Decision{
				Approve:   tt.approve,
				Seen:      e.RenderSHA256,
				Precommit: func(Entry) error { clock.Advance(time.Minute); return nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			if got.Decided.Equal(prepared) || !got.Decided.Equal(clock.Now()) {
				t.Fatalf("Decided = %v, want the commit time %v", got.Decided, clock.Now())
			}
			if want := got.Decided.Add(tt.lifetime); !got.Expires.Equal(want) {
				t.Fatalf("Expires = %v, want %v", got.Expires, want)
			}
		})
	}
}

func TestDecideApprove(t *testing.T) {
	r, clock, rec := newTestRegistry(t, nil)
	e, fp := ask(t, r, "ci", "1")
	clock.Advance(time.Minute)

	got, err := r.Decide(e.ID, Decision{Approve: true, Seen: e.RenderSHA256, Approver: "uid=0", Note: "ok"})
	if err != nil {
		t.Fatal(err)
	}
	if got.State != StateApproved || got.Approver != "uid=0" || got.Note != "ok" || !got.Decided.Equal(clock.Now()) {
		t.Fatalf("approved entry = %+v", got)
	}
	if want := clock.Now().Add(5 * time.Minute); !got.Expires.Equal(want) {
		t.Fatalf("Expires = %v, want grant_ttl from the decision, %v", got.Expires, want)
	}
	if looked, ok := r.Lookup(fp); !ok || looked.State != StateApproved {
		t.Fatalf("Lookup = %+v, %v", looked, ok)
	}
	if rec.count(EventApproved) != 1 {
		t.Fatalf("events = %v", rec.types())
	}
	if got := r.Stats(); got.GrantsUnused != 1 || got.PendingTotal != 0 {
		t.Fatalf("stats = %+v", got)
	}
}

func TestDecideDenyIsRememberedForAskTTL(t *testing.T) {
	r, clock, rec := newTestRegistry(t, nil)
	e, fp := ask(t, r, "ci", "1")
	clock.Advance(time.Minute)
	got, err := r.Decide(e.ID, Decision{Approve: false, Approver: "uid=0"})
	if err != nil {
		t.Fatal(err)
	}
	if got.State != StateDenied || !got.Expires.Equal(clock.Now().Add(10*time.Minute)) {
		t.Fatalf("denied entry = %+v", got)
	}

	// A repeat of the denied request reaches the operator again only after
	// the denial is forgotten.
	again, disp, err := r.Insert(NewAsk{Fingerprint: fp, Out: outDigest("1"), Profile: "ci", Render: []byte("x")})
	if err != nil || disp != Deduplicated || again.State != StateDenied {
		t.Fatalf("repeat of a denied request = %+v %v %v", again, disp, err)
	}
	if rec.count(EventRequested) != 1 {
		t.Fatalf("events = %v, want no new ask", rec.types())
	}

	clock.Advance(10 * time.Minute)
	if _, ok := r.Lookup(fp); ok {
		t.Fatal("a denial outlived ask_ttl")
	}
	ask(t, r, "ci", "1")
}

func TestDecideRefusals(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, r *Registry, clock *fakeClock) (id string, d Decision)
		want  error
	}{
		{
			name: "approve without a digest",
			setup: func(t *testing.T, r *Registry, _ *fakeClock) (string, Decision) {
				e, _ := ask(t, r, "ci", "1")
				return e.ID, Decision{Approve: true}
			},
			want: ErrSeenMismatch,
		},
		{
			name: "approve with the wrong digest",
			setup: func(t *testing.T, r *Registry, _ *fakeClock) (string, Decision) {
				e, _ := ask(t, r, "ci", "1")
				other, _ := ask(t, r, "ci", "2")
				return e.ID, Decision{Approve: true, Seen: other.RenderSHA256}
			},
			want: ErrSeenMismatch,
		},
		{
			name: "approve twice",
			setup: func(t *testing.T, r *Registry, _ *fakeClock) (string, Decision) {
				e, _ := ask(t, r, "ci", "1")
				approve(t, r, e)
				return e.ID, Decision{Approve: true, Seen: e.RenderSHA256}
			},
			want: ErrNotPending,
		},
		{
			name: "deny after approve",
			setup: func(t *testing.T, r *Registry, _ *fakeClock) (string, Decision) {
				e, _ := ask(t, r, "ci", "1")
				approve(t, r, e)
				return e.ID, Decision{Approve: false}
			},
			want: ErrNotPending,
		},
		{
			name: "approve after deny",
			setup: func(t *testing.T, r *Registry, _ *fakeClock) (string, Decision) {
				e, _ := ask(t, r, "ci", "1")
				if _, err := r.Decide(e.ID, Decision{Approve: false}); err != nil {
					t.Fatal(err)
				}
				return e.ID, Decision{Approve: true, Seen: e.RenderSHA256}
			},
			want: ErrNotPending,
		},
		{
			name: "decide after consume",
			setup: func(t *testing.T, r *Registry, _ *fakeClock) (string, Decision) {
				e, fp := ask(t, r, "ci", "1")
				approve(t, r, e)
				if _, err := r.Consume(fp, outDigest("1")); err != nil {
					t.Fatal(err)
				}
				return e.ID, Decision{Approve: false}
			},
			want: ErrNotPending,
		},
		{
			name: "decide after the ask expired",
			setup: func(t *testing.T, r *Registry, clock *fakeClock) (string, Decision) {
				e, _ := ask(t, r, "ci", "1")
				clock.Advance(10 * time.Minute)
				return e.ID, Decision{Approve: true, Seen: e.RenderSHA256}
			},
			want: ErrExpired,
		},
		{
			name: "decide after a reload canceled the ask",
			setup: func(t *testing.T, r *Registry, _ *fakeClock) (string, Decision) {
				e, _ := ask(t, r, "ci", "1")
				if err := r.ActivateEpoch(r.ReserveEpoch()); err != nil {
					t.Fatal(err)
				}
				return e.ID, Decision{Approve: true, Seen: e.RenderSHA256}
			},
			want: ErrCancelled,
		},
		{
			name: "unknown id",
			setup: func(*testing.T, *Registry, *fakeClock) (string, Decision) {
				return strings.Repeat("0", 32), Decision{Approve: false}
			},
			want: ErrNotFound,
		},
		{
			name: "note too long",
			setup: func(t *testing.T, r *Registry, _ *fakeClock) (string, Decision) {
				e, _ := ask(t, r, "ci", "1")
				return e.ID, Decision{Approve: false, Note: strings.Repeat("n", MaxNoteBytes+1)}
			},
			want: ErrInvalid,
		},
		{
			name: "approver too long",
			setup: func(t *testing.T, r *Registry, _ *fakeClock) (string, Decision) {
				e, _ := ask(t, r, "ci", "1")
				return e.ID, Decision{Approve: false, Approver: strings.Repeat("a", maxApproverLen+1)}
			},
			want: ErrInvalid,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, clock, _ := newTestRegistry(t, nil)
			id, d := tt.setup(t, r, clock)
			before, beforeErr := r.Get(id)
			_, err := r.Decide(id, d)
			wantErr(t, err, tt.want)
			if beforeErr == nil {
				after, err := r.Get(id)
				if err != nil || after.State != before.State {
					t.Fatalf("a refused decision changed the entry: %v -> %+v (%v)", before.State, after.State, err)
				}
			}
		})
	}
}

func TestSeenMismatchLeavesTheAskPending(t *testing.T) {
	r, _, _ := newTestRegistry(t, nil)
	e, _ := ask(t, r, "ci", "1")
	if _, err := r.Decide(e.ID, Decision{Approve: true, Seen: "00"}); !errors.Is(err, ErrSeenMismatch) {
		t.Fatalf("error = %v", err)
	}
	if got, _ := r.Get(e.ID); got.State != StatePending {
		t.Fatalf("state = %s, want pending", got.State)
	}
	approve(t, r, e)
}

func TestDecidePrecommitFailureKeepsTheAskPending(t *testing.T) {
	r, _, rec := newTestRegistry(t, nil)
	e, fp := ask(t, r, "ci", "1")

	auditErr := errors.New("audit queue full")
	_, err := r.Decide(e.ID, Decision{
		Approve: true, Seen: e.RenderSHA256, Approver: "uid=0",
		Precommit: func(Entry) error { return auditErr },
	})
	wantErr(t, err, auditErr)
	got, _ := r.Get(e.ID)
	if got.State != StatePending || got.Approver != "" {
		t.Fatalf("entry after a failed precommit = %+v", got)
	}
	if _, err := r.Consume(fp, outDigest("1")); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("Consume() error = %v, want not approved", err)
	}
	if rec.count(EventApproved) != 0 {
		t.Fatalf("events = %v, want no approved event", rec.types())
	}

	var seen Entry
	if _, err := r.Decide(e.ID, Decision{
		Approve: true, Seen: e.RenderSHA256, Approver: "uid=0",
		Precommit: func(en Entry) error { seen = en; return nil },
	}); err != nil {
		t.Fatal(err)
	}
	if seen.State != StateApproved || seen.Approver != "uid=0" {
		t.Fatalf("Precommit saw %+v, want the entry as it will be stored", seen)
	}
}

func TestConsume(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, r *Registry, clock *fakeClock) (Fingerprint, Digest)
		want  error
		state State // state of the entry afterwards, when it is known
	}{
		{
			name: "approved and unchanged",
			setup: func(t *testing.T, r *Registry, _ *fakeClock) (Fingerprint, Digest) {
				e, fp := ask(t, r, "ci", "1")
				approve(t, r, e)
				return fp, outDigest("1")
			},
			state: StateConsumed,
		},
		{
			name: "no entry",
			setup: func(*testing.T, *Registry, *fakeClock) (Fingerprint, Digest) {
				return Fingerprint{Epoch: 1}, Digest{}
			},
			want: ErrNotFound,
		},
		{
			name: "still pending",
			setup: func(t *testing.T, r *Registry, _ *fakeClock) (Fingerprint, Digest) {
				_, fp := ask(t, r, "ci", "1")
				return fp, outDigest("1")
			},
			want:  ErrNotApproved,
			state: StatePending,
		},
		{
			name: "denied",
			setup: func(t *testing.T, r *Registry, _ *fakeClock) (Fingerprint, Digest) {
				e, fp := ask(t, r, "ci", "1")
				if _, err := r.Decide(e.ID, Decision{Approve: false}); err != nil {
					t.Fatal(err)
				}
				return fp, outDigest("1")
			},
			want:  ErrDenied,
			state: StateDenied,
		},
		{
			name: "consumed a second time",
			setup: func(t *testing.T, r *Registry, _ *fakeClock) (Fingerprint, Digest) {
				e, fp := ask(t, r, "ci", "1")
				approve(t, r, e)
				if _, err := r.Consume(fp, outDigest("1")); err != nil {
					t.Fatal(err)
				}
				return fp, outDigest("1")
			},
			want: ErrNotFound,
		},
		{
			name: "after grant_ttl",
			setup: func(t *testing.T, r *Registry, clock *fakeClock) (Fingerprint, Digest) {
				e, fp := ask(t, r, "ci", "1")
				approve(t, r, e)
				clock.Advance(5 * time.Minute)
				return fp, outDigest("1")
			},
			want: ErrNotFound,
		},
		{
			name: "just inside grant_ttl",
			setup: func(t *testing.T, r *Registry, clock *fakeClock) (Fingerprint, Digest) {
				e, fp := ask(t, r, "ci", "1")
				approve(t, r, e)
				clock.Advance(5*time.Minute - time.Nanosecond)
				return fp, outDigest("1")
			},
			state: StateConsumed,
		},
		{
			name: "what would be forwarded changed",
			setup: func(t *testing.T, r *Registry, _ *fakeClock) (Fingerprint, Digest) {
				e, fp := ask(t, r, "ci", "1")
				approve(t, r, e)
				return fp, outDigest("changed")
			},
			want:  ErrStale,
			state: StateCancelled,
		},
		{
			name: "fingerprint from another epoch",
			setup: func(t *testing.T, r *Registry, _ *fakeClock) (Fingerprint, Digest) {
				e, fp := ask(t, r, "ci", "1")
				approve(t, r, e)
				fp.Epoch = 2
				return fp, outDigest("1")
			},
			want: ErrNotFound,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, clock, _ := newTestRegistry(t, nil)
			fp, out := tt.setup(t, r, clock)
			entry, found := r.Lookup(fp)
			got, err := r.Consume(fp, out)
			if tt.state != "" {
				if !found {
					t.Fatal("test did not create an entry to check")
				}
				after, getErr := r.Get(entry.ID)
				if getErr != nil || after.State != tt.state {
					t.Fatalf("state after Consume = %s, %v, want %s", after.State, getErr, tt.state)
				}
			}
			if tt.want != nil {
				wantErr(t, err, tt.want)
				return
			}
			if err != nil {
				t.Fatalf("Consume() error = %v", err)
			}
			if got.State != StateConsumed {
				t.Fatalf("state = %s, want consumed", got.State)
			}
			if _, err := r.Consume(fp, out); !errors.Is(err, ErrNotFound) {
				t.Fatalf("a second Consume() error = %v, want not found", err)
			}
		})
	}
}

func TestConsumeStateAfterwards(t *testing.T) {
	r, _, rec := newTestRegistry(t, nil)
	e, fp := ask(t, r, "ci", "1")
	approve(t, r, e)

	if _, err := r.Consume(fp, outDigest("changed")); !errors.Is(err, ErrStale) {
		t.Fatalf("error = %v", err)
	}
	got, err := r.Get(e.ID)
	if err != nil || got.State != StateCancelled {
		t.Fatalf("Get after a stale consume = %+v, %v, want canceled", got, err)
	}
	if _, err := r.Consume(fp, outDigest("1")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the revoked approval was claimable: %v", err)
	}
	if rec.count(EventStale) != 1 {
		t.Fatalf("events = %v, want one stale", rec.types())
	}
	// The same request asks again.
	ask(t, r, "ci", "1")
}

func TestExpiryOnTheClock(t *testing.T) {
	r, clock, rec := newTestRegistry(t, nil)
	pending, pendingFP := ask(t, r, "ci", "1")
	granted, grantedFP := ask(t, r, "ci", "2")
	approve(t, r, granted)

	clock.Advance(5 * time.Minute)
	if n := r.Sweep(); n != 1 {
		t.Fatalf("Sweep() = %d, want the approval expired", n)
	}
	if _, ok := r.Lookup(grantedFP); ok {
		t.Fatal("an approval outlived grant_ttl")
	}
	if _, ok := r.Lookup(pendingFP); !ok {
		t.Fatal("the pending ask expired early")
	}

	clock.Advance(5 * time.Minute)
	if n := r.Sweep(); n != 1 {
		t.Fatalf("Sweep() = %d, want the ask expired", n)
	}
	if got, err := r.Get(pending.ID); err != nil || got.State != StateExpired {
		t.Fatalf("Get = %+v, %v, want expired", got, err)
	}
	if rec.count(EventExpired) != 2 {
		t.Fatalf("events = %v, want two expired", rec.types())
	}
	if got := r.Stats(); got.Entries != 0 || got.PendingTotal != 0 || got.GrantsUnused != 0 {
		t.Fatalf("stats after expiry = %+v", got)
	}
}

func TestOperationsExpireEntriesWithoutAJanitor(t *testing.T) {
	r, clock, rec := newTestRegistry(t, nil)
	_, fp := ask(t, r, "ci", "1")
	clock.Advance(10 * time.Minute)
	if _, ok := r.Lookup(fp); ok {
		t.Fatal("Lookup returned an expired ask")
	}
	if rec.count(EventExpired) != 1 {
		t.Fatalf("events = %v, want the expiry recorded by the lookup", rec.types())
	}
}

func TestGetAndListAndTombstones(t *testing.T) {
	r, clock, _ := newTestRegistry(t, nil)
	a, _ := ask(t, r, "ci", "1")
	clock.Advance(time.Second)
	b, _ := ask(t, r, "ci", "2")
	clock.Advance(time.Second)
	c, _ := ask(t, r, "ci", "3")
	approve(t, r, b)
	if _, err := r.Decide(c.ID, Decision{Approve: false}); err != nil {
		t.Fatal(err)
	}

	ids := func(es []Entry) []string {
		out := make([]string, len(es))
		for i, e := range es {
			out[i] = e.ID
		}
		return out
	}
	tests := []struct {
		name   string
		states []State
		want   []string
	}{
		{"all", nil, []string{a.ID, b.ID, c.ID}},
		{"pending", []State{StatePending}, []string{a.ID}},
		{"approved", []State{StateApproved}, []string{b.ID}},
		{"approved or denied", []State{StateApproved, StateDenied}, []string{b.ID, c.ID}},
		{"consumed is not live", []State{StateConsumed}, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ids(r.List(tt.states...))
			if strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Fatalf("List = %v, want %v", got, tt.want)
			}
		})
	}

	if _, err := r.Get(strings.Repeat("f", 32)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get(unknown) error = %v", err)
	}
	if _, err := r.Consume(r.Fingerprint(withBody(Binding{Epoch: 1}, "x")), Digest{}); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestTombstonesAreBounded(t *testing.T) {
	r, _, _ := newTestRegistry(t, func(c *Config) {
		c.MaxPendingPerProfile = 1000
		c.MaxPendingTotal = 1000
		c.MaxNewPerHour = 1000
		c.MaxEntries = 1000
	})
	var first Entry
	for i := 0; i <= tombstoneCap; i++ {
		body := strings.Repeat("x", i+1)
		e, fp := ask(t, r, "ci", body)
		approve(t, r, e)
		if _, err := r.Consume(fp, outDigest(body)); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = e
		}
	}
	if _, err := r.Get(first.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the oldest tombstone survived %d newer ones: %v", tombstoneCap, err)
	}
	if got := len(r.terminal); got != tombstoneCap {
		t.Fatalf("tombstones = %d, want %d", got, tombstoneCap)
	}
}

func TestEpochActivationCancelsOlderEntries(t *testing.T) {
	r, _, rec := newTestRegistry(t, nil)
	pending, pendingFP := ask(t, r, "ci", "1")
	granted, grantedFP := ask(t, r, "ci", "2")
	approve(t, r, granted)
	denied, deniedFP := ask(t, r, "ci", "3")
	if _, err := r.Decide(denied.ID, Decision{Approve: false}); err != nil {
		t.Fatal(err)
	}

	next := r.ReserveEpoch()
	if next != 2 || r.Epoch() != 1 {
		t.Fatalf("reserved %d, active %d, want 2 and 1", next, r.Epoch())
	}
	// Reserving alone changes nothing: the old chain is still serving.
	if _, ok := r.Lookup(pendingFP); !ok {
		t.Fatal("reserving an epoch canceled an ask")
	}

	if err := r.ActivateEpoch(next); err != nil {
		t.Fatal(err)
	}
	for _, fp := range []Fingerprint{pendingFP, grantedFP, deniedFP} {
		if _, ok := r.Lookup(fp); ok {
			t.Fatal("an entry of the old epoch survived activation")
		}
	}
	for _, id := range []string{pending.ID, granted.ID} {
		if got, err := r.Get(id); err != nil || got.State != StateCancelled {
			t.Fatalf("Get(%s) = %+v, %v, want canceled", id, got, err)
		}
	}
	if rec.count(EventCancelled) != 2 {
		t.Fatalf("events = %v, want two canceled", rec.types())
	}
	if _, err := r.Consume(grantedFP, outDigest("2")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an approval survived a reload: %v", err)
	}

	// A request that was mid pre-flight on the old chain cannot insert.
	_, _, err := r.Insert(NewAsk{Fingerprint: pendingFP, Profile: "ci", Render: []byte("x")})
	wantErr(t, err, ErrStaleEpoch)
	if r.Epoch() != next {
		t.Fatalf("Epoch() = %d, want %d", r.Epoch(), next)
	}
}

func TestEpochActivationKeepsTheNewChainsEntries(t *testing.T) {
	r, _, _ := newTestRegistry(t, nil)
	next := r.ReserveEpoch()

	// A request on the new chain can ask before activation lands.
	b := baseBinding()
	b.Epoch = next
	fp := r.Fingerprint(b)
	e, _, err := r.Insert(NewAsk{Fingerprint: fp, Profile: "ci", Render: []byte("x")})
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.Decide(e.ID, Decision{
		Approve: true, Seen: e.RenderSHA256,
		Precommit: func(Entry) error {
			t.Error("decision reached precommit before its epoch activated")
			return nil
		},
	})
	wantErr(t, err, ErrNotPending)
	if err := r.ActivateEpoch(next); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Lookup(fp); !ok {
		t.Fatal("activating an epoch canceled its own entries")
	}
	approve(t, r, e)
}

func TestActivateEpochRefusals(t *testing.T) {
	r, _, _ := newTestRegistry(t, nil)
	next := r.ReserveEpoch()
	tests := []struct {
		name  string
		epoch uint64
	}{
		{"the active epoch", 1},
		{"an epoch below the active one", 0},
		{"an unreserved epoch", next + 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantErr(t, r.ActivateEpoch(tt.epoch), ErrInvalid)
		})
	}
	if err := r.ActivateEpoch(next); err != nil {
		t.Fatal(err)
	}
	wantErr(t, r.ActivateEpoch(next), ErrInvalid)
}

func TestWait(t *testing.T) {
	t.Run("woken by an approval", func(t *testing.T) {
		r, _, _ := newTestRegistry(t, nil)
		e, _ := ask(t, r, "ci", "1")
		result := waitAsync(r, context.Background(), e.ID)
		waitForWaiters(t, r, 1)
		approve(t, r, e)
		got := <-result
		if got.err != nil || got.entry.State != StateApproved {
			t.Fatalf("Wait = %+v", got)
		}
		if r.Stats().Waiters != 0 {
			t.Fatal("the waiter was not released")
		}
	})

	t.Run("woken by a denial", func(t *testing.T) {
		r, _, _ := newTestRegistry(t, nil)
		e, _ := ask(t, r, "ci", "1")
		result := waitAsync(r, context.Background(), e.ID)
		waitForWaiters(t, r, 1)
		if _, err := r.Decide(e.ID, Decision{Approve: false}); err != nil {
			t.Fatal(err)
		}
		if got := <-result; got.err != nil || got.entry.State != StateDenied {
			t.Fatalf("Wait = %+v", got)
		}
	})

	t.Run("context ends first", func(t *testing.T) {
		r, _, _ := newTestRegistry(t, nil)
		e, _ := ask(t, r, "ci", "1")
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		got, err := r.Wait(ctx, e.ID)
		if !errors.Is(err, context.DeadlineExceeded) || got.State != StatePending {
			t.Fatalf("Wait = %+v, %v, want pending with the deadline error", got, err)
		}
		if r.Stats().Waiters != 0 {
			t.Fatal("the waiter was not released")
		}
	})

	t.Run("only one connection waits per ask", func(t *testing.T) {
		r, _, _ := newTestRegistry(t, nil)
		e, _ := ask(t, r, "ci", "1")
		ctx, cancel := context.WithCancel(context.Background())
		first := waitAsync(r, ctx, e.ID)
		waitForWaiters(t, r, 1)

		if _, err := r.Wait(context.Background(), e.ID); !errors.Is(err, ErrWaiterBusy) {
			t.Fatalf("second Wait error = %v, want busy", err)
		}
		cancel()
		<-first
		// Once the first waiter left, a retry may wait again.
		ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Millisecond)
		defer cancel2()
		if _, err := r.Wait(ctx2, e.ID); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Wait after the first left = %v", err)
		}
	})

	t.Run("already decided returns at once", func(t *testing.T) {
		r, _, _ := newTestRegistry(t, nil)
		e, _ := ask(t, r, "ci", "1")
		approve(t, r, e)
		got, err := r.Wait(context.Background(), e.ID)
		if err != nil || got.State != StateApproved {
			t.Fatalf("Wait = %+v, %v", got, err)
		}
	})

	t.Run("finished recently reports its terminal state", func(t *testing.T) {
		r, _, _ := newTestRegistry(t, nil)
		e, fp := ask(t, r, "ci", "1")
		approve(t, r, e)
		if _, err := r.Consume(fp, outDigest("1")); err != nil {
			t.Fatal(err)
		}
		got, err := r.Wait(context.Background(), e.ID)
		if err != nil || got.State != StateConsumed {
			t.Fatalf("Wait = %+v, %v", got, err)
		}
	})

	t.Run("unknown id", func(t *testing.T) {
		r, _, _ := newTestRegistry(t, nil)
		if _, err := r.Wait(context.Background(), "nope"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("woken by a reload", func(t *testing.T) {
		r, _, _ := newTestRegistry(t, nil)
		e, _ := ask(t, r, "ci", "1")
		result := waitAsync(r, context.Background(), e.ID)
		waitForWaiters(t, r, 1)
		if err := r.ActivateEpoch(r.ReserveEpoch()); err != nil {
			t.Fatal(err)
		}
		if got := <-result; got.err != nil || got.entry.State != StateCancelled {
			t.Fatalf("Wait = %+v, want canceled", got)
		}
	})

	t.Run("woken by shutdown", func(t *testing.T) {
		r, _, _ := newTestRegistry(t, nil)
		e, _ := ask(t, r, "ci", "1")
		result := waitAsync(r, context.Background(), e.ID)
		waitForWaiters(t, r, 1)
		r.Close()
		if got := <-result; got.err != nil || got.entry.State != StateCancelled {
			t.Fatalf("Wait = %+v, want canceled", got)
		}
	})

	t.Run("woken by expiry", func(t *testing.T) {
		r, clock, _ := newTestRegistry(t, nil)
		e, _ := ask(t, r, "ci", "1")
		result := waitAsync(r, context.Background(), e.ID)
		waitForWaiters(t, r, 1)
		clock.Advance(10 * time.Minute)
		r.Sweep()
		if got := <-result; got.err != nil || got.entry.State != StateExpired {
			t.Fatalf("Wait = %+v, want expired", got)
		}
	})
}

type waitResult struct {
	entry Entry
	err   error
}

func waitAsync(r *Registry, ctx context.Context, id string) <-chan waitResult {
	out := make(chan waitResult, 1)
	go func() {
		e, err := r.Wait(ctx, id)
		out <- waitResult{e, err}
	}()
	return out
}

func waitForWaiters(t *testing.T, r *Registry, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for r.Stats().Waiters != n {
		if time.Now().After(deadline) {
			t.Fatalf("waiters = %d, want %d", r.Stats().Waiters, n)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestClose(t *testing.T) {
	r, _, rec := newTestRegistry(t, nil)
	pending, _ := ask(t, r, "ci", "1")
	granted, grantedFP := ask(t, r, "ci", "2")
	approve(t, r, granted)

	r.Close()
	r.Close() // idempotent

	for _, id := range []string{pending.ID, granted.ID} {
		if got, err := r.Get(id); err != nil || got.State != StateCancelled {
			t.Fatalf("Get(%s) = %+v, %v, want canceled", id, got, err)
		}
	}
	if rec.count(EventCancelled) != 2 {
		t.Fatalf("events = %v", rec.types())
	}

	_, _, err := r.Insert(NewAsk{Fingerprint: r.Fingerprint(baseBinding()), Profile: "ci", Render: []byte("x")})
	wantErr(t, err, ErrClosed)
	_, err = r.Consume(grantedFP, outDigest("2"))
	wantErr(t, err, ErrClosed)
	_, err = r.Decide(pending.ID, Decision{Approve: false})
	wantErr(t, err, ErrClosed)
	_, err = r.Wait(context.Background(), pending.ID)
	wantErr(t, err, ErrClosed)
	wantErr(t, r.ActivateEpoch(r.ReserveEpoch()), ErrClosed)
	if n := r.Sweep(); n != 0 {
		t.Fatalf("Sweep() after Close = %d", n)
	}
}

func TestJanitorExpiresOnTimeAndExitsOnClose(t *testing.T) {
	rec := &recorder{}
	cfg := testConfig(systemClock{}, rec)
	cfg.AskTTL = 30 * time.Millisecond
	cfg.JanitorInterval = 5 * time.Millisecond
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	e, _ := ask(t, r, "ci", "1")
	deadline := time.Now().Add(5 * time.Second)
	for rec.count(EventExpired) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the janitor never recorded the expiry")
		}
		time.Sleep(time.Millisecond)
	}

	closed := make(chan struct{})
	go func() { r.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return, so the janitor did not exit")
	}
	if got, err := r.Get(e.ID); err != nil || got.State != StateExpired {
		t.Fatalf("Get = %+v, %v", got, err)
	}
}

func TestJanitorIsOptionalAndDefaultsToOnePerSecond(t *testing.T) {
	cfg := testConfig(newFakeClock(), nil)
	cfg.JanitorInterval = 0
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// The default janitor runs, and Close still stops it promptly.
	done := make(chan struct{})
	go func() { r.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close hung")
	}
}

func TestEventsCarryIncreasingSequenceNumbers(t *testing.T) {
	r, _, rec := newTestRegistry(t, nil)
	e, fp := ask(t, r, "ci", "1")
	approve(t, r, e)
	if _, err := r.Consume(fp, outDigest("1")); err != nil {
		t.Fatal(err)
	}
	want := []EventType{EventRequested, EventApproved, EventConsumed}
	got := rec.types()
	if len(got) != len(want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	var last uint64
	for i, ev := range rec.events {
		if ev.Type != want[i] || ev.Seq <= last || ev.Profile != "ci" || ev.Entry.ID != e.ID || ev.Time.IsZero() {
			t.Fatalf("event %d = %+v", i, ev)
		}
		last = ev.Seq
	}
	if rec.events[2].Entry.State != StateConsumed {
		t.Fatalf("consumed event carries state %s", rec.events[2].Entry.State)
	}
}

func TestObserverMayCallBackIntoTheRegistry(t *testing.T) {
	var r *Registry
	r, _, _ = newTestRegistry(t, func(c *Config) {
		c.Observer = func(Event) { _ = r.Stats() }
	})
	ask(t, r, "ci", "1")
}

func TestStats(t *testing.T) {
	r, _, _ := newTestRegistry(t, nil)
	ask(t, r, "ci", "1")
	ask(t, r, "ci", "2")
	ask(t, r, "deploy", "3")
	e, _ := ask(t, r, "deploy", "4")
	approve(t, r, e)

	s := r.Stats()
	if s.PendingTotal != 3 || s.PendingByProfile["ci"] != 2 || s.PendingByProfile["deploy"] != 1 || s.GrantsUnused != 1 || s.Entries != 4 {
		t.Fatalf("stats = %+v", s)
	}
}

func TestStateTerminal(t *testing.T) {
	tests := map[State]bool{
		StatePending: false, StateApproved: false, StateDenied: false,
		StateConsumed: true, StateExpired: true, StateCancelled: true,
	}
	for s, want := range tests {
		if got := s.Terminal(); got != want {
			t.Errorf("%s.Terminal() = %v, want %v", s, got, want)
		}
	}
}

func TestLimitErrorMessage(t *testing.T) {
	err := &LimitError{Err: ErrQueueFull, Scope: ScopeProfile}
	if !strings.Contains(err.Error(), "queue full") || !strings.Contains(err.Error(), "profile") {
		t.Fatalf("Error() = %q", err.Error())
	}
}

func TestWaitDoesNotReturnALateApprovalAsApproved(t *testing.T) {
	t.Run("late approval is already stored when wait starts", func(t *testing.T) {
		r, _, _ := newTestRegistry(t, nil)
		e, fp := ask(t, r, "ci", "1")
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		approve(t, r, e)

		got, err := r.Wait(ctx, e.ID)
		if got.State != StateApproved || !errors.Is(err, ErrDecidedAfterWait) {
			t.Fatalf("Wait = %s, %v, want approved with ErrDecidedAfterWait", got.State, err)
		}
		if _, err := r.Consume(fp, outDigest("1")); err != nil {
			t.Fatalf("Consume after a late approval = %v, want success", err)
		}
	})

	t.Run("approval after the deadline", func(t *testing.T) {
		r, clock, _ := newTestRegistry(t, nil)
		e, fp := ask(t, r, "ci", "1")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		result := waitAsync(r, ctx, e.ID)
		waitForWaiters(t, r, 1)

		clock.Advance(10 * time.Second)
		approve(t, r, e)
		got := <-result
		if !errors.Is(got.err, ErrDecidedAfterWait) {
			t.Fatalf("Wait error = %v, want ErrDecidedAfterWait", got.err)
		}
		// The grant is untouched and a retry can still claim it.
		if _, err := r.Consume(fp, outDigest("1")); err != nil {
			t.Fatalf("Consume after a late approval = %v, want success", err)
		}
	})

	t.Run("approval inside the deadline", func(t *testing.T) {
		r, clock, _ := newTestRegistry(t, nil)
		e, _ := ask(t, r, "ci", "1")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		result := waitAsync(r, ctx, e.ID)
		waitForWaiters(t, r, 1)

		clock.Advance(2 * time.Second)
		approve(t, r, e)
		if got := <-result; got.err != nil || got.entry.State != StateApproved {
			t.Fatalf("Wait = %+v, want approved", got)
		}
	})

	t.Run("denial after the deadline is still a denial", func(t *testing.T) {
		r, clock, _ := newTestRegistry(t, nil)
		e, _ := ask(t, r, "ci", "1")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		result := waitAsync(r, ctx, e.ID)
		waitForWaiters(t, r, 1)

		clock.Advance(10 * time.Second)
		if _, err := r.Decide(e.ID, Decision{Approve: false}); err != nil {
			t.Fatal(err)
		}
		if got := <-result; got.err != nil || got.entry.State != StateDenied {
			t.Fatalf("Wait = %+v, want denied", got)
		}
	})
}

// concurrentUnsafeReader is a reader that is not safe for concurrent use: the
// registry must serialize reads of it.
type concurrentUnsafeReader struct{ n int }

func (c *concurrentUnsafeReader) Read(p []byte) (int, error) {
	c.n++
	for i := range p {
		p[i] = byte(c.n >> (8 * (i % 4)))
		if i >= 4 {
			p[i] = byte(i)
		}
	}
	return len(p), nil
}

func TestInsertSerializesTheInjectedRand(t *testing.T) {
	r, _, _ := newTestRegistry(t, func(c *Config) {
		c.Rand = &concurrentUnsafeReader{}
		c.MaxPendingPerProfile = 64
		c.MaxNewPerHour = 64
	})
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			b := baseBinding()
			b.Body = []byte(fmt.Sprintf("body-%d", i))
			_, _, err := r.Insert(NewAsk{Fingerprint: r.Fingerprint(b), Profile: "ci", Render: []byte("x")})
			if err != nil {
				t.Errorf("Insert() error = %v", err)
			}
		}(i)
	}
	wg.Wait()
}

// fixedThenRandom hands out the same id bytes for its first `repeats` reads.
type fixedThenRandom struct {
	repeats int
	reads   int
}

func (f *fixedThenRandom) Read(p []byte) (int, error) {
	f.reads++
	if f.reads <= f.repeats {
		for i := range p {
			p[i] = 0xAB
		}
		return len(p), nil
	}
	for i := range p {
		p[i] = byte(f.reads + i)
	}
	return len(p), nil
}

func TestInsertRedrawsADuplicateID(t *testing.T) {
	r, _, _ := newTestRegistry(t, func(c *Config) { c.Rand = &fixedThenRandom{repeats: 2} })
	first, _ := ask(t, r, "ci", "1")
	second, _ := ask(t, r, "ci", "2")
	if first.ID == second.ID {
		t.Fatalf("two entries share id %s", first.ID)
	}
	if got := r.Stats().Entries; got != 2 {
		t.Fatalf("entries = %d, want 2", got)
	}
}

func TestInsertFailsWhenEveryIDDrawCollides(t *testing.T) {
	r, _, _ := newTestRegistry(t, func(c *Config) { c.Rand = &fixedThenRandom{repeats: 1000} })
	ask(t, r, "ci", "1")
	_, _, err := r.Insert(NewAsk{Fingerprint: r.Fingerprint(withBody(baseBinding(), "2")), Profile: "ci", Render: []byte("x")})
	if err == nil || !strings.Contains(err.Error(), "no unused id") {
		t.Fatalf("Insert() error = %v, want an id collision error", err)
	}
	if got := r.Stats().Entries; got != 1 {
		t.Fatalf("a refused insert left %d entries, want 1", got)
	}
}

func TestInsertCopiesTheRendering(t *testing.T) {
	r, _, _ := newTestRegistry(t, nil)
	render := []byte("what the operator sees")
	want := sha256.Sum256(render)
	e, _, err := r.Insert(NewAsk{Fingerprint: r.Fingerprint(baseBinding()), Profile: "ci", Render: render})
	if err != nil {
		t.Fatal(err)
	}
	copy(render, "tampered with after insert")
	if string(e.Render) != "what the operator sees" {
		t.Fatalf("returned rendering = %q, want the original text", e.Render)
	}
	got, _ := r.Get(e.ID)
	if string(got.Render) != "what the operator sees" || got.RenderSHA256 != hex.EncodeToString(want[:]) {
		t.Fatalf("stored rendering = %q (%s), want the original text and its digest", got.Render, got.RenderSHA256)
	}
}

// The hourly counters are capped in number. A new profile past the cap is
// refused and a profile already counted keeps its own budget.
func TestBudgetKeysAreCapped(t *testing.T) {
	r, _, _ := newTestRegistry(t, func(c *Config) {
		c.MaxPendingTotal = 4 * maxBudgetKeys
		c.MaxEntries = 4 * maxBudgetKeys
		c.MaxNewPerHour = 2
	})
	for i := 0; i < maxBudgetKeys; i++ {
		b := baseBinding()
		b.Profile = fmt.Sprintf("p%d", i)
		b.Body = []byte(b.Profile)
		if _, _, err := r.Insert(NewAsk{Fingerprint: r.Fingerprint(b), Profile: b.Profile, Render: []byte("x")}); err != nil {
			t.Fatalf("Insert(%s) error = %v", b.Profile, err)
		}
	}

	b := baseBinding()
	b.Profile = "one-too-many"
	_, _, err := r.Insert(NewAsk{Fingerprint: r.Fingerprint(b), Profile: b.Profile, Render: []byte("x")})
	var limit *LimitError
	if !errors.As(err, &limit) || !errors.Is(err, ErrRateLimited) || limit.Scope != ScopeBudget {
		t.Fatalf("Insert past the key cap = %v, want a budget rate limit", err)
	}

	// An existing key still has the second ask of its two.
	existing := baseBinding()
	existing.Profile = "p0"
	existing.Body = []byte("second")
	if _, _, err := r.Insert(NewAsk{Fingerprint: r.Fingerprint(existing), Profile: "p0", Render: []byte("x")}); err != nil {
		t.Fatalf("Insert for an existing key = %v, want success", err)
	}
}

// Reload and shutdown sweep first, so an entry that had already run out keeps
// its expired state and event instead of being recorded as canceled.
func TestEpochActivationAndCloseKeepExpiredEntriesExpired(t *testing.T) {
	t.Run("reload", func(t *testing.T) {
		r, clock, rec := newTestRegistry(t, nil)
		e, _ := ask(t, r, "ci", "1")
		clock.Advance(r.askTTL)
		if err := r.ActivateEpoch(r.ReserveEpoch()); err != nil {
			t.Fatal(err)
		}
		if got, _ := r.Get(e.ID); got.State != StateExpired {
			t.Fatalf("expired entry state after a reload = %s, want expired", got.State)
		}
		if rec.count(EventExpired) != 1 || rec.count(EventCancelled) != 0 {
			t.Fatalf("events = %v, want one expired and no canceled", rec.types())
		}
	})

	t.Run("shutdown", func(t *testing.T) {
		r, clock, rec := newTestRegistry(t, nil)
		e, _ := ask(t, r, "ci", "1")
		clock.Advance(r.askTTL)
		r.Close()
		if got, _ := r.Get(e.ID); got.State != StateExpired {
			t.Fatalf("expired entry state after shutdown = %s, want expired", got.State)
		}
		if rec.count(EventExpired) != 1 || rec.count(EventCancelled) != 0 {
			t.Fatalf("events = %v, want one expired and no canceled", rec.types())
		}
	})
}

// Precommit runs with the lock released, so a slow audit sink does not stall
// the registry, and a decision it raced with does not get approved anyway.
func TestDecidePrecommitRunsOutsideTheLockAndRechecks(t *testing.T) {
	t.Run("registry stays usable while precommit blocks", func(t *testing.T) {
		r, _, _ := newTestRegistry(t, nil)
		e, _ := ask(t, r, "ci", "1")
		var during Stats
		var secondErr error
		_, err := r.Decide(e.ID, Decision{
			Approve: true, Seen: e.RenderSHA256,
			Precommit: func(Entry) error {
				during = r.Stats()
				_, secondErr = r.Decide(e.ID, Decision{Approve: false})
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if during.PendingTotal != 1 {
			t.Fatalf("Stats during precommit = %+v, want the ask still pending", during)
		}
		wantErr(t, secondErr, ErrNotPending)
		if got, _ := r.Get(e.ID); got.State != StateApproved {
			t.Fatalf("state = %s, want approved", got.State)
		}
	})

	t.Run("a reload during precommit cancels the approval", func(t *testing.T) {
		r, _, rec := newTestRegistry(t, nil)
		e, fp := ask(t, r, "ci", "1")
		_, err := r.Decide(e.ID, Decision{
			Approve: true, Seen: e.RenderSHA256,
			Precommit: func(Entry) error { return r.ActivateEpoch(r.ReserveEpoch()) },
		})
		wantErr(t, err, ErrCancelled)
		if got, _ := r.Get(e.ID); got.State != StateCancelled {
			t.Fatalf("state = %s, want canceled", got.State)
		}
		if _, err := r.Consume(fp, outDigest("1")); err == nil {
			t.Fatal("a canceled ask was consumable")
		}
		if rec.count(EventApproved) != 0 {
			t.Fatalf("events = %v, want no approved event", rec.types())
		}
	})

	t.Run("expiry during precommit", func(t *testing.T) {
		r, clock, _ := newTestRegistry(t, nil)
		e, _ := ask(t, r, "ci", "1")
		_, err := r.Decide(e.ID, Decision{
			Approve: true, Seen: e.RenderSHA256,
			Precommit: func(Entry) error { clock.Advance(r.askTTL); return nil },
		})
		wantErr(t, err, ErrExpired)
		if got, _ := r.Get(e.ID); got.State != StateExpired {
			t.Fatalf("state = %s, want expired", got.State)
		}
	})

	t.Run("failure clears the in-flight mark", func(t *testing.T) {
		r, _, _ := newTestRegistry(t, nil)
		e, _ := ask(t, r, "ci", "1")
		_, err := r.Decide(e.ID, Decision{Approve: true, Seen: e.RenderSHA256, Precommit: func(Entry) error { return errors.New("down") }})
		if err == nil {
			t.Fatal("Decide succeeded with a failing precommit")
		}
		approve(t, r, e)
	})
}

func TestDeduplicateCountsARepeatOfAPendingAsk(t *testing.T) {
	r, _, rec := newTestRegistry(t, nil)
	b := baseBinding()
	b.Epoch = r.Epoch()
	if _, ok := r.Deduplicate(r.Fingerprint(b)); ok {
		t.Fatal("Deduplicate found an ask that was never inserted")
	}
	e, fp := ask(t, r, "ci", `{"Image":"alpine"}`)
	got, ok := r.Deduplicate(fp)
	if !ok || got.ID != e.ID || got.State != StatePending {
		t.Fatalf("Deduplicate() = %+v, %v, want the pending ask", got, ok)
	}
	if n := rec.count(EventDeduplicated); n != 1 {
		t.Fatalf("deduplicated events = %d, want 1 (%v)", n, rec.types())
	}
	if _, err := r.Decide(e.ID, Decision{Approve: false, Approver: "t"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Deduplicate(fp); ok {
		t.Fatal("Deduplicate matched an ask that is no longer pending")
	}
}
