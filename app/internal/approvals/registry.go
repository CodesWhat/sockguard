// Package approvals holds the registry behind operator approval of held
// requests: asks, their states, the caps that keep a flood of them bounded,
// and the keyed fingerprint a retried request is matched on. It speaks no
// HTTP. The filter creates and consumes entries, the admin listener decides
// them, and both reach the same Registry by reference.
//
// Every entry moves through one lifecycle:
//
//	pending -> approved -> consumed
//	pending -> denied
//	pending | approved -> expired | canceled
//
// consumed, expired and canceled are terminal. A denied entry is remembered
// until its time runs out so a repeat of a denied request never reaches the
// operator again, and is then forgotten.
package approvals

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"
)

const (
	// DefaultMaxPendingTotal is the fixed cap on pending asks in total.
	DefaultMaxPendingTotal = 256
	// DefaultMaxEntries is the fixed cap on entries, pending plus decided,
	// until they expire.
	DefaultMaxEntries = 512
	// MaxNoteBytes bounds an operator's note.
	MaxNoteBytes = 256

	// maxBudgetKeys caps how many profiles carry an hourly counter. A new key
	// past it is refused and existing keys keep their budget.
	maxBudgetKeys = 1024

	budgetWindow   = time.Hour
	tombstoneCap   = 64
	maxApproverLen = 512
	minKeyBytes    = 32
	idBytes        = 16
	idAttempts     = 8
	defaultJanitor = time.Second
)

// State is where an entry is in its lifecycle.
type State string

// Entry states.
const (
	StatePending   State = "pending"
	StateApproved  State = "approved"
	StateDenied    State = "denied"
	StateConsumed  State = "consumed"
	StateExpired   State = "expired"
	StateCancelled State = "canceled"
)

// Terminal reports whether no further transition is possible.
func (s State) Terminal() bool {
	return s == StateConsumed || s == StateExpired || s == StateCancelled
}

// Clock supplies the time the registry measures expiry against. The real one
// returns time.Now(), whose monotonic reading makes a wall-clock step
// irrelevant. Tests inject a fake.
type Clock interface {
	Now() time.Time
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// EventType names a lifecycle step or a refusal.
type EventType string

// Event types.
const (
	EventRequested    EventType = "requested"
	EventDeduplicated EventType = "deduplicated"
	EventApproved     EventType = "approved"
	EventDenied       EventType = "denied"
	EventExpired      EventType = "expired"
	EventCancelled    EventType = "canceled"
	EventConsumed     EventType = "consumed"
	// EventStale is a consume whose forwarded bytes no longer matched the
	// approval. The entry is canceled.
	EventStale       EventType = "stale"
	EventQueueFull   EventType = "queue_full"
	EventRateLimited EventType = "rate_limited"
)

// Event is one lifecycle step, delivered to Config.Observer after the
// registry lock is released. Seq is assigned under the lock, so a consumer
// can restore the order if two goroutines deliver out of order. Entry is the
// zero value for EventQueueFull and EventRateLimited, which create none.
type Event struct {
	Seq     uint64
	Type    EventType
	Profile string
	Time    time.Time
	Entry   Entry
}

// Entry is a snapshot of one ask. Render is shared with the registry and must
// be treated as read-only.
type Entry struct {
	ID      string
	Epoch   uint64
	Profile string
	State   State
	// Fingerprint is the keyed request fingerprint, kept for audit.
	Fingerprint Digest
	// Render is the stored rendering and RenderSHA256 its SHA-256 in hex.
	// An approval must name this digest.
	Render       []byte
	RenderSHA256 string
	Created      time.Time
	// Expires is when the entry runs out: ask_ttl after Created while
	// pending, grant_ttl after approval, ask_ttl after a denial.
	Expires time.Time
	// Decided is the zero time until an operator decides.
	Decided  time.Time
	Approver string
	Note     string
	// Info is the envelope of the request, kept for the audit record and the
	// operator's list view. It never holds a leaf value.
	Info Info
}

// Info is the part of an ask that the audit record names: who asked for what,
// and which risk flags the rendering raised. It carries no body content. Flags
// is shared with the registry and must be treated as read-only.
type Info struct {
	Listener  string
	Principal string
	RequestID string
	Method    string
	Path      string
	// Rule is the 1-based number of the rule that asked.
	Rule int
	// OverLimit marks a request the profile's limits refused and the rule's
	// over_limit block passed.
	OverLimit bool
	// PolicyVersion is the policy generation of the chain that made the ask.
	// The audit record names it, so a decision that lands after a reload still
	// reports the policy the operator was shown, not the one now active.
	PolicyVersion int64
	Flags         []string
}

type entry struct {
	Entry
	key        fpKey
	out        Digest
	done       chan struct{}
	doneClosed bool
	waiting    bool
	// deciding marks an ask whose decision is between its checks and its
	// commit, so a second decision gets ErrNotPending at once instead of
	// writing a second audit record.
	deciding bool
}

type fpKey struct {
	epoch  uint64
	digest Digest
}

type window struct {
	start time.Time
	count int
}

// Config configures a Registry.
type Config struct {
	// AskTTL is how long an undecided ask, and a denial, is remembered.
	AskTTL time.Duration
	// GrantTTL is how long an approval can be claimed.
	GrantTTL time.Duration
	// MaxPendingPerProfile caps pending asks per profile.
	MaxPendingPerProfile int
	// MaxNewPerHour caps new asks per profile in a fixed one-hour window.
	MaxNewPerHour int
	// MaxPendingTotal and MaxEntries default to DefaultMaxPendingTotal and
	// DefaultMaxEntries.
	MaxPendingTotal int
	MaxEntries      int
	// Key is the HMAC key for fingerprints, at least 32 bytes. Empty means
	// generate one from Rand. It is never logged or stored.
	Key []byte
	// Rand is the entropy source for the key and for ids. Nil means
	// crypto/rand.
	Rand io.Reader
	// Clock defaults to the system clock.
	Clock Clock
	// JanitorInterval is how often the janitor expires entries. Zero means
	// one second and a negative value starts no janitor, leaving expiry to
	// the registry's own operations and to Sweep.
	JanitorInterval time.Duration
	// Observer receives every Event synchronously after the lock is released.
	// Callbacks must return promptly. They may call other registry methods,
	// but must signal the lifecycle owner if shutdown is needed. Calling
	// Close from a callback can deadlock while waiting for the janitor.
	Observer func(Event)
}

// Registry is the process-scoped store of asks. It is safe for concurrent use.
type Registry struct {
	clock    Clock
	key      []byte
	rand     io.Reader
	randMu   sync.Mutex // serializes rand, which an injected reader need not make safe
	observer func(Event)

	askTTL, grantTTL time.Duration
	maxPerProfile    int
	maxNewPerHour    int
	maxPending       int
	maxEntries       int

	mu               sync.Mutex
	entries          map[string]*entry
	byFP             map[fpKey]*entry
	terminal         map[string]Entry
	terminalOrder    []string
	pendingByProfile map[string]int
	pending          int
	windows          map[string]*window
	active, reserved uint64
	closed           bool
	seq              uint64
	waiters          int
	events           []Event

	stop chan struct{}
	wg   sync.WaitGroup
}

// New builds a Registry at policy epoch 1 and starts its janitor.
func New(cfg Config) (*Registry, error) {
	switch {
	case cfg.AskTTL <= 0:
		return nil, fmt.Errorf("approvals: AskTTL must be positive")
	case cfg.GrantTTL <= 0:
		return nil, fmt.Errorf("approvals: GrantTTL must be positive")
	case cfg.MaxPendingPerProfile < 1:
		return nil, fmt.Errorf("approvals: MaxPendingPerProfile must be at least 1")
	case cfg.MaxNewPerHour < 1:
		return nil, fmt.Errorf("approvals: MaxNewPerHour must be at least 1")
	case cfg.MaxPendingTotal < 0 || cfg.MaxEntries < 0:
		return nil, fmt.Errorf("approvals: caps must not be negative")
	case len(cfg.Key) != 0 && len(cfg.Key) < minKeyBytes:
		return nil, fmt.Errorf("approvals: Key must be at least %d bytes", minKeyBytes)
	}

	r := &Registry{
		clock:            cfg.Clock,
		rand:             cfg.Rand,
		observer:         cfg.Observer,
		askTTL:           cfg.AskTTL,
		grantTTL:         cfg.GrantTTL,
		maxPerProfile:    cfg.MaxPendingPerProfile,
		maxNewPerHour:    cfg.MaxNewPerHour,
		maxPending:       cfg.MaxPendingTotal,
		maxEntries:       cfg.MaxEntries,
		entries:          make(map[string]*entry),
		byFP:             make(map[fpKey]*entry),
		terminal:         make(map[string]Entry),
		pendingByProfile: make(map[string]int),
		windows:          make(map[string]*window),
		active:           1,
		reserved:         1,
		stop:             make(chan struct{}),
	}
	if r.clock == nil {
		r.clock = systemClock{}
	}
	if r.rand == nil {
		r.rand = rand.Reader
	}
	if r.maxPending == 0 {
		r.maxPending = DefaultMaxPendingTotal
	}
	if r.maxEntries == 0 {
		r.maxEntries = DefaultMaxEntries
	}

	if len(cfg.Key) != 0 {
		r.key = append([]byte(nil), cfg.Key...)
	} else {
		r.key = make([]byte, minKeyBytes)
		if _, err := io.ReadFull(r.rand, r.key); err != nil {
			return nil, fmt.Errorf("approvals: generate fingerprint key: %w", err)
		}
	}

	interval := cfg.JanitorInterval
	if interval == 0 {
		interval = defaultJanitor
	}
	if interval > 0 {
		r.wg.Add(1)
		go r.janitor(interval)
	}
	return r, nil
}

func (r *Registry) janitor(interval time.Duration) {
	defer r.wg.Done()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-r.stop:
			return
		case <-t.C:
			r.Sweep()
		}
	}
}

// unlock releases the lock, then hands the events collected under it to the
// observer.
func (r *Registry) unlock() {
	events := r.events
	r.events = nil
	r.mu.Unlock()
	if r.observer == nil {
		return
	}
	for _, ev := range events {
		r.observer(ev)
	}
}

func (r *Registry) emitLocked(t EventType, profile string, e *entry, now time.Time) {
	r.seq++
	ev := Event{Seq: r.seq, Type: t, Profile: profile, Time: now}
	if e != nil {
		ev.Entry = e.Entry
	}
	r.events = append(r.events, ev)
}

// NewAsk describes an ask to insert.
type NewAsk struct {
	// Fingerprint is the fingerprint of the request as received (F_in).
	Fingerprint Fingerprint
	// Out is the digest of what the filter would forward (F_out). Consume
	// must present the same value.
	Out Digest
	// Profile is the resolved client profile name.
	Profile string
	// Render is the complete rendering shown to the operator. An approval
	// must name its SHA-256.
	Render []byte
	// Info is the request envelope the audit record names.
	Info Info
}

// Disposition says what Insert did.
type Disposition int

const (
	// Created means a new pending ask was inserted.
	Created Disposition = iota + 1
	// Deduplicated means a live entry for the same fingerprint already
	// existed and is returned as is. Its State says whether it is pending,
	// approved and unused, or denied.
	Deduplicated
)

// Insert adds a pending ask, or returns the live entry that already exists
// for the fingerprint. A duplicate costs nothing against any cap. Every
// failure leaves the registry unchanged.
func (r *Registry) Insert(in NewAsk) (Entry, Disposition, error) {
	if len(in.Render) == 0 {
		return Entry{}, 0, fmt.Errorf("%w: empty rendering", ErrInvalid)
	}
	// The caller keeps its slice. What is hashed and stored is a private copy,
	// so a later write to the caller's buffer cannot change a rendering the
	// operator has approved by digest.
	render := bytes.Clone(in.Render)

	r.mu.Lock()
	defer r.unlock()
	if r.closed {
		return Entry{}, 0, ErrClosed
	}
	now := r.clock.Now()
	r.sweepLocked(now)

	switch {
	case in.Fingerprint.Epoch < r.active:
		return Entry{}, 0, ErrStaleEpoch
	case in.Fingerprint.Epoch > r.reserved:
		return Entry{}, 0, fmt.Errorf("%w: epoch %d was never reserved", ErrInvalid, in.Fingerprint.Epoch)
	}

	key := fpKey{epoch: in.Fingerprint.Epoch, digest: in.Fingerprint.Digest}
	if existing, ok := r.byFP[key]; ok {
		if existing.State == StatePending {
			r.emitLocked(EventDeduplicated, existing.Profile, existing, now)
		}
		return existing.Entry, Deduplicated, nil
	}

	if r.pendingByProfile[in.Profile] >= r.maxPerProfile {
		r.emitLocked(EventQueueFull, in.Profile, nil, now)
		return Entry{}, 0, &LimitError{Err: ErrQueueFull, Scope: ScopeProfile, RetryAfter: QueueFullRetryAfter}
	}
	if r.pending >= r.maxPending {
		r.emitLocked(EventQueueFull, in.Profile, nil, now)
		return Entry{}, 0, &LimitError{Err: ErrQueueFull, Scope: ScopeGlobal, RetryAfter: QueueFullRetryAfter}
	}

	w := r.windows[in.Profile]
	if w == nil && len(r.windows) >= maxBudgetKeys {
		r.emitLocked(EventRateLimited, in.Profile, nil, now)
		return Entry{}, 0, &LimitError{Err: ErrRateLimited, Scope: ScopeBudget, RetryAfter: QueueFullRetryAfter}
	}
	if w == nil || !now.Before(w.start.Add(budgetWindow)) {
		w = &window{start: now}
	}
	if w.count >= r.maxNewPerHour {
		r.emitLocked(EventRateLimited, in.Profile, nil, now)
		return Entry{}, 0, &LimitError{Err: ErrRateLimited, Scope: ScopeBudget, RetryAfter: w.start.Add(budgetWindow).Sub(now)}
	}

	// A full registry refuses the ask. Evicting a denial to make room would let
	// a flood of distinct asks wash out the memory of what an operator refused,
	// so a denial lives until it expires.
	if len(r.entries) >= r.maxEntries {
		r.emitLocked(EventQueueFull, in.Profile, nil, now)
		return Entry{}, 0, &LimitError{Err: ErrQueueFull, Scope: ScopeRegistry, RetryAfter: QueueFullRetryAfter}
	}

	id, err := r.newUniqueIDLocked()
	if err != nil {
		return Entry{}, 0, err
	}

	w.count++
	r.windows[in.Profile] = w

	sum := sha256.Sum256(render)
	e := &entry{
		Entry: Entry{
			ID:           id,
			Epoch:        in.Fingerprint.Epoch,
			Profile:      in.Profile,
			State:        StatePending,
			Fingerprint:  in.Fingerprint.Digest,
			Render:       render,
			RenderSHA256: hex.EncodeToString(sum[:]),
			Created:      now,
			Expires:      now.Add(r.askTTL),
			Info:         in.Info,
		},
		key:  key,
		out:  in.Out,
		done: make(chan struct{}),
	}
	r.entries[id] = e
	r.byFP[key] = e
	r.pending++
	r.pendingByProfile[in.Profile]++
	r.emitLocked(EventRequested, e.Profile, e, now)
	return e.Entry, Created, nil
}

// newUniqueIDLocked draws an id no live entry and no remembered terminal entry
// uses. The draw is under the registry lock, so the check and the insert that
// follows cannot be interleaved with another Insert's.
func (r *Registry) newUniqueIDLocked() (string, error) {
	for attempt := 0; attempt < idAttempts; attempt++ {
		id, err := r.newID()
		if err != nil {
			return "", err
		}
		if _, ok := r.entries[id]; ok {
			continue
		}
		if _, ok := r.terminal[id]; ok {
			continue
		}
		return id, nil
	}
	return "", fmt.Errorf("approvals: generate id: no unused id after %d draws", idAttempts)
}

func (r *Registry) newID() (string, error) {
	var b [idBytes]byte
	r.randMu.Lock()
	_, err := io.ReadFull(r.rand, b[:])
	r.randMu.Unlock()
	if err != nil {
		return "", fmt.Errorf("approvals: generate id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// Lookup returns the live entry for a fingerprint: pending, approved and
// unused, or denied and not yet forgotten.
func (r *Registry) Lookup(fp Fingerprint) (Entry, bool) {
	r.mu.Lock()
	defer r.unlock()
	r.sweepLocked(r.clock.Now())
	e, ok := r.byFP[fpKey{epoch: fp.Epoch, digest: fp.Digest}]
	if !ok {
		return Entry{}, false
	}
	return e.Entry, true
}

// Deduplicate answers a repeat of a live pending ask without an Insert. It
// returns the pending entry and records the repeat as deduplicated, or reports
// false when no pending ask for the fingerprint exists. A repeat costs nothing
// against any cap.
func (r *Registry) Deduplicate(fp Fingerprint) (Entry, bool) {
	r.mu.Lock()
	defer r.unlock()
	if r.closed {
		return Entry{}, false
	}
	now := r.clock.Now()
	r.sweepLocked(now)
	e, ok := r.byFP[fpKey{epoch: fp.Epoch, digest: fp.Digest}]
	if !ok || e.State != StatePending {
		return Entry{}, false
	}
	r.emitLocked(EventDeduplicated, e.Profile, e, now)
	return e.Entry, true
}

// Consume claims an approval, once. Under one lock it checks that the entry
// is approved and unexpired, that out is the digest recorded at ask time, and
// flips the entry to consumed. A mismatched out revokes the approval and
// returns ErrStale. Anything else that is not an unused approval returns
// ErrNotFound, ErrNotApproved or ErrDenied.
func (r *Registry) Consume(fp Fingerprint, out Digest) (Entry, error) {
	r.mu.Lock()
	defer r.unlock()
	if r.closed {
		return Entry{}, ErrClosed
	}
	now := r.clock.Now()
	r.sweepLocked(now)

	e, ok := r.byFP[fpKey{epoch: fp.Epoch, digest: fp.Digest}]
	if !ok {
		return Entry{}, ErrNotFound
	}
	if e.Epoch != r.active {
		return Entry{}, ErrNotApproved
	}
	switch e.State {
	case StatePending:
		return Entry{}, ErrNotApproved
	case StateDenied:
		return Entry{}, ErrDenied
	}
	if subtle.ConstantTimeCompare(e.out[:], out[:]) != 1 {
		r.retireLocked(e, StateCancelled, EventStale, now)
		return Entry{}, ErrStale
	}
	r.retireLocked(e, StateConsumed, EventConsumed, now)
	return e.Entry, nil
}

// Decision is an operator's answer to an ask.
type Decision struct {
	// Approve is true to approve and false to deny.
	Approve bool
	// Seen is the render digest the operator was shown. Required to approve
	// and compared in constant time.
	Seen string
	// Approver identifies who decided, for audit. Note is free text of at
	// most MaxNoteBytes, stored as given.
	Approver string
	Note     string
	// Precommit, when set, runs after every check passed and before the state
	// changes, with the registry lock released, so it may block on a slow audit
	// sink. An error aborts the decision and the ask stays pending, which is how
	// an approval fails closed when its audit record cannot be written. It
	// receives the proposed decision with zero Decided and Expires times and
	// must not call back into the registry. After the callback returns, Decide
	// takes the lock and verifies that the ask is still pending in an active
	// epoch before it commits the decision.
	Precommit func(Entry) error
}

// Decide approves or denies a pending ask in the active epoch. Approving
// needs the render digest the operator was shown. Refusing a decision leaves
// the entry unchanged.
func (r *Registry) Decide(id string, d Decision) (Entry, error) {
	if len(d.Note) > MaxNoteBytes {
		return Entry{}, fmt.Errorf("%w: note over %d bytes", ErrInvalid, MaxNoteBytes)
	}
	if len(d.Approver) > maxApproverLen {
		return Entry{}, fmt.Errorf("%w: approver over %d bytes", ErrInvalid, maxApproverLen)
	}

	next, target, err := r.prepareDecision(id, d)
	if err != nil {
		return Entry{}, err
	}
	if d.Precommit != nil {
		if err := d.Precommit(next); err != nil {
			r.mu.Lock()
			target.deciding = false
			r.unlock()
			return Entry{}, fmt.Errorf("approvals: decision not recorded: %w", err)
		}
	}
	return r.commitDecision(id, target, next)
}

// prepareDecision runs every check under the lock and returns the proposed
// decision. Its lifetime starts only once the decision commits.
func (r *Registry) prepareDecision(id string, d Decision) (Entry, *entry, error) {
	r.mu.Lock()
	defer r.unlock()
	if r.closed {
		return Entry{}, nil, ErrClosed
	}
	now := r.clock.Now()
	r.sweepLocked(now)

	e, ok := r.entries[id]
	if !ok {
		if t, ok := r.terminal[id]; ok {
			return Entry{}, nil, terminalError(t.State)
		}
		return Entry{}, nil, ErrNotFound
	}
	if e.State != StatePending || e.deciding || e.Epoch != r.active {
		return Entry{}, nil, ErrNotPending
	}

	next := e.Entry
	next.Approver = d.Approver
	next.Note = d.Note
	next.Expires = time.Time{}
	if d.Approve {
		if len(d.Seen) != len(e.RenderSHA256) || subtle.ConstantTimeCompare([]byte(d.Seen), []byte(e.RenderSHA256)) != 1 {
			return Entry{}, nil, ErrSeenMismatch
		}
		next.State = StateApproved
	} else {
		next.State = StateDenied
	}
	e.deciding = true
	return next, e, nil
}

// commitDecision re-checks under the lock that target is still the pending,
// live entry for id in an active epoch, then stores next. The lock was
// released while Precommit ran, so a reload, a shutdown, an expiry or another
// decision may have got there first.
func (r *Registry) commitDecision(id string, target *entry, next Entry) (Entry, error) {
	r.mu.Lock()
	defer r.unlock()
	if r.closed {
		return Entry{}, ErrClosed
	}
	now := r.clock.Now()
	r.sweepLocked(now)

	target.deciding = false
	e, ok := r.entries[id]
	if !ok || e != target {
		if t, found := r.terminal[id]; found {
			return Entry{}, terminalError(t.State)
		}
		return Entry{}, ErrNotFound
	}
	if e.State != StatePending {
		return Entry{}, ErrNotPending
	}
	if e.Epoch != r.active {
		return Entry{}, ErrCancelled
	}

	// An audit write can take a while. Start the decision's lifetime at commit.
	lifetime, event := r.askTTL, EventDenied
	if next.State == StateApproved {
		lifetime, event = r.grantTTL, EventApproved
	}
	next.Decided = now
	next.Expires = now.Add(lifetime)
	e.Entry = next
	r.leavePendingLocked(e)
	r.emitLocked(event, e.Profile, e, now)
	return e.Entry, nil
}

func terminalError(s State) error {
	switch s {
	case StateExpired:
		return ErrExpired
	case StateCancelled:
		return ErrCancelled
	default:
		return ErrNotPending
	}
}

// Get returns one entry. An entry that finished recently is still reported,
// in its terminal state, until the registry has seen 64 more finish.
func (r *Registry) Get(id string) (Entry, error) {
	r.mu.Lock()
	defer r.unlock()
	r.sweepLocked(r.clock.Now())
	if e, ok := r.entries[id]; ok {
		return e.Entry, nil
	}
	if t, ok := r.terminal[id]; ok {
		return t, nil
	}
	return Entry{}, ErrNotFound
}

// List returns the live entries in one of the given states, oldest first. No
// states means all live entries.
func (r *Registry) List(states ...State) []Entry {
	r.mu.Lock()
	defer r.unlock()
	r.sweepLocked(r.clock.Now())
	out := make([]Entry, 0, len(r.entries))
	for _, e := range r.entries {
		if len(states) > 0 && !containsState(states, e.State) {
			continue
		}
		out = append(out, e.Entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Created.Equal(out[j].Created) {
			return out[i].Created.Before(out[j].Created)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func containsState(states []State, s State) bool {
	for _, x := range states {
		if x == s {
			return true
		}
	}
	return false
}

// Wait blocks until the ask leaves pending or ctx ends, and returns the entry
// as it then stands. Only one connection may wait on an ask: a second gets
// ErrWaiterBusy at once and should answer its client without blocking. When
// ctx ends first the entry is returned still pending with ctx's error.
//
// An approval that lands after ctx's deadline is not the waiter's: the client
// has already been, or is about to be, told the request is pending. Wait
// compares the decision time with the deadline under the lock and returns such
// an entry with ErrDecidedAfterWait. The approval is untouched and a retry
// consumes it.
func (r *Registry) Wait(ctx context.Context, id string) (Entry, error) {
	r.mu.Lock()
	if r.closed {
		r.unlock()
		return Entry{}, ErrClosed
	}
	start := r.clock.Now()
	// Carry the context deadline over to the clock used to stamp decisions.
	deadline, hasDeadline := ctx.Deadline()
	if hasDeadline {
		deadline = start.Add(time.Until(deadline))
	}
	r.sweepLocked(start)
	e, ok := r.entries[id]
	if !ok {
		t, found := r.terminal[id]
		r.unlock()
		if found {
			return t, nil
		}
		return Entry{}, ErrNotFound
	}
	if e.State != StatePending {
		snap := e.Entry
		r.unlock()
		if approvalPastDeadline(snap, deadline, hasDeadline) {
			return snap, ErrDecidedAfterWait
		}
		return snap, nil
	}
	if e.waiting {
		r.unlock()
		return Entry{}, ErrWaiterBusy
	}
	e.waiting = true
	r.waiters++
	done := e.done
	r.unlock()

	var ctxErr error
	select {
	case <-done:
	case <-ctx.Done():
		ctxErr = ctx.Err()
	}

	r.mu.Lock()
	e.waiting = false
	r.waiters--
	r.sweepLocked(r.clock.Now())
	snap := e.Entry
	r.unlock()
	if approvalPastDeadline(snap, deadline, hasDeadline) {
		return snap, ErrDecidedAfterWait
	}
	if snap.State != StatePending {
		return snap, nil
	}
	return snap, ctxErr
}

func approvalPastDeadline(e Entry, deadline time.Time, hasDeadline bool) bool {
	return e.State == StateApproved && hasDeadline && e.Decided.After(deadline)
}

// ReserveEpoch returns the next policy epoch. A reload reserves one, builds
// its chain with it, swaps, then calls ActivateEpoch.
func (r *Registry) ReserveEpoch() uint64 {
	r.mu.Lock()
	defer r.unlock()
	r.reserved++
	return r.reserved
}

// Epoch returns the active policy epoch.
func (r *Registry) Epoch() uint64 {
	r.mu.Lock()
	defer r.unlock()
	return r.active
}

// ActivateEpoch makes e the active epoch. Every pending ask and every unused
// approval of an older epoch is canceled and its waiter woken, and later
// inserts from an older epoch return ErrStaleEpoch. e must be newer than the
// active epoch and reserved.
func (r *Registry) ActivateEpoch(e uint64) error {
	r.mu.Lock()
	defer r.unlock()
	if r.closed {
		return ErrClosed
	}
	if e <= r.active || e > r.reserved {
		return fmt.Errorf("%w: cannot activate epoch %d (active %d, reserved %d)", ErrInvalid, e, r.active, r.reserved)
	}
	now := r.clock.Now()
	// Entries whose time has already run out expire with their own state and
	// event instead of being canceled by the swap.
	r.sweepLocked(now)
	r.active = e
	for _, en := range r.entries {
		if en.Epoch >= e {
			continue
		}
		if en.State == StateDenied {
			r.forgetLocked(en)
			continue
		}
		r.retireLocked(en, StateCancelled, EventCancelled, now)
	}
	return nil
}

// Close cancels every pending ask and unused approval, wakes every waiter,
// refuses further work and stops the janitor. It returns once the janitor has
// exited, and is safe to call more than once.
func (r *Registry) Close() {
	r.mu.Lock()
	if r.closed {
		r.unlock()
		r.wg.Wait()
		return
	}
	r.closed = true
	now := r.clock.Now()
	r.sweepLocked(now)
	for _, en := range r.entries {
		if en.State == StateDenied {
			r.forgetLocked(en)
			continue
		}
		r.retireLocked(en, StateCancelled, EventCancelled, now)
	}
	close(r.stop)
	r.unlock()
	r.wg.Wait()
}

// Sweep expires every entry whose time has run out and returns how many it
// expired. The janitor calls it on a ticker so the expiry record is written
// on time, and every other operation does the same work first, so nothing
// depends on the janitor being alive.
func (r *Registry) Sweep() int {
	r.mu.Lock()
	defer r.unlock()
	if r.closed {
		return 0
	}
	return r.sweepLocked(r.clock.Now())
}

func (r *Registry) sweepLocked(now time.Time) int {
	expired := 0
	for _, e := range r.entries {
		if now.Before(e.Expires) {
			continue
		}
		if e.State == StateDenied {
			r.forgetLocked(e)
			continue
		}
		r.retireLocked(e, StateExpired, EventExpired, now)
		expired++
	}
	for profile, w := range r.windows {
		if !now.Before(w.start.Add(budgetWindow)) {
			delete(r.windows, profile)
		}
	}
	return expired
}

// leavePendingLocked releases the pending slot an entry held and wakes its
// waiter. It is a no-op for an entry that already left pending.
func (r *Registry) leavePendingLocked(e *entry) {
	if e.doneClosed {
		return
	}
	e.doneClosed = true
	close(e.done)
	r.pending--
	if n := r.pendingByProfile[e.Profile] - 1; n > 0 {
		r.pendingByProfile[e.Profile] = n
	} else {
		delete(r.pendingByProfile, e.Profile)
	}
}

// retireLocked moves a pending or approved entry to a terminal state, drops
// it from the live maps and remembers a snapshot so a late Decide or Get can
// still say what happened to it.
func (r *Registry) retireLocked(e *entry, state State, ev EventType, now time.Time) {
	e.State = state
	r.leavePendingLocked(e)
	r.forgetLocked(e)
	r.terminal[e.ID] = e.Entry
	r.terminalOrder = append(r.terminalOrder, e.ID)
	if len(r.terminalOrder) > tombstoneCap {
		delete(r.terminal, r.terminalOrder[0])
		r.terminalOrder = r.terminalOrder[1:]
	}
	r.emitLocked(ev, e.Profile, e, now)
}

// forgetLocked removes an entry from the live maps without a trace.
func (r *Registry) forgetLocked(e *entry) {
	r.leavePendingLocked(e)
	delete(r.entries, e.ID)
	if r.byFP[e.key] == e {
		delete(r.byFP, e.key)
	}
}

// Stats is a point-in-time count for metrics.
type Stats struct {
	// PendingByProfile counts pending asks per profile, PendingTotal their
	// sum, GrantsUnused the approvals nobody has claimed yet, Waiters the
	// connections blocked on an ask and Entries all live entries.
	PendingByProfile map[string]int
	PendingTotal     int
	GrantsUnused     int
	Waiters          int
	Entries          int
}

// Stats returns the current counts.
func (r *Registry) Stats() Stats {
	r.mu.Lock()
	defer r.unlock()
	r.sweepLocked(r.clock.Now())
	s := Stats{
		PendingByProfile: make(map[string]int, len(r.pendingByProfile)),
		PendingTotal:     r.pending,
		Waiters:          r.waiters,
		Entries:          len(r.entries),
	}
	for p, n := range r.pendingByProfile {
		s.PendingByProfile[p] = n
	}
	for _, e := range r.entries {
		if e.State == StateApproved {
			s.GrantsUnused++
		}
	}
	return s
}
