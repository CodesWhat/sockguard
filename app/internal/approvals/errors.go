package approvals

import (
	"errors"
	"time"
)

// Sentinel errors. Every refusal the registry makes is one of these, so a
// caller can map it to a reason code with errors.Is and never has to parse a
// message.
var (
	// ErrClosed is returned by Insert, Consume, Decide, Wait, and
	// ActivateEpoch once Close has run.
	ErrClosed = errors.New("approvals: registry closed")
	// ErrStaleEpoch is returned for an insert from a policy epoch older than
	// the active one: the chain that built the request was swapped out.
	ErrStaleEpoch = errors.New("approvals: policy epoch is no longer active")
	// ErrInvalid is returned for input the registry will not store.
	ErrInvalid = errors.New("approvals: invalid input")
	// ErrQueueFull is returned when a pending, per-profile or registry-size
	// cap is reached. It is always wrapped in a *LimitError that names the
	// scope.
	ErrQueueFull = errors.New("approvals: queue full")
	// ErrRateLimited is returned when a profile has used its hourly budget of
	// new asks. It is always wrapped in a *LimitError.
	ErrRateLimited = errors.New("approvals: hourly budget of new asks used")
	// ErrNotFound is returned for an unknown id or fingerprint, and for an
	// entry that has already left the registry (consumed, expired, revoked).
	ErrNotFound = errors.New("approvals: not found")
	// ErrNotPending is returned by Decide for an ask that was already decided
	// or consumed, has a decision in progress, or belongs to an epoch that
	// has yet to activate.
	ErrNotPending = errors.New("approvals: already decided")
	// ErrNotApproved is returned by Consume for an ask nobody approved yet.
	ErrNotApproved = errors.New("approvals: not approved")
	// ErrDenied is returned by Consume for an ask an operator denied.
	ErrDenied = errors.New("approvals: denied")
	// ErrExpired is returned by Decide for an ask whose time ran out.
	ErrExpired = errors.New("approvals: expired")
	// ErrCancelled is returned by Decide for an ask a reload, a shutdown or a
	// stale consume canceled.
	ErrCancelled = errors.New("approvals: canceled")
	// ErrStale is returned by Consume when what the filter would forward now
	// is not what was approved. The approval is revoked.
	ErrStale = errors.New("approvals: request changed since it was asked")
	// ErrSeenMismatch is returned by Decide when an approval names a digest
	// other than the rendering of the entry. The ask stays pending.
	ErrSeenMismatch = errors.New("approvals: approval does not match the rendering shown")
	// ErrDecidedAfterWait is returned by Wait with an approved entry whose
	// approval landed after the waiter's deadline. The approval is still
	// unused and a retry can claim it; the waiter must answer its client as if
	// nothing was decided.
	ErrDecidedAfterWait = errors.New("approvals: decided after the wait ended")
	// ErrWaiterBusy is returned by Wait when another connection is already
	// blocked on the same ask.
	ErrWaiterBusy = errors.New("approvals: another connection is already waiting on this ask")
)

// Limit scopes carried by LimitError.
const (
	// ScopeProfile is the per-profile pending cap.
	ScopeProfile = "profile"
	// ScopeGlobal is the cap on pending asks in total.
	ScopeGlobal = "global"
	// ScopeRegistry is the cap on entries, pending and decided.
	ScopeRegistry = "registry"
	// ScopeBudget is the per-profile hourly budget of new asks.
	ScopeBudget = "budget"
)

// QueueFullRetryAfter is the Retry-After the registry suggests when a queue
// cap is reached. Caps free up as asks are decided or expire, which an
// operator controls, so there is no better figure to compute.
const QueueFullRetryAfter = 30 * time.Second

// LimitError is the typed error for every cap. errors.Is matches ErrQueueFull
// or ErrRateLimited, and Scope says which bound was hit.
type LimitError struct {
	Err        error
	Scope      string
	RetryAfter time.Duration
}

func (e *LimitError) Error() string { return e.Err.Error() + " (" + e.Scope + ")" }

func (e *LimitError) Unwrap() error { return e.Err }
