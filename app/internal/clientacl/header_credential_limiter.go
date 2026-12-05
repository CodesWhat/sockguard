package clientacl

import (
	"container/list"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
)

// The failure limiter shapes responses and log volume, not security: guessing a
// credential is prevented by its 256 bits of entropy. So these are fixed
// constants, and a valid credential is never limited.
const (
	// credentialFailureBurst is how many failures a source gets before the next
	// one is throttled.
	credentialFailureBurst = 10
	// credentialFailureRefill is how long one failure of that budget takes to come back.
	credentialFailureRefill   = 6 * time.Second
	credentialFailureCapacity = credentialFailureBurst * credentialFailureRefill
	// credentialFailureSources caps how many sources are tracked. The least
	// recently failing source is forgotten first.
	credentialFailureSources = 4096
	// credentialAuditWindow is the audit sampling window once a source is over
	// budget: one event per source and cause.
	credentialAuditWindow = time.Second

	reasonCodeCredentialThrottled = "client_credential_throttled"
	credentialThrottledMessage    = "too many failed client credential attempts"
)

// CredentialFailureLimiter throttles failed client credential attempts per
// source. It is a bucket of credentialFailureBurst failures refilled at
// one per credentialFailureRefill, held in an LRU of credentialFailureSources
// sources. It is consulted only after a credential has already been refused, so
// a valid credential is verified and admitted whatever the source's budget.
//
// It is not a lockout. Sources collapse (the userland proxy presents every
// container as the gateway address, and containers on a shared socket are often
// all uid 0), so locking a source out would let one tenant lock another out.
//
// The limiter is process state: the serve runtime owns one and hands it to every
// chain it builds, so a reload does not hand a guessing client a fresh budget.
// It is safe for concurrent use.
type CredentialFailureLimiter struct {
	mu      sync.Mutex
	now     func() time.Time
	max     int
	order   *list.List // front is most recently failing
	sources map[string]*list.Element
	// exposures belongs to the current credential configuration. In-flight
	// requests may still hold the previous chain's map.
	exposures map[string]*exposureState
}

type credentialFailureSource struct {
	key    string
	credit time.Duration
	last   time.Time
	// audited is when an audit event last went out for each cause, for sampling
	// past the budget.
	audited map[string]time.Time
}

// credentialFailureVerdict is the limiter's answer for one failure.
type credentialFailureVerdict struct {
	// throttled means the source is past its budget: answer 429, not 401.
	throttled  bool
	retryAfter time.Duration
	// emit is whether this failure should reach the audit log and the failure
	// log lines. Inside the budget every failure does; past it, one per source
	// and cause per second.
	emit bool
}

// NewCredentialFailureLimiter returns an empty limiter. now is the clock, nil
// for time.Now.
func NewCredentialFailureLimiter(now func() time.Time) *CredentialFailureLimiter {
	if now == nil {
		now = time.Now
	}
	return &CredentialFailureLimiter{
		now:     now,
		max:     credentialFailureSources,
		order:   list.New(),
		sources: make(map[string]*list.Element),
	}
}

// Len reports how many sources are currently tracked.
func (l *CredentialFailureLimiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.order.Len()
}

// fail records one refused attempt from source for the given cause.
func (l *CredentialFailureLimiter) fail(source, cause string) credentialFailureVerdict {
	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()

	var st *credentialFailureSource
	if el, ok := l.sources[source]; ok {
		l.order.MoveToFront(el)
		st = el.Value.(*credentialFailureSource)
		if elapsed := now.Sub(st.last); elapsed > 0 {
			st.credit += min(elapsed, credentialFailureCapacity-st.credit)
			st.last = now
		}
	} else {
		st = &credentialFailureSource{key: source, credit: credentialFailureCapacity, last: now}
		l.sources[source] = l.order.PushFront(st)
		if l.order.Len() > l.max {
			if tail := l.order.Back(); tail != nil {
				delete(l.sources, tail.Value.(*credentialFailureSource).key)
				l.order.Remove(tail)
			}
		}
	}

	if st.credit >= credentialFailureRefill {
		st.credit -= credentialFailureRefill
		return credentialFailureVerdict{emit: true}
	}

	verdict := credentialFailureVerdict{
		throttled:  true,
		retryAfter: credentialFailureRefill - st.credit,
	}
	last, seen := st.audited[cause]
	if !seen || now.Sub(last) >= credentialAuditWindow {
		if st.audited == nil {
			st.audited = make(map[string]time.Time, 2)
		}
		st.audited[cause] = now
		verdict.emit = true
	}
	return verdict
}

// credentialSource names who a failed attempt is charged to. The listener's
// network decides what can be trusted, before any address is parsed:
//
//   - On a unix socket the peer uid is the source when the kernel gave one, and
//     the listener alone otherwise. RemoteAddr is never read there, so a client
//     cannot pick its own bucket by what the address says.
//   - Anywhere else a peer uid still wins, then the remote address (an IPv6
//     address is cut to its /64, so one host cannot spread across a prefix it
//     owns), and the listener alone when neither is readable.
func credentialSource(r *http.Request) string {
	listener := ""
	unix := false
	if identity, ok := inbound.FromContext(r.Context()); ok {
		listener = identity.Name
		unix = identity.Network == inbound.NetworkUnix
	}
	if creds, ok := unixPeerCredentialsFromContext(r.Context()); ok {
		return fmt.Sprintf("%s|uid:%d", listener, creds.UID)
	}
	if unix {
		return listener + "|"
	}
	if addr, ok := remoteIP(r.RemoteAddr); ok {
		if addr.Is6() {
			addr = netip.PrefixFrom(addr, 64).Masked().Addr()
		}
		return listener + "|ip:" + addr.String()
	}
	return listener + "|"
}

// retryAfterSeconds renders d as the whole seconds a Retry-After header carries,
// never less than one.
func retryAfterSeconds(d time.Duration) string {
	if d <= 0 {
		return "1"
	}
	return strconv.FormatInt(int64((d-1)/time.Second)+1, 10)
}
