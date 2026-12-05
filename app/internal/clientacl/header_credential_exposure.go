package clientacl

import (
	"crypto/sha256"
	"sync"
	"time"
)

// credentialExposureInterval is the minimum gap between two exposure alerts for
// the same configured credential, after the first.
const credentialExposureInterval = time.Minute

// exposureSampler caps the "rotate it" alert per configured credential id.
//
// A plaintext exposure of a real credential is the one failure that must never
// be sampled away by unrelated junk, so the first alert for each id is always
// emitted. But the alert is also reachable by anyone still holding a credential
// that is configured, expired or not (a former tenant, say), and each one forces
// an unsampled warning, an error and an audit record. So repeats are limited to
// one per id per interval, and the next alert that does go out says how many
// were held back.
//
// Each chain has a read-only map of its configured credentials. Unchanged
// credentials share their state with the previous chain during reload.
type exposureSampler struct {
	now    func() time.Time
	states map[string]*exposureState
}

type exposureState struct {
	digest     [sha256.Size]byte
	mu         sync.Mutex
	alerted    bool
	last       time.Time
	suppressed int
}

// exposureSampler carries state through a chain rebuild. Old handlers keep
// their own map, so removing or rotating a credential cannot change how a
// request already on an old chain is counted.
func (l *CredentialFailureLimiter) exposureSampler(now func() time.Time, entries map[string]headerCredentialEntry) *exposureSampler {
	l.mu.Lock()
	defer l.mu.Unlock()
	states := make(map[string]*exposureState, len(entries))
	for id, entry := range entries {
		state := l.exposures[id]
		if state == nil || state.digest != entry.digest {
			state = &exposureState{digest: entry.digest}
		}
		states[id] = state
	}
	l.exposures = states
	return &exposureSampler{now: now, states: states}
}

// allow reports whether an exposure alert for the configured credential id
// should be emitted now, and how many alerts for it were held back since the
// last one that went out.
func (s *exposureSampler) allow(id string) (emit bool, suppressed int) {
	st, ok := s.states[id]
	if !ok {
		// Only configured ids are ever passed in. An id that is somehow not one
		// is reported rather than tracked, so the map stays bounded.
		return true, 0
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	now := s.now()
	if st.alerted && now.Sub(st.last) < credentialExposureInterval {
		st.suppressed++
		return false, 0
	}
	st.alerted = true
	st.last = now
	suppressed, st.suppressed = st.suppressed, 0
	return true, suppressed
}
