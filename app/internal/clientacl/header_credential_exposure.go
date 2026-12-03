package clientacl

import (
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
// It is bounded by the configured credentials: the map is built once from the
// config and only ever updated in place, so it cannot grow with attacker input.
type exposureSampler struct {
	now    func() time.Time
	mu     sync.Mutex
	states map[string]*exposureState
}

type exposureState struct {
	alerted    bool
	last       time.Time
	suppressed int
}

func newExposureSampler(now func() time.Time, ids []string) *exposureSampler {
	s := &exposureSampler{now: now, states: make(map[string]*exposureState, len(ids))}
	for _, id := range ids {
		s.states[id] = &exposureState{}
	}
	return s
}

// allow reports whether an exposure alert for the configured credential id
// should be emitted now, and how many alerts for it were held back since the
// last one that went out.
func (s *exposureSampler) allow(id string) (emit bool, suppressed int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.states[id]
	if !ok {
		// Only configured ids are ever passed in. An id that is somehow not one
		// is reported rather than tracked, so the map stays bounded.
		return true, 0
	}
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
