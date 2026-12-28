package credentialstream

import (
	"crypto/sha256"
	"sync"
	"time"
)

// Credential identifies one configured credential. A new digest under the same
// id, or a move to another profile, makes it a different credential.
type Credential struct {
	ID      string
	Digest  [sha256.Size]byte
	Profile string
}

// Lifetime is how long a configured credential is good for. Expires is set only
// when HasExpiry is.
type Lifetime struct {
	Expires   time.Time
	HasExpiry bool
}

// State is the live state of one credential. Open streams watch it.
type State struct {
	mu       sync.Mutex
	lifetime Lifetime
	removed  bool
	// changed is closed and replaced on every change.
	changed chan struct{}
}

func newState(l Lifetime) *State {
	return &State{lifetime: l, changed: make(chan struct{})}
}

// snapshot returns the state together with the channel that is closed at the
// next change, so a watcher can't miss one.
func (s *State) snapshot() (Lifetime, bool, <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lifetime, s.removed, s.changed
}

// set records a change and wakes the watchers. Removal is final.
func (s *State) set(l Lifetime, removed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l.HasExpiry == s.lifetime.HasExpiry && l.Expires.Equal(s.lifetime.Expires) && removed == s.removed {
		return
	}
	s.lifetime, s.removed = l, removed
	close(s.changed)
	s.changed = make(chan struct{})
}

// remove marks the State removed, keeping its lifetime.
func (s *State) remove() {
	lifetime, _, _ := s.snapshot()
	s.set(lifetime, true)
}

// Store holds the State of each credential that can open a stream. It lives as
// long as the process, across reloads.
type Store struct {
	// Now is the wall clock. Nil means time.Now. Set it before the first use.
	Now func() time.Time

	mu     sync.Mutex
	states map[Credential]*State
}

// NewStore returns an empty Store.
func NewStore() *Store {
	return &Store{states: make(map[Credential]*State)}
}

// State returns c's State, making one with lifetime l if there is none. An
// existing State is left as it is: the config asking may still be rejected.
// One whose expiry has passed is replaced, so that renewing the credential
// can't keep open a stream whose watcher hasn't noticed yet. The replaced
// State is marked removed: Apply no longer reaches it, and a wall clock that
// steps back would otherwise leave its streams open.
func (s *Store) State(c Credential, l Lifetime) *State {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, ok := s.states[c]
	if ok {
		if !s.expired(state) {
			return state
		}
		state.remove()
	}
	state = newState(l)
	s.states[c] = state
	return state
}

// expired reports whether state's expiry has passed.
func (s *Store) expired(state *State) bool {
	lifetime, _, _ := state.snapshot()
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	return lifetime.HasExpiry && lifetime.Expires.Sub(now().Round(0)) <= 0
}

// Apply makes the committed config's credentials current. A State whose
// credential is not in configured is marked removed and dropped, so adding the
// credential back makes a new one. The others take their configured lifetime.
// A nil Store does nothing.
func (s *Store) Apply(configured map[Credential]Lifetime) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for c, state := range s.states {
		if l, ok := configured[c]; ok {
			state.set(l, false)
			continue
		}
		state.remove()
		delete(s.states, c)
	}
}

// Len is the number of credentials the Store holds.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.states)
}
