package filter

import (
	"context"
	"sync"
)

// Bound the number of distinct IDs held or queued at once. An entry lasts
// only as long as a request holds or waits for that ID.
const maxContainerUpdateLockIDs = 4096

// Shared by the compatibility and native routes and by guard instances
// handling requests during a policy reload.
var containerUpdateLocks containerUpdateLockSet

type containerUpdateLockSet struct {
	mu      sync.Mutex
	entries map[string]*containerUpdateLock
}

type containerUpdateLock struct {
	held  chan struct{}
	users int
}

func (l *containerUpdateLockSet) acquire(ctx context.Context, id string) (release func(), ok bool) {
	if ctx.Err() != nil {
		return nil, false
	}
	l.mu.Lock()
	entry := l.entries[id]
	if entry == nil {
		if len(l.entries) >= maxContainerUpdateLockIDs {
			l.mu.Unlock()
			return nil, false
		}
		entry = &containerUpdateLock{held: make(chan struct{}, 1)}
		if l.entries == nil {
			l.entries = make(map[string]*containerUpdateLock)
		}
		l.entries[id] = entry
	}
	entry.users++
	l.mu.Unlock()

	select {
	case entry.held <- struct{}{}:
		release = func() {
			<-entry.held
			l.leave(id, entry)
		}
		// Cancellation may have raced with the previous holder's release.
		if ctx.Err() != nil {
			release()
			return nil, false
		}
		return release, true
	case <-ctx.Done():
		l.leave(id, entry)
		return nil, false
	}
}

func (l *containerUpdateLockSet) leave(id string, entry *containerUpdateLock) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry.users--
	if entry.users == 0 {
		delete(l.entries, id)
	}
}

func hasUpdateCeilings(options ContainerUpdateOptions) bool {
	return options.MaxMemoryBytes > 0 || options.MaxMemorySwapBytes > 0 ||
		options.MaxNanoCPUs > 0 || options.MaxPids > 0
}

func (opts ResourceLimitGuardOptions) serializesContainerUpdates() bool {
	update := opts.ContainerUpdate
	if update.AllowResourceUpdates && hasUpdateCeilings(update) {
		return true
	}
	for _, profile := range opts.Profiles {
		update = profile.ContainerUpdate
		if update.AllowResourceUpdates && hasUpdateCeilings(update) {
			return true
		}
	}
	return false
}
