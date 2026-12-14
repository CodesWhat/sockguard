package filter

import (
	"bytes"
	"container/list"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// reasonCodeExecSessionNotAdmitted is the stable reason code for an exec
	// start or resize that names a session this proxy did not admit for the
	// calling client profile. It is the same code for an unknown ID and for an
	// ID admitted under another profile, so the refusal never confirms that an
	// ID exists.
	reasonCodeExecSessionNotAdmitted = "exec_session_not_admitted"

	execSessionNotAdmittedReason = "exec denied: exec session was not admitted by this proxy for this client profile"

	// DefaultExecSessionTTL is how long an admitted exec session stays in the
	// registry without being used by its admitting profile.
	DefaultExecSessionTTL = time.Hour
	// DefaultExecSessionMaxEntries bounds the registry when no limit is given.
	DefaultExecSessionMaxEntries = 4096

	// maxExecCreateResponseBytes bounds how much of an exec-create response
	// the recorder reads. The real body is {"Id":"<64 hex>"}.
	maxExecCreateResponseBytes = 4 << 10
	// maxExecSessionIDLen bounds a recorded ID. Docker and Podman use 64 hex
	// characters.
	maxExecSessionIDLen = 128
)

// ExecSessionRegistryOptions configures NewExecSessionRegistry.
type ExecSessionRegistryOptions struct {
	// TTL is how long an entry lives without a successful use. Each admitted
	// start or resize renews it. Zero or negative selects DefaultExecSessionTTL.
	TTL time.Duration
	// MaxEntries bounds the registry. When it is full the least recently used
	// entry is evicted to make room. Zero or negative selects
	// DefaultExecSessionMaxEntries.
	MaxEntries int
	// ResolveProfile names the client profile of a request, the same function
	// the filter middleware uses to select a policy. Nil means every request
	// is the one unnamed default profile.
	ResolveProfile func(*http.Request) (string, bool)
	// Now overrides the clock for tests. Nil means time.Now.
	Now func() time.Time
}

// ExecSessionRegistry remembers the exec sessions this proxy admitted and the
// client profile each was admitted under. Docker's GET /exec/{id}/json omits
// the session's Env and WorkingDir, so an exec start cannot be re-checked
// against what the create carried. With the registry enabled, start and resize
// only proceed for a session that this process saw created through the filter
// by the same profile, which is what makes the create-time Env check binding.
//
// The registry is in memory and per process: a restart empties it, and a
// session created through another sockguard instance, or straight against the
// daemon, is unknown here and is refused. That is the documented tradeoff of
// the opt-in.
//
// It is bounded by MaxEntries and a sliding TTL, and safe for concurrent use.
// A nil *ExecSessionRegistry is valid and means the feature is off.
type ExecSessionRegistry struct {
	ttl            time.Duration
	max            int
	now            func() time.Time
	resolveProfile func(*http.Request) (string, bool)

	mu      sync.Mutex
	entries map[string]*list.Element
	// order runs from least to most recently used, so expiry order matches
	// list order and pruning only ever looks at the front.
	order *list.List
}

type execSessionEntry struct {
	id      string
	profile string
	expires time.Time
}

// NewExecSessionRegistry builds an empty registry.
func NewExecSessionRegistry(opts ExecSessionRegistryOptions) *ExecSessionRegistry {
	r := &ExecSessionRegistry{
		ttl:            opts.TTL,
		max:            opts.MaxEntries,
		now:            opts.Now,
		resolveProfile: opts.ResolveProfile,
		entries:        make(map[string]*list.Element),
		order:          list.New(),
	}
	if r.ttl <= 0 {
		r.ttl = DefaultExecSessionTTL
	}
	if r.max <= 0 {
		r.max = DefaultExecSessionMaxEntries
	}
	if r.now == nil {
		r.now = time.Now
	}
	return r
}

// Len reports how many live sessions are tracked.
func (r *ExecSessionRegistry) Len() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(r.now())
	return r.order.Len()
}

// Admit records id as created by profile, evicting expired entries first and
// then the least recently used one when the registry is full.
func (r *ExecSessionRegistry) Admit(id, profile string) {
	if r == nil || !validExecSessionID(id) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.pruneLocked(now)
	if elem, ok := r.entries[id]; ok {
		entry := elem.Value.(*execSessionEntry)
		entry.profile = profile
		entry.expires = now.Add(r.ttl)
		r.order.MoveToBack(elem)
		return
	}
	for r.order.Len() >= r.max {
		r.removeLocked(r.order.Front())
	}
	r.entries[id] = r.order.PushBack(&execSessionEntry{id: id, profile: profile, expires: now.Add(r.ttl)})
}

// Authorize reports whether id was admitted under profile and has not expired.
// A successful check renews the entry's TTL; a failed one changes nothing.
func (r *ExecSessionRegistry) Authorize(id, profile string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.pruneLocked(now)
	elem, ok := r.entries[id]
	if !ok {
		return false
	}
	entry := elem.Value.(*execSessionEntry)
	if entry.profile != profile {
		return false
	}
	entry.expires = now.Add(r.ttl)
	r.order.MoveToBack(elem)
	return true
}

func (r *ExecSessionRegistry) pruneLocked(now time.Time) {
	for elem := r.order.Front(); elem != nil; elem = r.order.Front() {
		if now.Before(elem.Value.(*execSessionEntry).expires) {
			return
		}
		r.removeLocked(elem)
	}
}

func (r *ExecSessionRegistry) removeLocked(elem *list.Element) {
	delete(r.entries, r.order.Remove(elem).(*execSessionEntry).id)
}

func (r *ExecSessionRegistry) profileOf(req *http.Request) string {
	if r == nil || r.resolveProfile == nil || req == nil {
		return ""
	}
	name, _ := r.resolveProfile(req)
	return name
}

// ModifyResponse records the session ID of a successful exec create. It is
// meant to run in the reverse proxy's response hook, before the response
// reaches the client, so an ID the client can use is always already recorded.
// It never fails the response: a body it cannot read or parse records nothing,
// and the client's later start is then refused.
func (r *ExecSessionRegistry) ModifyResponse(resp *http.Response) error {
	if r == nil || resp == nil || resp.Request == nil || resp.Body == nil || resp.Request.URL == nil {
		return nil
	}
	if resp.Request.Method != http.MethodPost || resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil
	}
	normPath := NormalizePath(resp.Request.URL.Path)
	if !isExecCreatePath(normPath) && !isLibpodExecCreatePath(normPath) {
		return nil
	}

	head, err := io.ReadAll(io.LimitReader(resp.Body, maxExecCreateResponseBytes+1))
	// Put back every byte read, plus the rest of the stream, so the client
	// gets the response unchanged whatever happens below.
	resp.Body = &execSessionRestoredBody{Reader: io.MultiReader(bytes.NewReader(head), resp.Body), closer: resp.Body}
	if err != nil || len(head) > maxExecCreateResponseBytes {
		return nil
	}
	var created struct {
		ID string `json:"Id"`
	}
	if json.Unmarshal(head, &created) != nil {
		return nil
	}
	r.Admit(created.ID, r.profileOf(resp.Request))
	return nil
}

type execSessionRestoredBody struct {
	io.Reader
	closer io.Closer
}

func (b *execSessionRestoredBody) Close() error { return b.closer.Close() }

func validExecSessionID(id string) bool {
	if id == "" || len(id) > maxExecSessionIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_', c == '-', c == '.':
		default:
			return false
		}
	}
	return true
}

// sessionDenyError refuses an exec start or resize for a session the registry
// does not hold under the request's profile. It returns nil when the registry
// is off, so the default behavior is unchanged.
func (p execPolicy) sessionDenyError(r *http.Request, normalizedPath string) error {
	if p.sessions == nil {
		return nil
	}
	// A path the caller routed here but that carries no ID fails closed.
	if id, ok := execSessionIdentifier(normalizedPath); ok && p.sessions.Authorize(id, p.sessions.profileOf(r)) {
		return nil
	}
	return newRequestRejectionErrorWithCode(http.StatusForbidden, reasonCodeExecSessionNotAdmitted, execSessionNotAdmittedReason)
}

// execSessionIdentifier extracts the exec ID from a normalized exec start or
// resize path in either the Docker-compat or the libpod family.
func execSessionIdentifier(normalizedPath string) (string, bool) {
	for _, action := range []string{"start", "resize"} {
		if id, ok := execActionIdentifier(normalizedPath, action); ok {
			return id, true
		}
	}
	return "", false
}

// execActionIdentifier extracts the ID from /exec/{id:.*}/{action} or
// /libpod/exec/{id}/{action}. moby registers the Docker exec ID greedy, so a
// nested /exec/a/b/start names the exec "a/b"; Podman's libpod {id} is one
// segment.
func execActionIdentifier(normalizedPath, action string) (string, bool) {
	if rest, ok := strings.CutPrefix(normalizedPath, libpodPathPrefix+"exec/"); ok {
		id, tail, cut := strings.Cut(rest, "/")
		if !cut || id == "" || tail != action {
			return "", false
		}
		return id, true
	}
	rest, ok := strings.CutPrefix(normalizedPath, "/exec/")
	if !ok {
		return "", false
	}
	id, ok := strings.CutSuffix(rest, "/"+action)
	if !ok || id == "" {
		return "", false
	}
	return id, true
}

func isExecResizePath(normalizedPath string) bool {
	_, ok := execActionIdentifier(normalizedPath, "resize")
	return ok
}
