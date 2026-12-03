package headercredential

import (
	"context"
	"crypto/sha256"
	"net/http"
	"strings"
)

// State is what the carrier layer found on a request.
type State uint8

const (
	// StateNone means no carrier header was present.
	StateNone State = iota
	// StateMalformed means a carrier was present but is not exactly one value
	// of the sgc1 shape: a repeated header, an empty value, an oversized value
	// or a wrong shape.
	StateMalformed
	// StatePresented means exactly one well-formed credential was presented.
	StatePresented
)

// Presented is the only trace of a client credential that survives the
// carrier layer: non-secret parts, so logging the whole value prints a state,
// a public id and a digest. The raw string is gone before any other code runs.
type Presented struct {
	State State
	// ID is set only when State is StatePresented, and has passed the id
	// pattern, so it is safe to log.
	ID string
	// Digest is the SHA-256 of the presented string. It is set only when State
	// is StatePresented.
	Digest [sha256.Size]byte
}

type contextKey struct{}

// WithPresented returns ctx carrying p.
func WithPresented(ctx context.Context, p Presented) context.Context {
	return context.WithValue(ctx, contextKey{}, p)
}

// FromContext returns what the carrier layer recorded for the request, or the
// zero Presented (StateNone) when the layer did not run.
func FromContext(ctx context.Context) Presented {
	p, _ := ctx.Value(contextKey{}).(Presented)
	return p
}

// Extract removes every X-Sockguard-Credential header from h, whatever its
// letter case, and classifies what it held. Deletion is unconditional: the
// header is never left behind for a later layer, logger or upstream client to
// copy.
func Extract(h http.Header) Presented {
	var (
		values []string
		keys   []string
	)
	for k, vs := range h {
		if strings.EqualFold(k, HeaderName) {
			keys = append(keys, k)
			values = append(values, vs...)
		}
	}
	if len(keys) == 0 {
		return Presented{}
	}
	for _, k := range keys {
		delete(h, k)
	}
	// Exactly one carrier with exactly one value.
	if len(values) != 1 {
		return Presented{State: StateMalformed}
	}
	cred, err := Parse(values[0])
	if err != nil {
		return Presented{State: StateMalformed}
	}
	return Presented{State: StatePresented, ID: cred.ID, Digest: Digest(values[0])}
}

// StripTrailer removes every X-Sockguard-Credential key from a request trailer
// map, whatever its letter case. net/http fills the trailer map when the body
// reaches EOF, which can be after the carrier layer ran, so anything that
// forwards a request upstream strips it again right before it does.
func StripTrailer(t http.Header) {
	for k := range t {
		if strings.EqualFold(k, HeaderName) {
			delete(t, k)
		}
	}
}

// Middleware is the carrier layer. It is the outermost layer of every chain
// and always runs, feature configured or not, so a stray header never reaches
// the daemon or a log sink. It deletes the carrier headers from r.Header (in
// place, so every later clone of the request is already clean) and from any
// declared trailer keys, then stores only a Presented value in the request
// context. Trailers are never read as an identity input: a late trailer is the
// client sending its secret to the daemon, not a credential.
func Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := Extract(r.Header)
			StripTrailer(r.Trailer)
			next.ServeHTTP(w, r.WithContext(WithPresented(r.Context(), p)))
		})
	}
}
