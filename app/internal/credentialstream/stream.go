// Package credentialstream ends a request's open stream when the header
// credential that admitted it expires or is removed by a reload. clientacl
// attaches a Stream to the request context; the proxy and buildkitproxy read
// it. It is a leaf package so all three can import it.
package credentialstream

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// The client-visible rejection of a header credential. The status, headers and
// body are the same for every cause, so clientacl writes its credential denials
// with Reject too.
const (
	RejectedMessage = "client credential rejected"
	challenge       = `Sockguard-Credential realm="sockguard"` // #nosec G101 -- public WWW-Authenticate challenge.
)

// The reason codes for a credential that stopped being good.
const (
	ReasonCodeExpired = "client_credential_expired"
	ReasonCodeRemoved = "client_credential_removed"
)

// Cause is why a credential ends its streams. It is also the metric's reason
// label. The empty Cause means it doesn't.
type Cause string

// The causes.
const (
	CauseExpired Cause = "expired"
	CauseRemoved Cause = "removed"
)

func (c Cause) reasonCode() string {
	if c == CauseRemoved {
		return ReasonCodeRemoved
	}
	return ReasonCodeExpired
}

// recheckInterval bounds one wait. A timer runs on monotonic time, which stands
// still while the host is suspended and ignores a clock step, so the wall clock
// is read again at least this often.
const recheckInterval = time.Minute

// Stream ties one request to the credential that admitted it.
type Stream struct {
	// State is the credential's live state.
	State        *State
	Profile      string
	CredentialID string
	// Logger receives one info line for each stream that is ended.
	Logger *slog.Logger
	// OnStreamEnd is called for each stream that is ended.
	OnStreamEnd func(profile, credentialID string, cause Cause)
	// Now is the wall clock. Nil means time.Now.
	Now func() time.Time
	// NewTimer returns a channel that fires after d and a func that releases
	// the timer. Nil means time.NewTimer.
	NewTimer func(d time.Duration) (<-chan time.Time, func())
}

type contextKey struct{}

// WithContext returns a context carrying s. It sets no deadline: a request that
// changes something runs to completion.
func WithContext(ctx context.Context, s *Stream) context.Context {
	return context.WithValue(ctx, contextKey{}, s)
}

// FromContext returns the Stream on ctx, or nil when nothing ends the request's
// stream.
func FromContext(ctx context.Context) *Stream {
	s, _ := ctx.Value(contextKey{}).(*Stream)
	return s
}

// check reads the credential's state. A non-empty Cause says it is no longer
// good. Otherwise changed is closed at the next change, and remaining is the
// time to the expiry when expires is true. A credential that is both past its
// expiry and removed reports expired.
func (s *Stream) check() (cause Cause, changed <-chan struct{}, remaining time.Duration, expires bool) {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	for {
		var lifetime Lifetime
		var removed bool
		lifetime, removed, changed = s.State.snapshot()
		if lifetime.HasExpiry {
			// Round(0) drops the monotonic reading, so this compares wall clocks.
			remaining = lifetime.Expires.Sub(now().Round(0))
		}
		if !lifetime.HasExpiry || remaining > 0 {
			if removed {
				return CauseRemoved, changed, 0, false
			}
			return "", changed, remaining, lifetime.HasExpiry
		}
		// Removal is final, so nothing can move the expiry any more.
		if removed {
			return CauseExpired, changed, 0, true
		}
		// A reload may have moved the expiry since the snapshot.
		select {
		case <-changed:
		default:
			return CauseExpired, changed, 0, true
		}
	}
}

// Cause reports why the credential is no longer good, or "" while it is.
func (s *Stream) Cause() Cause {
	cause, _, _, _ := s.check()
	return cause
}

func (s *Stream) timer(d time.Duration) (<-chan time.Time, func()) {
	if s.NewTimer != nil {
		return s.NewTimer(d)
	}
	t := time.NewTimer(d)
	return t.C, func() { t.Stop() }
}

// Watch calls end once the credential expires or is removed, at once if it
// already has. The returned stop ends the watch. When stop returns, the
// watching goroutine and its timer are gone and end is not running. end must
// not call stop.
func (s *Stream) Watch(end func(Cause)) (stop func()) {
	if cause := s.Cause(); cause != "" {
		end(cause)
		return func() {}
	}
	done := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		for {
			cause, changed, remaining, expires := s.check()
			if cause != "" {
				end(cause)
				return
			}
			var fired <-chan time.Time
			release := func() {}
			if expires {
				fired, release = s.timer(min(remaining, recheckInterval))
			}
			select {
			case <-done:
				release()
				return
			case <-changed:
			case <-fired:
			}
			release()
		}
	}()
	return sync.OnceFunc(func() {
		close(done)
		<-exited
	})
}

// Reject writes the uniform header credential rejection. Connection: close
// makes a retry pay for a new connection.
func Reject(w http.ResponseWriter) {
	h := w.Header()
	h.Set("WWW-Authenticate", challenge)
	h.Set("Connection", "close")
	_ = httpjson.Write(w, http.StatusUnauthorized, httpjson.ErrorResponse{Message: RejectedMessage})
}

// deny rejects a request whose credential stopped being good before it was
// answered. A warn or audit mode verdict already recorded on the request, which
// was forwarded under it, stays on its audit event.
func deny(w http.ResponseWriter, r *http.Request, cause Cause) {
	if meta := logging.MetaForRequest(w, r); meta == nil || meta.Decision != logging.DecisionWouldDeny {
		logging.SetDeniedWithCode(w, r, cause.reasonCode(), RejectedMessage, apipath.NormalizePath)
	}
	Reject(w)
}

// annotate puts the reason a stream was cut on the request's audit event. A
// warn or audit mode verdict already recorded there keeps its own code.
func annotate(w http.ResponseWriter, r *http.Request, cause Cause) {
	if meta := logging.MetaForRequest(w, r); meta != nil && meta.Decision != logging.DecisionWouldDeny {
		meta.ReasonCode = cause.reasonCode()
		meta.Reason = "client credential " + string(cause) + " while the stream was open"
	}
}

// report logs and counts one ended stream. It runs on the request's own
// goroutine, because the request metadata belongs to it.
func (s *Stream) report(w http.ResponseWriter, r *http.Request, cause Cause) {
	path := r.URL.Path
	if meta := logging.MetaForRequest(w, r); meta != nil && meta.NormPath != "" {
		path = meta.NormPath
	}
	if s.Logger != nil {
		s.Logger.LogAttrs(r.Context(), slog.LevelInfo, "client credential "+string(cause)+"; stream ended",
			slog.String("reason_code", cause.reasonCode()),
			slog.String("credential_id", s.CredentialID),
			slog.String("profile", logging.SafeString(s.Profile)),
			slog.String("path", logging.SafeString(path)),
		)
	}
	if s.OnStreamEnd != nil {
		s.OnStreamEnd(s.Profile, s.CredentialID, cause)
	}
}
