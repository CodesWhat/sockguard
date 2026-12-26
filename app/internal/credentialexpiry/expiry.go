// Package credentialexpiry ends a request's open stream when the header
// credential that admitted it expires. clientacl attaches an Expiry to the
// request context; the proxy and buildkitproxy read it. It is a leaf package so
// all three can import it.
package credentialexpiry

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

// The reason code and the client-visible rejection of a header credential. The
// status, headers and body are the same for every cause, so clientacl writes
// its credential denials with Reject too.
const (
	ReasonCode      = "client_credential_expired"
	RejectedMessage = "client credential rejected"
	challenge       = `Sockguard-Credential realm="sockguard"` // #nosec G101 -- public WWW-Authenticate challenge.
)

// recheckInterval bounds one wait. A timer runs on monotonic time, which stands
// still while the host is suspended and ignores a clock step, so the wall clock
// is read again at least this often.
const recheckInterval = time.Minute

// Expiry is the expiry of the credential that admitted one request.
type Expiry struct {
	// At is the configured expiry, a wall-clock time.
	At           time.Time
	Profile      string
	CredentialID string
	// Logger receives one info line for each stream the expiry ends.
	Logger *slog.Logger
	// OnStreamEnd is called for each stream the expiry ends.
	OnStreamEnd func(profile, credentialID string)
	// Now is the wall clock. Nil means time.Now.
	Now func() time.Time
	// NewTimer returns a channel that fires after d and a func that releases
	// the timer. Nil means time.NewTimer.
	NewTimer func(d time.Duration) (<-chan time.Time, func())
}

type contextKey struct{}

// WithContext returns a context carrying e. It sets no deadline: a request that
// changes something runs to completion.
func WithContext(ctx context.Context, e *Expiry) context.Context {
	return context.WithValue(ctx, contextKey{}, e)
}

// FromContext returns the Expiry on ctx, or nil when nothing ends the request's
// stream.
func FromContext(ctx context.Context) *Expiry {
	e, _ := ctx.Value(contextKey{}).(*Expiry)
	return e
}

func (e *Expiry) remaining() time.Duration {
	now := time.Now
	if e.Now != nil {
		now = e.Now
	}
	// Round(0) drops the monotonic reading, so this compares wall clocks.
	return e.At.Sub(now().Round(0))
}

// Expired reports whether the wall clock has reached the expiry.
func (e *Expiry) Expired() bool {
	return e.remaining() <= 0
}

func (e *Expiry) timer(d time.Duration) (<-chan time.Time, func()) {
	if e.NewTimer != nil {
		return e.NewTimer(d)
	}
	t := time.NewTimer(d)
	return t.C, func() { t.Stop() }
}

// Watch calls end once the wall clock reaches the expiry, at once if it already
// has. The returned stop ends the watch and reports whether end ran. When stop
// returns, the watching goroutine and its timer are gone and end is not running.
// end must not call stop.
func (e *Expiry) Watch(end func()) (stop func() bool) {
	if e.Expired() {
		end()
		return func() bool { return true }
	}
	done := make(chan struct{})
	exited := make(chan struct{})
	ended := false
	go func() {
		defer close(exited)
		for {
			remaining := e.remaining()
			if remaining <= 0 {
				ended = true
				end()
				return
			}
			fired, release := e.timer(min(remaining, recheckInterval))
			select {
			case <-done:
				release()
				return
			case <-fired:
			}
		}
	}()
	return sync.OnceValue(func() bool {
		close(done)
		<-exited
		return ended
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

// deny rejects a request whose credential expired before it was answered.
func deny(w http.ResponseWriter, r *http.Request) {
	logging.SetDeniedWithCode(w, r, ReasonCode, RejectedMessage, apipath.NormalizePath)
	Reject(w)
}

// report records one stream the expiry ended. It runs on the request's own
// goroutine, because the request metadata belongs to it.
func (e *Expiry) report(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if meta := logging.MetaForRequest(w, r); meta != nil {
		if meta.NormPath != "" {
			path = meta.NormPath
		}
		// The request's audit event carries the reason. A warn or audit mode
		// verdict already recorded there keeps its own code.
		if meta.Decision != logging.DecisionWouldDeny {
			meta.ReasonCode = ReasonCode
			meta.Reason = "client credential expired while the stream was open"
		}
	}
	if e.Logger != nil {
		e.Logger.LogAttrs(r.Context(), slog.LevelInfo, "client credential expired; stream ended",
			slog.String("reason_code", ReasonCode),
			slog.String("credential_id", e.CredentialID),
			slog.String("profile", logging.SafeString(e.Profile)),
			slog.String("path", logging.SafeString(path)),
		)
	}
	if e.OnStreamEnd != nil {
		e.OnStreamEnd(e.Profile, e.CredentialID)
	}
}
