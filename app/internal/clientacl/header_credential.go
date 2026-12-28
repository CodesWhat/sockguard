package clientacl

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/credentialstream"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// Reason codes for a denied header credential. Each lands in the access log,
// the audit event and sockguard_http_denied_requests_total{reason_code}. The
// client never sees which one fired: every cause answers with the same status,
// headers and body.
const (
	reasonCodeCredentialMissing             = "client_credential_missing"
	reasonCodeCredentialMalformed           = "client_credential_malformed"
	reasonCodeCredentialUnknown             = "client_credential_unknown"
	reasonCodeCredentialMismatch            = "client_credential_mismatch"
	reasonCodeCredentialExpired             = credentialstream.ReasonCodeExpired
	reasonCodeCredentialTransportNotAllowed = "client_credential_transport_not_allowed"
)

const credentialRejectedMessage = credentialstream.RejectedMessage

// HeaderCredentialOptions configures header-credential profile selection.
type HeaderCredentialOptions struct {
	// Profiles are the clients.header_credential_profiles entries.
	Profiles []HeaderCredentialProfileAssignment
	// RejectWhenEmpty preserves credential admission after a reload removes
	// the last assignment. A presented credential is still rejected.
	RejectWhenEmpty bool
	// RequiredListeners names the listeners whose header_credentials mode is
	// "required". A request on one of them that presents no credential is denied.
	RequiredListeners []string
	// Now is the clock expiry is checked against. Nil means time.Now.
	Now func() time.Time
	// Limiter throttles failed attempts per source. The serve runtime passes one
	// so the failure budget and exposure cooldowns survive a reload. Nil gives
	// this chain a private limiter.
	Limiter *CredentialFailureLimiter
	// OnAuthenticated is called once for each request a credential verified,
	// with the profile and the credential id. Both come from config.
	OnAuthenticated func(profile, credentialID string)
	// EndStreams is clients.end_streams_with_credential: a request admitted by
	// a header credential carries the credential's live state, so the proxy can
	// end its stream when the credential expires or is removed.
	EndStreams bool
	// Streams holds that state. The serve runtime passes one so a reload can
	// reach the streams earlier chains admitted. Nil gives this chain a private
	// one.
	Streams *credentialstream.Store
	// OnStreamEnded is called for each stream that is ended.
	OnStreamEnded func(profile, credentialID string, cause credentialstream.Cause)
}

// HeaderCredentialProfileAssignment maps credentials to a named profile.
type HeaderCredentialProfileAssignment struct {
	Profile     string
	Credentials []HeaderCredentialAssignment
}

// HeaderCredentialAssignment is one configured credential: a public id, the
// SHA-256 digest of the whole credential string (optional "sha256:" prefix),
// and an optional expiry. HasExpiry says whether an expiry was configured at
// all; it is separate from Expires so a configured timestamp that happens to be
// the zero time (0001-01-01T00:00:00Z) is an expired credential, not an
// unexpiring one.
type HeaderCredentialAssignment struct {
	ID        string
	SHA256    string
	Expires   time.Time
	HasExpiry bool
}

type headerCredentialEntry struct {
	// id is the configured credential id. Everything downstream that keeps an id
	// (metrics series, request context, logs) takes this copy, never a substring
	// of the incoming header, which would pin the whole presented credential in
	// memory for as long as the id is held.
	id        string
	profile   string
	digest    [sha256.Size]byte
	expires   time.Time
	hasExpiry bool
	// state is set only when streams end with their credential.
	state *credentialstream.State
}

// compiledHeaderCredentials is the lookup structure built once per chain. The
// map is keyed by the public id, so the lookup needs no timing argument; the
// only secret-derived comparison is digest against digest.
type compiledHeaderCredentials struct {
	entries  map[string]headerCredentialEntry
	required map[string]struct{}
	now      func() time.Time
	limiter  *CredentialFailureLimiter
	// exposure caps the plaintext-exposure alert per configured credential id.
	exposure *exposureSampler
	onAuth   func(profile, credentialID string)
	// onStreamEnded comes from the option of the same meaning.
	onStreamEnded func(profile, credentialID string, cause credentialstream.Cause)
	// compare is the digest comparison. It is a field so a test can assert that
	// a known id and an unknown id both reach it.
	compare func(a, b []byte) int
}

// dummyDigest stands in for the digest of an unknown id, so an unknown id does
// the same work as a known one. It is random per process and never matches a
// SHA-256 anyone can present.
var dummyDigest = func() [sha256.Size]byte {
	var d [sha256.Size]byte
	_, _ = rand.Read(d[:])
	return d
}()

func compileHeaderCredentials(opts HeaderCredentialOptions) (*compiledHeaderCredentials, error) {
	if len(opts.Profiles) == 0 && len(opts.RequiredListeners) == 0 && !opts.RejectWhenEmpty {
		return nil, nil
	}
	compiled := &compiledHeaderCredentials{
		entries:  make(map[string]headerCredentialEntry),
		required: make(map[string]struct{}, len(opts.RequiredListeners)),
		now:      opts.Now,
		limiter:  opts.Limiter,
		onAuth:   opts.OnAuthenticated,
		compare:  subtle.ConstantTimeCompare,

		onStreamEnded: opts.OnStreamEnded,
	}
	if compiled.now == nil {
		compiled.now = time.Now
	}
	if compiled.limiter == nil {
		compiled.limiter = NewCredentialFailureLimiter(compiled.now)
	}
	streams := opts.Streams
	if opts.EndStreams && streams == nil {
		streams = credentialstream.NewStore()
	}
	for _, name := range opts.RequiredListeners {
		compiled.required[name] = struct{}{}
	}
	for i, assignment := range opts.Profiles {
		profile := strings.TrimSpace(assignment.Profile)
		if profile == "" {
			return nil, fmt.Errorf("header credential profile entry %d has no profile", i)
		}
		for _, cred := range assignment.Credentials {
			if !headercredential.ValidID(cred.ID) {
				return nil, fmt.Errorf("header credential profile entry %d has an invalid credential id", i)
			}
			digest, err := headercredential.ParseDigest(cred.SHA256)
			if err != nil {
				return nil, fmt.Errorf("header credential %q: %w", cred.ID, err)
			}
			if _, dup := compiled.entries[cred.ID]; dup {
				return nil, fmt.Errorf("header credential id %q is configured twice", cred.ID)
			}
			entry := headerCredentialEntry{id: cred.ID, profile: profile, digest: digest, expires: cred.Expires, hasExpiry: cred.HasExpiry}
			if opts.EndStreams {
				entry.state = streams.State(
					credentialstream.Credential{ID: cred.ID, Digest: digest, Profile: profile},
					credentialstream.Lifetime{Expires: cred.Expires, HasExpiry: cred.HasExpiry})
			}
			compiled.entries[cred.ID] = entry
		}
	}
	return compiled, nil
}

// ApplyCredentialStreams makes the committed opts current in streams: open
// streams of a credential that is gone end, and a changed expiry takes effect.
// It does so whether or not opts.EndStreams is set, because a stream keeps the
// setting it opened with.
func ApplyCredentialStreams(streams *credentialstream.Store, opts HeaderCredentialOptions) {
	configured := make(map[credentialstream.Credential]credentialstream.Lifetime)
	for _, assignment := range opts.Profiles {
		profile := strings.TrimSpace(assignment.Profile)
		for _, cred := range assignment.Credentials {
			digest, err := headercredential.ParseDigest(cred.SHA256)
			if err != nil {
				continue // compiling the same options already refused it
			}
			configured[credentialstream.Credential{ID: cred.ID, Digest: digest, Profile: profile}] =
				credentialstream.Lifetime{Expires: cred.Expires, HasExpiry: cred.HasExpiry}
		}
	}
	streams.Apply(configured)
}

// headerCredentialDecision is the outcome for one request.
type headerCredentialDecision struct {
	// denyCode is non-empty when the request is denied.
	denyCode string
	// selected is true when a credential verified: profile and credentialID say
	// which. A request with neither selected nor denyCode set presented no
	// credential on an optional listener and continues through the other
	// selectors.
	selected     bool
	profile      string
	credentialID string
	// state is the credential's live state, when streams end with it.
	state *credentialstream.State
	// presentedID is the id of a credential that was presented with a valid
	// shape, for the failure log line. The caller supplies this unverified ID.
	// A malformed value leaves this field empty.
	presentedID string
	// exposed is true when a credential matching a configured digest was
	// presented on a transport that does not accept credentials. It has crossed
	// the wire in the clear and must be rotated. exposedID is the configured id
	// of that credential.
	exposed   bool
	exposedID string
	// exposedSuppressed is how many exposure alerts for exposedID were held back
	// by the per-credential cap since the last one that was emitted.
	exposedSuppressed int
}

// evaluate decides what a presented credential means. Nothing here is cached:
// every request is verified, so an expiry or a removal bites on the next
// request of a keep-alive connection.
func (c *compiledHeaderCredentials) evaluate(r *http.Request) headerCredentialDecision {
	presented := headercredential.FromContext(r.Context())
	if presented.State == headercredential.StateNone {
		if c.listenerRequires(r) {
			return headerCredentialDecision{denyCode: reasonCodeCredentialMissing}
		}
		return headerCredentialDecision{}
	}

	decision := headerCredentialDecision{}
	if presented.State == headercredential.StatePresented {
		decision.presentedID = presented.ID
	}
	if !headerCredentialTransportAccepted(r) {
		decision.denyCode = reasonCodeCredentialTransportNotAllowed
		if presented.State == headercredential.StatePresented {
			decision.exposedID, decision.exposed = c.matches(presented)
		}
		return decision
	}
	if presented.State != headercredential.StatePresented {
		decision.denyCode = reasonCodeCredentialMalformed
		return decision
	}

	entry, known := c.entries[presented.ID]
	want := dummyDigest
	if known {
		want = entry.digest
	}
	equal := c.compare(presented.Digest[:], want[:]) == 1
	switch {
	case !known:
		decision.denyCode = reasonCodeCredentialUnknown
	case !equal:
		decision.denyCode = reasonCodeCredentialMismatch
	case entry.hasExpiry && !c.now().Before(entry.expires):
		decision.denyCode = reasonCodeCredentialExpired
	default:
		decision.selected = true
		decision.profile = entry.profile
		decision.credentialID = entry.id
		decision.state = entry.state
	}
	return decision
}

// matches reports whether a presented credential equals a configured one, and
// returns the configured id when it does. It is used only on the
// transport-denial path, to name an exposed credential.
func (c *compiledHeaderCredentials) matches(presented headercredential.Presented) (string, bool) {
	entry, known := c.entries[presented.ID]
	want := dummyDigest
	if known {
		want = entry.digest
	}
	if c.compare(presented.Digest[:], want[:]) == 1 && known {
		return entry.id, true
	}
	return "", false
}

func (c *compiledHeaderCredentials) listenerRequires(r *http.Request) bool {
	identity, ok := inbound.FromContext(r.Context())
	if !ok {
		return false
	}
	_, required := c.required[identity.Name]
	return required
}

// headerCredentialTransportAccepted reports whether a credential presented on
// this request's connection can be honored: a unix socket, or TLS. A credential
// is a bearer secret and a container with default capabilities can read plain
// TCP off a shared bridge or loopback, so plaintext TCP never accepts one.
func headerCredentialTransportAccepted(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if identity, ok := inbound.FromContext(r.Context()); ok && identity.Network == inbound.NetworkUnix {
		return true
	}
	_, unixPeer := unixPeerCredentialsFromContext(r.Context())
	return unixPeer
}

// denyHeaderCredential writes the uniform rejection. The status, headers and
// body never depend on which check failed, and nothing from the request is
// echoed. Connection: close makes a retry pay for a new connection.
func denyHeaderCredential(w http.ResponseWriter, r *http.Request, code string) {
	logging.SetDeniedWithCode(w, r, code, credentialRejectedMessage, filter.NormalizePath)
	credentialstream.Reject(w)
}

// denyHeaderCredentialThrottled writes the 429 a source gets once its failure
// budget is spent. Like the 401 it never says which check failed.
func denyHeaderCredentialThrottled(w http.ResponseWriter, r *http.Request, retryAfter time.Duration) {
	logging.SetDeniedWithCode(w, r, reasonCodeCredentialThrottled, credentialThrottledMessage, filter.NormalizePath)
	h := w.Header()
	h.Set("Retry-After", retryAfterSeconds(retryAfter))
	h.Set("Connection", "close")
	_ = httpjson.Write(w, http.StatusTooManyRequests, httpjson.ErrorResponse{Message: credentialThrottledMessage})
}

// applyHeaderCredential runs the credential check ahead of every other
// selector. It returns handled=true when it wrote a denial or selected a
// profile, and handled=false when the request presented no credential on an
// optional listener and should fall through.
func applyHeaderCredential(compiled compiledOptions, logger *slog.Logger, w http.ResponseWriter, r *http.Request) (*http.Request, bool, bool) {
	decision := compiled.headerCredentials.evaluate(r)
	switch {
	case decision.denyCode != "":
		// The limiter is consulted only here, after the credential was refused,
		// so a valid credential is never slowed by its source's failures.
		verdict := compiled.headerCredentials.limiter.fail(credentialSource(r), decision.denyCode)
		// A confirmed plaintext exposure of a real credential is not left to the
		// per-source sampling window: junk failures from the same source could
		// otherwise hide the one line that says a credential has to be rotated.
		// The first alert for each configured credential always goes out, and
		// repeats are capped per credential (see exposureSampler), because
		// anyone still holding a configured credential, expired or not, can
		// trigger one. A held-back exposure is an ordinary denial again and
		// follows the ordinary sampling.
		if decision.exposed {
			if alert, suppressed := compiled.headerCredentials.exposure.allow(decision.exposedID); alert {
				verdict.emit = true
				decision.exposedSuppressed = suppressed
			} else {
				decision.exposed = false
			}
		}
		if verdict.emit {
			logHeaderCredentialFailure(logger, r.Context(), decision, verdict.throttled)
		} else if meta := logging.MetaForRequest(w, r); meta != nil {
			meta.SkipAudit = true
		}
		if verdict.throttled {
			denyHeaderCredentialThrottled(w, r, verdict.retryAfter)
		} else {
			denyHeaderCredential(w, r, decision.denyCode)
		}
		return r, true, false
	case decision.selected:
		logger.DebugContext(r.Context(), "client ACL profile matched", "profile", decision.profile, "strategy", profileMatchStrategyHeaderCredential, "credential_id", decision.credentialID)
		if meta := logging.MetaForRequest(w, r); meta != nil {
			meta.Profile = decision.profile
			meta.RolloutMode = compiled.profileModes[decision.profile]
			meta.CredentialID = decision.credentialID
		}
		logging.SelectDenyBodyProfile(r, decision.profile)
		if onAuth := compiled.headerCredentials.onAuth; onAuth != nil {
			onAuth(decision.profile, decision.credentialID)
		}
		ctx := withProfile(r.Context(), decision.profile)
		ctx = withCredentialID(ctx, decision.credentialID)
		if decision.state != nil {
			ctx = credentialstream.WithContext(ctx, &credentialstream.Stream{
				State:        decision.state,
				Profile:      decision.profile,
				CredentialID: decision.credentialID,
				Logger:       logger,
				OnStreamEnd:  compiled.headerCredentials.onStreamEnded,
				Now:          compiled.headerCredentials.now,
			})
		}
		return r.WithContext(ctx), true, true
	default:
		return r, false, true
	}
}

func logHeaderCredentialFailure(logger *slog.Logger, ctx context.Context, d headerCredentialDecision, throttled bool) {
	attrs := []any{"reason_code", d.denyCode}
	if throttled {
		attrs = []any{"reason_code", reasonCodeCredentialThrottled, "cause", d.denyCode}
	}
	if d.presentedID != "" {
		attrs = append(attrs, "credential_id_presented", d.presentedID)
	}
	logger.WarnContext(ctx, "client credential rejected", attrs...)
	if d.exposed {
		exposure := []any{"credential_id", d.exposedID}
		if d.exposedSuppressed > 0 {
			exposure = append(exposure, "suppressed", d.exposedSuppressed)
		}
		logger.ErrorContext(ctx, "a configured client credential was presented over a transport that does not accept credentials, so it crossed the wire in the clear; rotate it",
			exposure...)
	}
}

func withCredentialID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, contextKeyCredentialID, id)
}

// RequestCredentialID returns the id of the header credential that selected the
// request's profile, when one did.
func RequestCredentialID(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	id, _ := r.Context().Value(contextKeyCredentialID).(string)
	return id, id != ""
}
