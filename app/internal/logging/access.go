package logging

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

type contextKey int

const (
	contextKeyMeta contextKey = iota
	contextKeyClientRequestID
	contextKeyMinimalDenyBody
)

const (
	requestIDBytes           = 16
	requestIDEncodedBytes    = requestIDBytes * 2
	requestIDPoolSize        = 256
	requestIDRefillThreshold = requestIDPoolSize / 2
)

// RequestMeta holds mutable decision metadata shared between middlewares. The
// access log middleware creates it and attaches it to the wrapped
// ResponseWriter; tests and non-access-log callers can also pass it through
// request context via WithMeta.
type RequestMeta struct {
	Decision string
	// Rule is the 0-based index of the matched rule, or NoRule.
	Rule       int
	Reason     string
	ReasonCode string
	NormPath   string
	// Route is the route table row NormPath resolves to, valid only when
	// RouteFound is true. SetNormPath stamps both once per request so the
	// proxy's timeout, stream and hijack classifiers read the row instead of
	// parsing the path again. A request with no stamp (RouteFound false) is
	// looked up from its path by the reader.
	Route      route.Match
	RouteFound bool
	Profile    string
	// CredentialID is the id of the header credential that selected Profile,
	// set only when one verified. It is public, never the secret.
	CredentialID string
	// SkipAudit drops this request's audit event. It is set only for a client
	// credential failure past its source's failure budget, where emitting one
	// event per attempt would let a guessing client flood the audit sink. The
	// access log line and the metrics still count the request.
	SkipAudit bool
	// RolloutMode carries the resolved profile's rollout posture
	// (enforce / warn / audit). Empty string is equivalent to "enforce".
	// Set by clientacl when a profile is matched; read by every deny site
	// to decide whether to actually block or pass through.
	RolloutMode     string
	ClientRequestID string
	// ApprovalID is the id of the operator approval a held request was asked
	// under, set by the filter's hold flow. Empty for every other request.
	ApprovalID    string
	TraceID       string
	TraceParentID string
	TraceSpanID   string
	TraceFlags    string
	// ResourcePolicy carries #152's resource-limit-guard outcome for this
	// request. nil for every request the guard passed through untouched (no
	// applicable require_* flag) — that is the common case, so this stays a
	// pointer rather than an embedded struct to avoid paying for it on every
	// request. Set only by filter.ResourceLimitGuard; see
	// internal/filter/resource_limit_guard.go.
	ResourcePolicy *ResourcePolicyMeta
	// ListenerName is the operator-configured listener name (#149) — "default"
	// for the legacy singular listen: block, an explicit listeners[*].name, or
	// "admin" for the dedicated admin listener. Populated from the connection's
	// inbound.Identity, not request-controllable.
	ListenerName string
	// Mutation carries the admission-mutation engine's per-rule outcome
	// trace for this request (#151), set by filter's mutation.go via
	// recordMutationOutcome. nil when no configured mutation rule matched
	// the request's surface.
	Mutation *MutationRecord
	// ImageLoad carries what the filter's image-load inspector read from the
	// archive of POST /images/load or POST /libpod/images/load, for the owner
	// isolation layer, which authorizes the image names the load assigns and
	// has no reason to spool and parse the archive a second time. nil on every
	// other request, and on a load the inspector did not let through. Set
	// only by filter's imageLoadPolicy.inspect.
	ImageLoad *ImageLoadRecord
	// inspectedLabels memoizes successful single-resource inspects for this
	// request only. Written and read through RecordInspectedLabels and
	// InspectedLabels.
	inspectedLabels map[string]InspectedLabelsRecord
	// inspectedIdentities records the immutable ID each successful inspect
	// resolved a name to. Written and read through RecordInspectedIdentity and
	// InspectedIdentity.
	inspectedIdentities map[string]inspectedIdentityRecord
	// inspectedAttributes holds the name, image and network metadata of the
	// containers a response-narrowing layer inspected for this request. Written
	// and read through RecordInspectedAttributes and InspectedAttributes.
	inspectedAttributes map[string]InspectedAttributes
	// queryRaw / queryValues / queryErr memoize one url.ParseQuery of the
	// request's query string so the middlewares and inspectors that each
	// read it pay for a single parse. Written and read only through
	// ParseRequestQuery; see request_query.go for why the memo is keyed on
	// the raw string rather than a bare "already parsed" flag.
	queryRaw    string
	queryValues url.Values
	queryErr    error
	queryParsed bool
	// HijackedStatus is the status line of a response written straight to a
	// hijacked connection, which bypasses WriteHeader and so never reaches the
	// capturing wrappers. 0 means the response went through WriteHeader. Set
	// only through SetHijackedStatus and read through EffectiveStatus.
	HijackedStatus int
}

// NoRule is RequestMeta.Rule when no rule matched, including when the request
// was answered before rule evaluation. 0 names the first rule.
const NoRule = -1

// NewRequestMeta returns metadata with no rule matched.
func NewRequestMeta() *RequestMeta {
	return &RequestMeta{Rule: NoRule}
}

// SetHijackedStatus records the status of a response the proxy wrote directly
// to a hijacked connection, so the access log, audit log, metrics and trace
// span report it instead of the wrapper's initial 200. A nil meta or a
// non-positive code is ignored.
func (m *RequestMeta) SetHijackedStatus(code int) {
	if m == nil || code <= 0 {
		return
	}
	m.HijackedStatus = code
}

// EffectiveStatus returns the status a completed request should be reported
// with: the hijacked response's status when one was recorded, and captured (the
// last WriteHeader value) otherwise.
func (m *RequestMeta) EffectiveStatus(captured int) int {
	if m != nil && m.HijackedStatus > 0 {
		return m.HijackedStatus
	}
	return captured
}

// ImageLoadRecord is what the filter read from an image archive on its way to
// the daemon. See RequestMeta.ImageLoad.
type ImageLoadRecord struct {
	// References are the image names the archive carries, exactly as it
	// spells them: every RepoTags entry of a Docker archive's manifest.json
	// and the effective name of every OCI index entry. An archive that
	// carries both formats contributes both sets.
	References []string
	// Unreadable reports an archive in neither format, which the filter
	// lets through only under allow_untagged. Its names, if it has any, were
	// not read.
	Unreadable bool
	// LegacyNames reports an archive that carries a top-level `repositories`
	// file and no manifest.json. moby's classic image store, up to 28.x,
	// loads such an archive in its pre-1.10 layout and takes the image names
	// from that file, whatever else the archive holds, and the filter does
	// not read it. So References is not the names that daemon assigns. The
	// filter lets the archive through only where every registry is allowed.
	LegacyNames bool
	// OwnerLabelKey is the label key OwnerLabels was read under. Empty means
	// the filter was not told ownership is active and read nothing, which
	// owner isolation treats as unread rather than as no labels.
	OwnerLabelKey string
	// OwnerLabels are the non-empty values of OwnerLabelKey across every image
	// config the archive carries. An image with no such label adds nothing.
	OwnerLabels []string
	// ConfigsUnreadable reports that an image config the archive references
	// could not be read, so OwnerLabels may be missing a value.
	ConfigsUnreadable bool
}

// Decision values written into RequestMeta.Decision. Allow is not stamped
// explicitly today — the access logger treats an empty decision as allow.
const (
	DecisionDeny      = "deny"
	DecisionWouldDeny = "would_deny"
)

// AllowsPassThrough reports whether the resolved profile's rollout posture
// lets a deny decision pass through to the upstream rather than block. Called
// at every deny site to choose between SetDeniedWithCode + 4xx (enforce) and
// SetWouldDenyWithCode + next.ServeHTTP (warn / audit).
func (m *RequestMeta) AllowsPassThrough() bool {
	if m == nil {
		return false
	}
	return m.RolloutMode == "warn" || m.RolloutMode == "audit"
}

type requestMetaCarrier interface {
	RequestMeta() *RequestMeta
}

var requestMetaPool = sync.Pool{
	New: func() any {
		return NewRequestMeta()
	},
}

const requestIDHeader = "X-Request-Id"

var requestIDFallbackCounter uint64
var defaultRequestIDGenerator = newRequestIDGenerator(requestIDPoolSize, requestIDRefillThreshold, rand.Read)

type requestIDGenerator struct {
	// ids holds hex-encoded request IDs pre-stringified by the refill
	// goroutine, so Next() pays only for a channel receive — no allocation
	// per request. The hot path was previously hex.Encode + string copy on
	// every call, which showed up as a measurable per-request alloc.
	ids             chan string
	refillCh        chan struct{}
	stopCh          chan struct{}
	wg              sync.WaitGroup
	refillThreshold int
	fill            func([]byte) (int, error)
}

func newRequestIDGenerator(poolSize, refillThreshold int, fill func([]byte) (int, error)) *requestIDGenerator {
	if poolSize < 1 {
		poolSize = 1
	}
	if refillThreshold < 0 {
		refillThreshold = 0
	}
	if refillThreshold >= poolSize {
		refillThreshold = poolSize - 1
	}

	generator := &requestIDGenerator{
		ids:             make(chan string, poolSize),
		refillCh:        make(chan struct{}, 1),
		stopCh:          make(chan struct{}),
		refillThreshold: refillThreshold,
		fill:            fill,
	}
	generator.wg.Add(1)
	go generator.run()
	generator.signalRefill()
	return generator
}

func (g *requestIDGenerator) Next() string {
	if g == nil {
		return encodeRequestID(fallbackRequestIDRaw())
	}

	select {
	case id := <-g.ids:
		if len(g.ids) <= g.refillThreshold {
			g.signalRefill()
		}
		return id
	default:
		g.signalRefill()
		return encodeRequestID(fallbackRequestIDRaw())
	}
}

func (g *requestIDGenerator) run() {
	defer g.wg.Done()

	for {
		select {
		case <-g.refillCh:
			g.refillSync()
		case <-g.stopCh:
			return
		}
	}
}

func (g *requestIDGenerator) refillSync() {
	if g == nil || g.fill == nil || len(g.ids) > g.refillThreshold {
		return
	}

	needed := cap(g.ids) - len(g.ids)
	if needed == 0 {
		return
	}

	slab := make([]byte, needed*requestIDBytes)
	n, err := g.fill(slab)
	if err != nil || n != len(slab) {
		return
	}

	enqueueRequestIDs(g.ids, slab)
}

func enqueueRequestIDs(ids chan string, slab []byte) {
	for i := 0; i < len(slab)/requestIDBytes; i++ {
		var raw [requestIDBytes]byte
		copy(raw[:], slab[i*requestIDBytes:(i+1)*requestIDBytes])
		if !enqueueRequestID(ids, encodeRequestID(raw)) {
			return
		}
	}
}

func enqueueRequestID(ids chan string, raw string) bool {
	select {
	case ids <- raw:
		return true
	default:
		return false
	}
}

func (g *requestIDGenerator) signalRefill() {
	if g == nil {
		return
	}
	select {
	case g.refillCh <- struct{}{}:
	default:
	}
}

// accessLogAttrs leaves headroom beyond today's max log field count so adding
// one or two attrs later does not force a new backing slice allocation.
type accessLogAttrs [16]slog.Attr

var accessLogAttrPool = sync.Pool{
	New: func() any {
		return &accessLogAttrs{}
	},
}

// WithMeta stores a RequestMeta pointer in the context.
func WithMeta(ctx context.Context, m *RequestMeta) context.Context {
	return context.WithValue(ctx, contextKeyMeta, m)
}

// Meta retrieves the RequestMeta pointer from the context, or nil.
func Meta(ctx context.Context) *RequestMeta {
	m, _ := ctx.Value(contextKeyMeta).(*RequestMeta)
	return m
}

// MetaFromResponseWriter retrieves the RequestMeta pointer from a wrapped
// ResponseWriter when access logging has attached one, or nil.
func MetaFromResponseWriter(w http.ResponseWriter) *RequestMeta {
	carrier, _ := w.(requestMetaCarrier)
	if carrier == nil {
		return nil
	}
	return carrier.RequestMeta()
}

// MetaForRequest prefers ResponseWriter-attached request metadata and falls
// back to request context when no access-log wrapper is present.
func MetaForRequest(w http.ResponseWriter, r *http.Request) *RequestMeta {
	if meta := MetaFromResponseWriter(w); meta != nil {
		return meta
	}
	if r == nil {
		return nil
	}
	return Meta(r.Context())
}

// SetDeniedWithCode stamps a deny verdict plus a stable machine-readable
// reason code onto the request metadata so access and audit logs can correlate
// human-readable reasons with a bounded schema.
func SetDeniedWithCode(w http.ResponseWriter, r *http.Request, reasonCode, reason string, normalize func(string) string) {
	setDecisionWithCode(w, r, DecisionDeny, reasonCode, reason, normalize)
}

// SetWouldDenyWithCode stamps a "would have denied" verdict for warn / audit
// rollout-mode pass-through paths. The proxy must still call next.ServeHTTP
// after invoking this; the marker exists so the access log, audit log, and
// deny counter can attribute the would-be-deny to the gate that triggered it.
func SetWouldDenyWithCode(w http.ResponseWriter, r *http.Request, reasonCode, reason string, normalize func(string) string) {
	setDecisionWithCode(w, r, DecisionWouldDeny, reasonCode, reason, normalize)
}

// denyBodies is what one request's denial bodies may carry. It's shared by
// pointer, so a profile selected further down the chain also reaches writers
// that hold an earlier *http.Request.
type denyBodies struct {
	omitReasonCode bool
	// root is omitReasonCode before any profile is selected, and for a profile
	// that isn't in profiles.
	root bool
	// profiles holds omitReasonCode for the client profiles that differ from
	// the root value. Nil when none does.
	profiles map[string]bool
}

// MinimalDenyBodiesMiddleware stamps the resolved deny_response_verbosity on
// every request once, early in the chain. When minimal is true, BodyReasonCode
// and ReasonCodeForRequest return "" for the rest of the request, so no denial
// body carries a reason_code. The access log, audit log and metrics read
// RequestMeta directly and keep the code.
//
// profiles lists the client profiles whose own setting differs: true omits the
// code for them, false keeps it. SelectDenyBodyProfile applies one once the
// request's profile is known. With minimal false and no such profile the
// request passes through untouched.
func MinimalDenyBodiesMiddleware(minimal bool, profiles map[string]bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if !minimal && len(profiles) == 0 {
			return next
		}
		// Without profile settings nothing writes to the state, so every
		// request can share it.
		shared := &denyBodies{omitReasonCode: minimal}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			state := shared
			if len(profiles) > 0 {
				state = &denyBodies{omitReasonCode: minimal, root: minimal, profiles: profiles}
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), contextKeyMinimalDenyBody, state)))
		})
	}
}

// SelectDenyBodyProfile applies the selected client profile's deny verbosity to
// the rest of the request. Call it on the request's own goroutine, before the
// request is handed on.
func SelectDenyBodyProfile(r *http.Request, profile string) {
	state, _ := r.Context().Value(contextKeyMinimalDenyBody).(*denyBodies)
	// State without profiles is shared between requests, so it's never written.
	if state == nil || len(state.profiles) == 0 {
		return
	}
	omit, ok := state.profiles[profile]
	if !ok {
		omit = state.root
	}
	state.omitReasonCode = omit
}

// MinimalDenyBody reports whether denial bodies on this request must omit
// reason_code.
func MinimalDenyBody(r *http.Request) bool {
	if r == nil {
		return false
	}
	state, _ := r.Context().Value(contextKeyMinimalDenyBody).(*denyBodies)
	return state != nil && state.omitReasonCode
}

// BodyReasonCode returns code for a client-facing denial body, or "" when the
// request is under minimal deny verbosity. Every body writer that emits a
// reason_code goes through it, directly or via ReasonCodeForRequest.
func BodyReasonCode(r *http.Request, code string) string {
	if MinimalDenyBody(r) {
		return ""
	}
	return code
}

// ReasonCodeForRequest returns the reason code currently stamped on the
// request metadata for use in a denial body, or "" when none is set or the
// request is under minimal deny verbosity. Denial bodies use it so the code a
// client sees is the one the access log records.
func ReasonCodeForRequest(w http.ResponseWriter, r *http.Request) string {
	if MinimalDenyBody(r) {
		return ""
	}
	meta := MetaForRequest(w, r)
	if meta == nil {
		return ""
	}
	return meta.ReasonCode
}

func setDecisionWithCode(w http.ResponseWriter, r *http.Request, decision, reasonCode, reason string, normalize func(string) string) {
	meta := MetaForRequest(w, r)
	if meta == nil {
		return
	}
	meta.Decision = decision
	meta.ReasonCode = reasonCode
	meta.Reason = reason
	if meta.NormPath == "" && normalize != nil && r != nil {
		meta.SetNormPath(r.Method, normalize(r.URL.Path))
	}
}

// SetNormPath records the normalized path and the route table row it resolves
// to for method. It skips the lookup when the same path is already stamped.
func (m *RequestMeta) SetNormPath(method, normPath string) {
	if m == nil {
		return
	}
	if m.NormPath == normPath && m.RouteFound {
		return
	}
	m.NormPath = normPath
	m.Route, m.RouteFound = route.Lookup(method, normPath)
}

func getRequestMeta() *RequestMeta {
	meta, _ := requestMetaPool.Get().(*RequestMeta)
	if meta == nil {
		return NewRequestMeta()
	}
	return meta
}

func putRequestMeta(meta *RequestMeta) {
	if meta == nil {
		return
	}
	putResourcePolicyMeta(meta.ResourcePolicy)
	PutMutationRecord(meta.Mutation)
	*meta = RequestMeta{Rule: NoRule}
	requestMetaPool.Put(meta)
}

func getAccessLogAttrs() *accessLogAttrs {
	attrs, _ := accessLogAttrPool.Get().(*accessLogAttrs)
	if attrs == nil {
		return &accessLogAttrs{}
	}
	return attrs
}

func putAccessLogAttrs(attrs *accessLogAttrs) {
	if attrs == nil {
		return
	}
	clear(attrs[:])
	accessLogAttrPool.Put(attrs)
}

// AppendCorrelationAttrs appends request correlation attributes that should match
// across access logs and subsystem error logs for the same request.
func AppendCorrelationAttrs(attrs []slog.Attr, r *http.Request) []slog.Attr {
	var meta *RequestMeta
	if r != nil {
		meta = Meta(r.Context())
	}
	return appendCorrelationAttrs(attrs, r, meta)
}

// AppendCorrelationAttrsForResponseWriter appends request correlation
// attributes, preferring ResponseWriter-attached metadata from the access log
// middleware and falling back to request context.
func AppendCorrelationAttrsForResponseWriter(attrs []slog.Attr, r *http.Request, w http.ResponseWriter) []slog.Attr {
	return appendCorrelationAttrs(attrs, r, MetaForRequest(w, r))
}

func appendCorrelationAttrs(attrs []slog.Attr, r *http.Request, meta *RequestMeta) []slog.Attr {
	if r == nil {
		return attrs
	}

	// path intentionally preserves the raw client URL path for forensic replay.
	// Policy decisions use meta.NormPath, emitted below as normalized_path.
	attrs = append(attrs,
		slog.String("method", SafeString(r.Method)),
		slog.String("path", SafeString(r.URL.Path)),
	)

	if values := r.Header[requestIDHeader]; len(values) > 0 && values[0] != "" {
		attrs = append(attrs, slog.String("request_id", SafeString(values[0])))
	}
	if clientRequestID := clientRequestIDForRequest(r, meta); clientRequestID != "" {
		attrs = append(attrs, slog.String("client_request_id", SafeString(clientRequestID)))
	}
	if identity, ok := inbound.FromContext(r.Context()); ok && identity.Name != "" {
		attrs = append(attrs, slog.String("listener_name", SafeString(identity.Name)))
	}
	if peer, ok := inbound.PeerCredentialsFromContext(r.Context()); ok {
		attrs = append(attrs,
			slog.Uint64("peer_uid", uint64(peer.UID)),
			slog.Uint64("peer_gid", uint64(peer.GID)),
		)
		// 0 means the peer's PID isn't visible from this PID namespace.
		if peer.PID > 0 {
			attrs = append(attrs, slog.Int64("peer_pid", int64(peer.PID)))
		}
	}

	if meta != nil {
		attrs = append(attrs,
			slog.String("normalized_path", SafeString(meta.NormPath)),
			slog.String("decision", SafeString(meta.Decision)),
			slog.Int("rule", meta.Rule),
		)
		if meta.Profile != "" {
			attrs = append(attrs, slog.String("profile", SafeString(meta.Profile)))
		}
		if meta.CredentialID != "" {
			attrs = append(attrs, slog.String("client_credential_id", SafeString(meta.CredentialID)))
		}
		if meta.RolloutMode != "" && meta.RolloutMode != "enforce" {
			attrs = append(attrs, slog.String("rollout_mode", SafeString(meta.RolloutMode)))
		}
		if meta.ReasonCode != "" {
			attrs = append(attrs, slog.String("reason_code", SafeString(meta.ReasonCode)))
		}
		if meta.Reason != "" {
			attrs = append(attrs, slog.String("reason", SafeString(meta.Reason)))
		}
		if meta.ApprovalID != "" {
			attrs = append(attrs, slog.String("approval_id", SafeString(meta.ApprovalID)))
		}
		if meta.TraceID != "" {
			attrs = append(attrs, slog.String("trace_id", SafeString(meta.TraceID)))
		}
		if meta.TraceParentID != "" {
			attrs = append(attrs, slog.String("trace_parent_id", SafeString(meta.TraceParentID)))
		}
		if meta.TraceSpanID != "" {
			attrs = append(attrs, slog.String("trace_span_id", SafeString(meta.TraceSpanID)))
		}
		if meta.TraceFlags != "" {
			attrs = append(attrs, slog.Bool("trace_sampled", traceSampled(meta.TraceFlags)))
		}
		attrs = appendResourcePolicyAttrs(attrs, meta.ResourcePolicy)
	}

	return attrs
}

// RequestIDMiddleware stamps every request with a canonical, proxy-generated
// request ID so log correlation never relies on a caller-controlled header.
// Any caller-supplied ID is preserved separately for auditing.
func RequestIDMiddleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			clientRequestID := r.Header.Get(requestIDHeader)
			if clientRequestID != "" {
				if meta := MetaForRequest(w, r); meta != nil {
					meta.ClientRequestID = clientRequestID
				}
				r = r.WithContext(context.WithValue(r.Context(), contextKeyClientRequestID, clientRequestID))
			}

			requestID := newRequestID()
			r.Header.Set(requestIDHeader, requestID)
			w.Header().Set(requestIDHeader, requestID)

			next.ServeHTTP(w, r)
		})
	}
}

// responseCapture wraps http.ResponseWriter to capture status and bytes written.
type responseCapture struct {
	http.ResponseWriter
	status int
	bytes  int
	meta   *RequestMeta
}

var _ http.Flusher = (*responseCapture)(nil)
var _ http.Hijacker = (*responseCapture)(nil)

var responseCapturePool = sync.Pool{
	New: func() any {
		return &responseCapture{}
	},
}

func getResponseCapture(w http.ResponseWriter) *responseCapture {
	rc, _ := responseCapturePool.Get().(*responseCapture)
	if rc == nil {
		rc = &responseCapture{}
	}
	rc.ResponseWriter = w
	rc.status = http.StatusOK
	rc.bytes = 0
	rc.meta = nil
	return rc
}

func wrapResponseCapture(w http.ResponseWriter) (*responseCapture, bool) {
	if rc, ok := w.(*responseCapture); ok {
		return rc, false
	}
	return getResponseCapture(w), true
}

func putResponseCapture(rc *responseCapture) {
	if rc == nil {
		return
	}
	rc.ResponseWriter = nil
	rc.status = 0
	rc.bytes = 0
	rc.meta = nil
	responseCapturePool.Put(rc)
}

func (rc *responseCapture) RequestMeta() *RequestMeta {
	return rc.meta
}

func ensureRequestMeta(rc *responseCapture) (*RequestMeta, bool) {
	if rc == nil {
		return nil, false
	}
	if rc.meta != nil {
		return rc.meta, false
	}
	meta := getRequestMeta()
	rc.meta = meta
	return meta, true
}

func (rc *responseCapture) WriteHeader(code int) {
	rc.status = code
	rc.ResponseWriter.WriteHeader(code)
}

func (rc *responseCapture) Write(b []byte) (int, error) {
	n, err := rc.ResponseWriter.Write(b)
	rc.bytes += n
	return n, err
}

func (rc *responseCapture) Unwrap() http.ResponseWriter {
	return rc.ResponseWriter
}

// Flush delegates to the underlying ResponseWriter if it implements http.Flusher.
func (rc *responseCapture) Flush() {
	if f, ok := rc.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack delegates to the underlying ResponseWriter if it implements http.Hijacker.
func (rc *responseCapture) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hj, ok := rc.ResponseWriter.(http.Hijacker); ok {
		return hj.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

// AccessLogMiddleware returns middleware that logs every request with structured fields.
// It attaches a pooled RequestMeta to the wrapped ResponseWriter so downstream
// middleware can record decision data without allocating a derived request context.
func AccessLogMiddleware(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()

			rc, ownRC := wrapResponseCapture(w)
			meta, ownMeta := ensureRequestMeta(rc)
			// LogAttrs and downstream middlewares still read meta through rc, so
			// the pool return must stay deferred until after the log entry is emitted.
			if ownMeta {
				defer putRequestMeta(meta)
			}
			if ownRC {
				defer putResponseCapture(rc)
			}
			if identity, ok := inbound.FromContext(r.Context()); ok {
				meta.ListenerName = identity.Name
			}
			// Logged from a defer so a request whose handler chain unwinds
			// instead of returning (a response copy that failed after the
			// daemon had already acted) still leaves its entry. Declared after
			// the pool returns above, it runs first, while meta is still live.
			// It never calls recover: the panic, and the server's abort
			// semantics, continue.
			completed := false
			defer func() {
				interrupted := !completed
				latency := time.Since(start)

				// Determine client address
				client := r.RemoteAddr
				if client == "" {
					client = "unix"
				}
				latencyMS := float64(latency.Microseconds()) / 1000.0

				attrBuf := getAccessLogAttrs()
				attrs := attrBuf[:0]
				attrs = appendCorrelationAttrs(attrs, r, meta)
				attrs = append(
					attrs,
					slog.Int("status", meta.EffectiveStatus(rc.status)),
					slog.Float64("latency_ms", latencyMS),
					slog.Int("bytes", rc.bytes),
					slog.String("client", SafeString(client)),
				)
				if interrupted {
					attrs = append(attrs, slog.Bool("response_interrupted", true))
				}
				if meta.Mutation != nil && len(meta.Mutation.Rules) > 0 {
					attrs = append(attrs,
						slog.String("mutation_rule_ids", joinMutationRuleIDs(meta.Mutation.Rules)),
						slog.Bool("mutation_changed", meta.Mutation.ActualChanged),
					)
				}
				defer putAccessLogAttrs(attrBuf)

				switch meta.Decision {
				case DecisionDeny:
					logger.LogAttrs(r.Context(), slog.LevelWarn, "request_denied", attrs...)
				case DecisionWouldDeny:
					// Warn mode: loud so operators see what would have been
					// blocked. Audit mode: silent INFO so a dry-run does not
					// page on-call. The Prometheus deny counter still fires
					// in both modes with mode={warn,audit} labels.
					if meta.RolloutMode == "warn" {
						logger.LogAttrs(r.Context(), slog.LevelWarn, "request_would_deny", attrs...)
					} else {
						logger.LogAttrs(r.Context(), slog.LevelInfo, "request_would_deny", attrs...)
					}
				default:
					// An allowed request that had at least one warn-mode
					// mutation rule evaluated (regardless of whether it would
					// have applied) is elevated to WARN, matching how a
					// warn-rollout policy deny is elevated above — a warn-mode
					// mutation rule is only useful if an operator actually
					// notices it firing before switching it to enforce.
					if meta.Mutation != nil && meta.Mutation.HasWarnEvaluation {
						logger.LogAttrs(r.Context(), slog.LevelWarn, "request", attrs...)
					} else {
						logger.LogAttrs(r.Context(), slog.LevelInfo, "request", attrs...)
					}
				}
			}()

			next.ServeHTTP(rc, r)
			completed = true
		})
	}
}

// joinMutationRuleIDs renders a request's mutation rule trace as a single
// comma-separated field for the access log, avoiding a nested/array log
// value the rest of this structured logger's flat attr schema doesn't use
// elsewhere.
func joinMutationRuleIDs(rules []MutationRuleOutcome) string {
	ids := make([]string, len(rules))
	for i, rule := range rules {
		ids[i] = rule.ID
	}
	return strings.Join(ids, ",")
}

func clientRequestIDForRequest(r *http.Request, meta *RequestMeta) string {
	if meta != nil && meta.ClientRequestID != "" {
		return meta.ClientRequestID
	}
	if r == nil {
		return ""
	}
	clientRequestID, _ := r.Context().Value(contextKeyClientRequestID).(string)
	return clientRequestID
}

func newRequestID() string {
	return defaultRequestIDGenerator.Next()
}

func fallbackRequestIDRaw() [requestIDBytes]byte {
	var raw [requestIDBytes]byte
	binary.BigEndian.PutUint64(raw[:8], uint64(time.Now().UnixNano()))
	binary.BigEndian.PutUint64(raw[8:], atomic.AddUint64(&requestIDFallbackCounter, 1))
	return raw
}

func encodeRequestID(raw [requestIDBytes]byte) string {
	var encoded [requestIDEncodedBytes]byte
	hex.Encode(encoded[:], raw[:])
	return string(encoded[:])
}
