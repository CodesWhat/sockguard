package filter

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// Reason codes the hold flow writes. approvalForwardedReasonCode is the code on
// a request an operator approved and the proxy then forwarded.
const (
	reasonCodeApprovalPending     = "approval_pending"
	reasonCodeApprovalDenied      = "approval_denied"
	reasonCodeApprovalExpired     = "approval_expired"
	reasonCodeApprovalCancelled   = "approval_cancelled" //nolint:misspell // the wire value the design fixes
	reasonCodeApprovalQueueFull   = "approval_queue_full"
	reasonCodeApprovalRateLimited = "approval_rate_limited"
	reasonCodeApprovalNotHoldable = "approval_not_holdable"
	reasonCodeApprovalStale       = "approval_stale"
	reasonCodeApprovedByOperator  = "approved_by_operator"
)

// Outcomes ApprovalOptions.Observe is told about. The registry reports every
// other outcome itself.
const (
	// ApprovalOutcomeNotHoldable is a request that matched a hold rule but
	// cannot be held, and was denied without an ask.
	ApprovalOutcomeNotHoldable = "not_holdable"
)

// Why a request is not holdable. These are a fixed vocabulary: they reach the
// client and the log, so nothing from the request may be part of one.
const (
	notHoldableHijack              = "it opens a two-way stream"
	notHoldableStreaming           = "it is an open-ended stream"
	notHoldableEncoding            = "its body is encoded"
	notHoldableBodyType            = "its body is not JSON"
	notHoldableBodyTooLarge        = "its body is too large"
	notHoldableBodyUnreadable      = "its body could not be read"
	notHoldableAmbiguous           = "its body repeats a key the engine could read two ways"
	notHoldablePrincipal           = "the client could not be identified"
	notHoldableNotRenderable       = "it cannot be shown to an operator in full"
	notHoldableMutatedTooLarge     = "its body is too large once rewritten"
	notHoldableSpooled             = "its body was spooled to disk"
	notHoldableRegistryUnavailable = "the approval registry could not take it"
	notHoldableTrailers            = "it carries trailers"
	notHoldableTarget              = "its request target is too long"
	notHoldableScope               = "its query or body is not read the way the hold rule needs"
	notHoldableConnection          = "its Connection header names a header the proxy would strip"
)

// holdAnonymousProfile is the identity a request with no client profile holds
// under, in the fingerprint, the flood counters and the metrics. It is the
// reserved name no configured profile may take, so one tenant's profile can
// never share a budget with the unprofiled requests.
const holdAnonymousProfile = "_anonymous"

// HoldAnonymousProfile is holdAnonymousProfile for callers that map an ask's
// profile back to the root rules list.
const HoldAnonymousProfile = holdAnonymousProfile

// maxHoldTargetBytes bounds the request target (path and query) a held request
// may carry. The rendering refuses anything longer anyway; refusing here keeps
// the strings from being held at all.
const maxHoldTargetBytes = approvals.MaxRenderBytes

// holdRedecidePasses bounds how often one request goes around the
// consume-or-ask loop. Two covers an approval that lands between the consume
// and the insert; anything past that is a registry that keeps changing under
// the request, which is denied.
const holdRedecidePasses = 3

// holdPendingHeadroom is how far past max_body_bytes an admission mutation may
// grow a body before the request stops being holdable.
const holdPendingHeadroom = 64 << 10

// ApprovalOptions turns on operator approval for requests that match a hold
// rule. Nil leaves hold rules as the plain denies they compile to.
type ApprovalOptions struct {
	// Registry holds the asks. It is process-scoped and outlives chain
	// rebuilds; each rebuilt chain gets the same one.
	Registry *approvals.Registry
	// Epoch is the policy epoch of the chain these options belong to. The
	// registry refuses an ask from an epoch it has moved past.
	Epoch uint64
	// Wait is how long a held request blocks for a decision. Zero never
	// blocks: the client gets approval_pending at once.
	Wait time.Duration
	// GrantTTL is only used to tell the client how long an approval waits for
	// its retry.
	GrantTTL time.Duration
	// MaxBodyBytes is the largest request body a held request may carry.
	MaxBodyBytes int64
	// Principal names the client without its pid, so a retry from a new
	// process is the same client. A failure makes the request not holdable.
	Principal func(*http.Request) (string, error)
	// IsStreaming reports an open-ended stream. filter cannot import proxy, so
	// the caller passes proxy.MayStreamForApproval in. Nil treats
	// nothing as streaming.
	IsStreaming func(http.ResponseWriter, *http.Request) bool
	// UpstreamIndex is the pinned upstream endpoint's index.
	UpstreamIndex func(*http.Request) int
	// PolicyVersion is the policy generation this chain was built for. It is
	// stored on each ask so the audit records of its life name it.
	PolicyVersion int64
	// Gates names the checks that still run after an approval and have not
	// run yet when the operator is asked, such as ownership.
	Gates []string
	// Observe is told about the outcomes only the filter knows. Optional.
	Observe func(profile, outcome string)
}

// holdResponse is the 403 or 429 body the hold flow answers with. The message
// is a fixed template and the body is the same at both deny verbosities: it
// carries nothing from policy or from the request. Reason is always present and
// is the field approvals clients read. ReasonCode holds the same string and is
// dropped under minimal deny verbosity like every other refusal body.
type holdResponse struct {
	Message    string `json:"message"`
	Reason     string `json:"reason"`
	ReasonCode string `json:"reason_code,omitempty"`
	// Approval identifies the hold this refusal is about, when there is one.
	Approval *holdApproval `json:"approval,omitempty"`
}

type holdApproval struct {
	// ID names the hold for an operator.
	ID string `json:"id"`
	// State is the hold's state when the refusal was written.
	State string `json:"state"`
	// Expires is when the hold lapses, in RFC 3339. It's sent with reason
	// approval_pending.
	Expires string `json:"expires,omitempty"`
}

// holdRequest is one request on its way through the hold flow.
type holdRequest struct {
	w      http.ResponseWriter
	r      *http.Request
	logger *slog.Logger
	meta   *logging.RequestMeta
	// a is the chain's approval options, allowReadExfil its global
	// insecure_allow_read_exfiltration acknowledgment.
	a              *ApprovalOptions
	allowReadExfil bool
	policy         runtimePolicy
	// over is the matched rule's over_limit block, or nil. first is set once
	// the normal limits have refused the request and it can still be asked
	// about.
	over  *overLimitPolicy
	first *policyRefusal

	normPath     string
	scpRoutePath string
	encodedScp   bool
	ruleIndex    int

	profile string
	// forwardPath is the path the request forwards after pre-flight, which is
	// normPath unless an inspector pinned an identifier into it.
	// execContainerID is the immutable container ID pinned into an exec create.
	forwardPath     string
	execContainerID string
	// header, url and body are the request as it arrived, kept so the second
	// pass can run on the original bytes: admission mutations are not
	// guaranteed idempotent.
	header http.Header
	url    url.URL
	body   []byte
}

// policyRefusal is the refusal the normal limits gave a request that has an
// over_limit block to fall back on. It's the answer whenever the request ends
// up not being held, so no client can probe the wider limits.
type policyRefusal struct {
	reason   string
	code     string
	status   int
	mutation *logging.MutationRecord
}

// overLimitEligible reports whether a refusal is one wider limits could lift. A
// malformed or oversized body, a failed lookup and a hard refusal are final.
func overLimitEligible(code string, status int, hard bool) bool {
	return code == reasonCodeRequestBodyPolicyDenied && status == http.StatusForbidden && !hard
}

// run decides a request that matched a hold rule in enforce mode. It returns
// true when the request has been approved and the caller must forward it, and
// false when a response has already been written.
func (h *holdRequest) run() bool {
	a := h.a
	h.setProfile()

	if why := h.cheapRefusal(); why != "" {
		return h.refuseNotHoldable(why)
	}
	if why := h.readBody(); why != "" {
		return h.refuseNotHoldable(why)
	}
	if len(h.body) > 0 {
		if err := RejectDuplicateCaseVariantJSONKeys(h.body); err != nil {
			return h.refuseNotHoldable(notHoldableAmbiguous)
		}
	}
	principal, err := a.Principal(h.r)
	if err != nil || principal == "" {
		return h.refuseNotHoldable(notHoldablePrincipal)
	}
	// The hold rule matched with deny-like semantics: a query or body it cannot
	// read still matches. Only a request the rule's constraints read cleanly
	// under allow-side semantics can be held, or an approval would waive a
	// request the constraints never actually vetted.
	if rule := h.holdRule(); rule == nil || !rule.HoldScopeHolds(h.url.RawQuery, h.body) {
		return h.refuseNotHoldable(notHoldableScope)
	}
	return h.decide(principal)
}

func (h *holdRequest) setProfile() {
	h.profile = holdAnonymousProfile
	if h.meta != nil && h.meta.Profile != "" {
		h.profile = h.meta.Profile
	}
}

// allowVerdict is what became of a request an allow rule with over_limit
// matched.
type allowVerdict struct {
	// reason, code, status and hard are the inspection result for the caller to
	// act on, as runAllowedInspectionDetail returns it.
	reason string
	code   string
	status int
	hard   bool
	// held means the hold flow took the request over. approved then says to
	// forward it; otherwise a response has been written.
	held     bool
	approved bool
}

// runAllowRule inspects a request an allow rule with over_limit matched, and
// asks an operator about one only the wider limits pass. A request that could
// not be held takes the same path as under a rule without the block.
func (h *holdRequest) runAllowRule() allowVerdict {
	h.setProfile()
	holdable := h.cheapRefusal() == "" && h.snapshot()

	var v allowVerdict
	v.reason, v.code, v.status, v.hard = runAllowedInspectionDetail(h.policy, h.logger, h.w, h.r, h.normPath)
	if !holdable || v.reason == "" || !overLimitEligible(v.code, v.status, v.hard) {
		return v
	}
	if remove := closeSpooledRequestBody(h.logger, h.r); remove != nil {
		remove()
	}
	h.first = &policyRefusal{reason: v.reason, code: v.code, status: v.status}
	if h.meta != nil {
		h.first.mutation = h.meta.Mutation
	}
	v.held = true
	principal, err := h.a.Principal(h.r)
	if err != nil || principal == "" {
		v.approved = h.refuseNotHoldable(notHoldablePrincipal)
		return v
	}
	v.approved = h.decide(principal)
	return v
}

// snapshot records the request as it arrived without changing what the
// inspectors read. It returns false for a request that can't be held: its body
// isn't JSON, is larger than max_body_bytes, didn't read or has trailers.
func (h *holdRequest) snapshot() bool {
	r := h.r
	var body []byte
	if r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0 {
		mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		limit := h.a.MaxBodyBytes
		if err != nil || mt != "application/json" || r.ContentLength > limit {
			return false
		}
		rc := http.NewResponseController(h.w)
		if err := rc.SetReadDeadline(time.Now().Add(bodyReadTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			h.logger.Debug("filter: slowloris read deadline not applied", "error", err)
		}
		original := r.Body
		read, readErr := io.ReadAll(io.LimitReader(original, limit+1))
		if err := rc.SetReadDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
			h.logger.Error("filter: failed to clear slowloris read deadline", "error", err)
		}
		// Put back what was read, followed by the rest of the stream or the
		// error that ended it.
		rest := io.Reader(original)
		if readErr != nil {
			rest = failedRead{readErr}
		}
		r.Body = prefixedBody{Reader: io.MultiReader(bytes.NewReader(read), rest), Closer: original}
		if readErr != nil || int64(len(read)) > limit || len(r.Trailer) > 0 {
			return false
		}
		body = read
	}
	h.body = body
	h.header = r.Header.Clone()
	h.url = *r.URL
	return true
}

// failedRead replays the error that ended a body read.
type failedRead struct{ err error }

func (f failedRead) Read([]byte) (int, error) { return 0, f.err }

// decide consumes an approval for the request or asks for one. It returns true
// when the request is approved and the caller must forward it.
func (h *holdRequest) decide(principal string) bool {
	a := h.a
	upstream := 0
	if a.UpstreamIndex != nil {
		upstream = a.UpstreamIndex(h.r)
	}
	listener := ""
	if h.meta != nil {
		listener = h.meta.ListenerName
	}
	fp := a.Registry.Fingerprint(approvals.Binding{
		Epoch:         a.Epoch,
		Listener:      listener,
		UpstreamIndex: upstream,
		Profile:       h.profile,
		Principal:     principal,
		Method:        h.r.Method,
		Path:          h.url.EscapedPath(),
		RawQuery:      h.url.RawQuery,
		Header:        h.header,
		Body:          h.body,
	})

	// A remembered denial is answered before any inspector runs. So is a
	// duplicate of a pending ask: it adds a waiter, not another round of
	// daemon inspections, and is counted as deduplicated.
	if e, ok := a.Registry.Lookup(fp); ok {
		switch e.State {
		case approvals.StateDenied:
			return h.refuseEntry(e, reasonCodeApprovalDenied, http.StatusForbidden)
		case approvals.StatePending:
			if dup, ok := a.Registry.Deduplicate(fp); ok {
				return h.await(dup, fp)
			}
		}
	}

	out, ok := h.preflight()
	if !ok {
		return false
	}

	for pass := 0; pass < holdRedecidePasses; pass++ {
		e, err := a.Registry.Consume(fp, out)
		switch {
		case err == nil:
			return h.forward(e)
		case errors.Is(err, approvals.ErrStale):
			return h.refuse(reasonCodeApprovalStale, http.StatusForbidden, "the request changed after it was held. Ask again.", nil)
		case errors.Is(err, approvals.ErrDenied):
			denied, _ := a.Registry.Lookup(fp)
			return h.refuseEntry(denied, reasonCodeApprovalDenied, http.StatusForbidden)
		case errors.Is(err, approvals.ErrClosed):
			return h.refuseCancelled(nil)
		case errors.Is(err, approvals.ErrNotApproved):
			if e, ok := a.Registry.Lookup(fp); ok && e.State == approvals.StatePending {
				return h.await(e, fp)
			}
			// The ask left pending between the two calls. Go round again.
			continue
		case errors.Is(err, approvals.ErrNotFound):
			// Fall through to ask.
		default:
			return h.refuseNotHoldable(notHoldableRegistryUnavailable)
		}

		e, ask := h.ask(fp, out, principal, upstream)
		if !ask {
			return false
		}
		switch e.State {
		case approvals.StatePending:
			return h.await(e, fp)
		case approvals.StateDenied:
			return h.refuseEntry(e, reasonCodeApprovalDenied, http.StatusForbidden)
		}
		// Approved, consumed or canceled between our consume and our insert:
		// go round and consume it.
	}
	return h.refuseNotHoldable(notHoldableRegistryUnavailable)
}

// cheapRefusal applies the holdability checks that need no body.
func (h *holdRequest) cheapRefusal() string {
	a := h.a
	if IsHijackCandidatePath(h.r.Method, h.normPath) || h.r.Header.Get("Upgrade") != "" {
		return notHoldableHijack
	}
	if a.IsStreaming != nil && a.IsStreaming(h.w, h.r) {
		return notHoldableStreaming
	}
	if enc := strings.TrimSpace(h.r.Header.Get("Content-Encoding")); enc != "" && !strings.EqualFold(enc, "identity") {
		return notHoldableEncoding
	}
	// A trailer arrives after the body and is not part of the fingerprint, so
	// an approved request could carry different trailers than the one the
	// operator saw.
	if len(h.r.Trailer) > 0 || h.r.Header.Get("Trailer") != "" {
		return notHoldableTrailers
	}
	// ReverseProxy strips every header a Connection token names before it
	// forwards. Only the standard hop-by-hop tokens are held, so what the
	// fingerprint binds is what the daemon receives.
	if !approvals.ConnectionHoldable(h.r.Header) {
		return notHoldableConnection
	}
	if h.r.URL != nil && len(h.r.URL.EscapedPath())+len(h.r.URL.RawQuery) > maxHoldTargetBytes {
		return notHoldableTarget
	}
	return ""
}

// readBody reads the body under the same slowloris deadline the inspectors get
// and records the request as it arrived. It returns the reason the request is
// not holdable, or "".
func (h *holdRequest) readBody() string {
	a := h.a
	hasBody := h.r.Body != nil && h.r.Body != http.NoBody && h.r.ContentLength != 0
	if hasBody {
		mt, _, err := mime.ParseMediaType(h.r.Header.Get("Content-Type"))
		if err != nil || mt != "application/json" {
			return notHoldableBodyType
		}
	}

	rc := http.NewResponseController(h.w)
	if err := rc.SetReadDeadline(time.Now().Add(bodyReadTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		h.logger.Debug("filter: slowloris read deadline not applied", "error", err)
	}
	body, err := readBoundedBodyUnchecked(h.r, a.MaxBodyBytes)
	if clearErr := rc.SetReadDeadline(time.Time{}); clearErr != nil && !errors.Is(clearErr, http.ErrNotSupported) {
		h.logger.Error("filter: failed to clear slowloris read deadline", "error", clearErr)
	}
	if err != nil {
		if isBodyTooLargeError(err) {
			return notHoldableBodyTooLarge
		}
		return notHoldableBodyUnreadable
	}

	// Declared trailers show up in r.Trailer as soon as the headers parse, but
	// a chunked body can also announce them only once it has been read.
	if len(h.r.Trailer) > 0 {
		return notHoldableTrailers
	}

	h.body = bytes.Clone(body)
	h.header = h.r.Header.Clone()
	h.url = *h.r.URL
	return ""
}

// preflight runs the request as if the hold rule had said allow: the
// read-exfiltration acknowledgment, the inspectors and the admission
// mutations. A refusal is answered exactly as it is for any request, unless the
// rule's over_limit block passes it. On success it returns the digest of what
// the filter would now forward, and leaves the request carrying the
// post-mutation body.
func (h *holdRequest) preflight() (approvals.Digest, bool) {
	a := h.a
	if _, reason, _ := EnforceReadExfiltrationAcknowledgment(ActionAllow, h.r.Method, h.normPath, h.allowReadExfil); reason != "" {
		h.denyAsToday(reasonCodeReadExfiltrationAckRequired, reason, http.StatusForbidden)
		return approvals.Digest{}, false
	}

	pathBefore := h.r.URL.Path
	// An allow rule arrives here with its normal refusal already recorded.
	if h.first == nil && !h.normalPass() {
		return approvals.Digest{}, false
	}
	if h.first != nil && !h.widerPass() {
		return approvals.Digest{}, h.answerFirst()
	}
	if _, spooled := h.r.Body.(*tempFileBody); spooled {
		if remove := closeSpooledRequestBody(h.logger, h.r); remove != nil {
			remove()
		}
		return approvals.Digest{}, h.refuseNotHoldable(notHoldableSpooled)
	}

	forwarded, err := readBoundedBodyUnchecked(h.r, a.MaxBodyBytes+holdPendingHeadroom)
	if err != nil {
		return approvals.Digest{}, h.refuseNotHoldable(notHoldableMutatedTooLarge)
	}
	if len(forwarded) == 0 {
		h.r.Body = http.NoBody
	}

	// The exec inspector pins the container's immutable ID into the path it
	// forwards. The digest and the rendering bind that path, not the name the
	// client sent: a name can be re-pointed at another container between the
	// ask and the retry, and the changed ID then fails the consume as stale.
	h.forwardPath = h.normPath
	h.execContainerID = ""
	if h.r.URL.Path != pathBefore {
		h.forwardPath = NormalizePath(h.r.URL.Path)
		h.execContainerID = pinnedExecContainerID(h.forwardPath)
	}
	if h.first != nil {
		return approvals.OverLimitForwardDigest(h.r.Method, h.forwardPath, h.r.URL.RawQuery, forwarded), true
	}
	return approvals.ForwardDigest(h.r.Method, h.forwardPath, h.r.URL.RawQuery, forwarded), true
}

// normalPass inspects with the profile's own limits. It returns false when it
// has answered the client. A refusal the rule's over_limit block could lift is
// recorded in h.first instead.
func (h *holdRequest) normalPass() bool {
	reason, code, status, hard := runAllowedInspectionDetail(h.policy, h.logger, h.w, h.r, h.normPath)
	if reason == "" {
		return true
	}
	if remove := closeSpooledRequestBody(h.logger, h.r); remove != nil {
		remove()
	}
	if status == 0 {
		status = http.StatusForbidden
	}
	if h.over == nil || !overLimitEligible(code, status, hard) {
		h.denyAsToday(code, reason, status)
		return false
	}
	h.first = &policyRefusal{reason: reason, code: code, status: status}
	if h.meta != nil {
		h.first.mutation = h.meta.Mutation
	}
	return true
}

// widerPass inspects the request as it arrived with the rule's wider limits.
// Admission mutations aren't guaranteed idempotent, so it starts from the
// original bytes.
func (h *holdRequest) widerPass() bool {
	h.restore()
	reason, _, _, _ := runAllowedInspectionDetail(h.over.policy, h.logger, h.w, h.r, h.normPath)
	if reason == "" {
		return true
	}
	if remove := closeSpooledRequestBody(h.logger, h.r); remove != nil {
		remove()
	}
	return false
}

// restore puts back the request as it arrived and drops what an inspection pass
// recorded about it.
func (h *holdRequest) restore() {
	h.r.Header = h.header.Clone()
	u := h.url
	h.r.URL = &u
	h.restoreBody()
	if h.meta != nil {
		h.meta.Mutation = nil
	}
}

func (h *holdRequest) restoreBody() {
	replaceRequestBody(h.r, h.body)
	if len(h.body) == 0 {
		h.r.Body = http.NoBody
	}
}

// answerFirst answers with the normal limits' refusal. It returns false.
func (h *holdRequest) answerFirst() bool {
	if h.meta != nil {
		h.meta.Mutation = h.first.mutation
	}
	h.denyAsToday(h.first.code, h.first.reason, h.first.status)
	return false
}

// pinnedExecContainerID returns the container named by an exec-create path the
// inspector rewrote, or "".
func pinnedExecContainerID(path string) string {
	if name, ok := apipath.DockerContainerAction(path, "exec"); ok {
		return name
	}
	if isLibpodExecCreatePath(path) {
		rest := strings.TrimPrefix(path, libpodPathPrefix+"containers/")
		name, _, _ := strings.Cut(rest, "/")
		return name
	}
	return ""
}

// denyAsToday answers a pre-flight refusal the way the middleware answers it
// for any request: the inspector's own reason and reason code.
func (h *holdRequest) denyAsToday(reasonCode, reason string, status int) {
	if h.meta != nil {
		h.meta.Decision = string(ActionDeny)
		h.meta.ReasonCode = reasonCode
		h.meta.Reason = reason
	}
	if err := httpjson.Write(h.w, status, denyResponse(h.r, reasonCode, reason, h.policy.denyResponseVerbosity)); err != nil {
		logRequestError(h.logger, h.r, slog.LevelError, "failed to encode denial response", err)
	}
}

// ask renders the request and inserts a pending ask. It returns false when it
// has answered the client itself.
func (h *holdRequest) ask(fp approvals.Fingerprint, out approvals.Digest, principal string, upstream int) (approvals.Entry, bool) {
	a := h.a
	var overLimit *approvals.OverLimit
	if h.first != nil {
		overLimit = &approvals.OverLimit{Refusal: h.first.reason, Limits: h.over.declared}
	}
	rendering, err := approvals.Render(approvals.RenderInput{
		Profile:   h.profile,
		Listener:  h.listenerName(),
		Upstream:  "endpoint " + strconv.Itoa(upstream),
		Principal: principal,
		Source:    h.r.RemoteAddr,
		Rule:      h.ruleIndex + 1,
		Reason:    h.holdReason(),
		OverLimit: overLimit,
		Method:    h.r.Method,
		Path:      h.forwardPath,
		RawPath:   h.url.EscapedPath(),
		RawQuery:  h.r.URL.RawQuery,
		Header:    h.header,
		Body:      h.forwardedBody(),
		Gates:     a.Gates,

		ExecContainerID: h.execContainerID,
	})
	if err != nil {
		h.refuseNotHoldable(notHoldableNotRenderable)
		return approvals.Entry{}, false
	}

	e, _, err := a.Registry.Insert(approvals.NewAsk{
		Fingerprint: fp,
		Out:         out,
		Profile:     h.profile,
		Render:      rendering.Text,
		Info: approvals.Info{
			// The entry outlives the request, so each string is copied out of
			// the request's buffers instead of pinning them.
			Listener:      strings.Clone(h.listenerName()),
			Principal:     strings.Clone(principal),
			RequestID:     strings.Clone(boundedID(h.r.Header.Get("X-Request-Id"))),
			Method:        strings.Clone(h.r.Method),
			Path:          strings.Clone(h.normPath),
			Rule:          h.ruleIndex + 1,
			OverLimit:     h.first != nil,
			PolicyVersion: h.a.PolicyVersion,
			Flags:         flagCodes(rendering.Flags),
		},
	})
	if err == nil {
		return e, true
	}
	var limit *approvals.LimitError
	switch {
	case errors.As(err, &limit) && errors.Is(err, approvals.ErrRateLimited):
		h.refuseLimited(reasonCodeApprovalRateLimited, "this client has used its hourly budget of approval requests.", limit.RetryAfter)
	case errors.As(err, &limit):
		h.refuseLimited(reasonCodeApprovalQueueFull, "too many requests are waiting for operator approval. Try again later.", limit.RetryAfter)
	case errors.Is(err, approvals.ErrStaleEpoch), errors.Is(err, approvals.ErrClosed):
		h.refuseCancelled(nil)
	default:
		h.refuseNotHoldable(notHoldableRegistryUnavailable)
	}
	return approvals.Entry{}, false
}

// flagCodes returns the risk flag codes of a rendering. The detail text names
// values, so it stays out of the audit envelope.
func flagCodes(flags []approvals.Flag) []string {
	if len(flags) == 0 {
		return nil
	}
	codes := make([]string, len(flags))
	for i, f := range flags {
		codes[i] = f.Code
	}
	return codes
}

// boundedID keeps a request id short and printable before it is stored.
func boundedID(id string) string {
	if len(id) > 64 {
		id = id[:64]
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x21 || id[i] > 0x7e {
			return ""
		}
	}
	return id
}

// forwardedBody returns the body the request now carries, after the admission
// mutations, without consuming it.
func (h *holdRequest) forwardedBody() []byte {
	if h.r.Body == nil || h.r.Body == http.NoBody {
		return nil
	}
	body, err := readBoundedBodyUnchecked(h.r, h.a.MaxBodyBytes+holdPendingHeadroom)
	if err != nil {
		return nil
	}
	return body
}

// await blocks on the ask for the configured wait and acts on the answer. An
// approval inside the wait sends the request round the pre-flight again, from
// the original bytes, before it is consumed.
func (h *holdRequest) await(e approvals.Entry, fp approvals.Fingerprint) bool {
	a := h.a
	if a.Wait <= 0 {
		return h.refusePending(e)
	}

	ctx, cancel := context.WithTimeout(h.r.Context(), a.Wait)
	defer cancel()
	got, err := a.Registry.Wait(ctx, e.ID)
	switch {
	case errors.Is(err, approvals.ErrWaiterBusy):
		return h.refusePending(e)
	case errors.Is(err, approvals.ErrClosed), errors.Is(err, approvals.ErrNotFound):
		return h.refuseCancelled(&e)
	case errors.Is(err, approvals.ErrDecidedAfterWait):
		// The approval landed after this request's wait ended. It was not
		// re-decided, so it is not forwarded: the retry consumes it.
		return h.refuseApprovedLate(got)
	}

	switch got.State {
	case approvals.StatePending:
		return h.refusePending(got)
	case approvals.StateApproved:
		return h.redecide(got, fp)
	case approvals.StateDenied:
		return h.refuseEntry(got, reasonCodeApprovalDenied, http.StatusForbidden)
	case approvals.StateExpired:
		return h.refuseEntry(got, reasonCodeApprovalExpired, http.StatusForbidden)
	default:
		return h.refuseCancelled(&got)
	}
}

// redecide runs the whole decision again on the original bytes after an
// approval woke the request. Inspectors consult daemon state that can change
// during a wait, so the first pre-flight proves nothing about now. Only the
// same hold rule, an unchanged forward digest and a successful consume let the
// request through.
func (h *holdRequest) redecide(approved approvals.Entry, fp approvals.Fingerprint) bool {
	a := h.a

	h.restore()
	h.first = nil

	action, index, _, _ := evaluateRequestPolicy(h.policy.rules, h.r, h.normPath, h.scpRoutePath, h.encodedScp)
	hold := h.policy.isHoldRule(index)
	want := ActionAllow
	if hold {
		want = ActionDeny
	}
	if action != want || index != h.ruleIndex || (!hold && h.over == nil) {
		return h.refuse(reasonCodeApprovalStale, http.StatusForbidden, "the policy no longer holds this request the way it did. Ask again.", &approved)
	}
	// The rule evaluation may have read the body for match.body; put it back.
	h.restoreBody()
	if hold {
		if rule := h.holdRule(); rule == nil || !rule.HoldScopeHolds(h.url.RawQuery, h.body) {
			return h.refuse(reasonCodeApprovalStale, http.StatusForbidden, "the policy no longer holds this request the way it did. Ask again.", &approved)
		}
	}

	out, ok := h.preflight()
	if !ok {
		return false
	}
	e, err := a.Registry.Consume(fp, out)
	switch {
	case err == nil:
		return h.forward(e)
	case errors.Is(err, approvals.ErrStale):
		return h.refuse(reasonCodeApprovalStale, http.StatusForbidden, "the request changed after it was held. Ask again.", &approved)
	case errors.Is(err, approvals.ErrNotFound):
		// The approval is gone: a reload canceled it or its grant ran out.
		if a.Registry.Epoch() != a.Epoch {
			return h.refuseCancelled(&approved)
		}
		return h.refuseEntry(approved, reasonCodeApprovalExpired, http.StatusForbidden)
	case errors.Is(err, approvals.ErrDenied):
		return h.refuseEntry(approved, reasonCodeApprovalDenied, http.StatusForbidden)
	default:
		return h.refuseCancelled(&approved)
	}
}

// forward stamps an approved request and tells the caller to send it on.
// Everything downstream, visibility, ownership, the resource-limit guard and
// the proxy, still runs on it.
func (h *holdRequest) forward(e approvals.Entry) bool {
	// Go's transport replays a request that carries an idempotency key, or one
	// it can rebuild the body of, when a reused connection fails. An approval
	// pays for one request, so neither is left on the forwarded request.
	for name := range h.r.Header {
		if strings.EqualFold(name, "Idempotency-Key") || strings.EqualFold(name, "X-Idempotency-Key") {
			delete(h.r.Header, name)
		}
	}
	h.r.GetBody = nil
	if h.meta != nil {
		h.meta.Decision = string(ActionAllow)
		h.meta.ReasonCode = reasonCodeApprovedByOperator
		h.meta.Reason = "approved by an operator"
		h.meta.ApprovalID = e.ID
	}
	return true
}

func (h *holdRequest) listenerName() string {
	if h.meta == nil {
		return ""
	}
	return h.meta.ListenerName
}

// holdRule returns the matched hold rule, or nil when there is none.
func (h *holdRequest) holdRule() *CompiledRule {
	for _, rule := range h.policy.rules {
		if rule != nil && rule.Hold && rule.Index == h.ruleIndex {
			return rule
		}
	}
	return nil
}

// holdReason returns the configured reason of the rule that is asking.
func (h *holdRequest) holdReason() string {
	for _, rule := range h.policy.rules {
		if rule != nil && rule.Index == h.ruleIndex && (rule.Hold || rule.OverLimit != nil) {
			return rule.Reason
		}
	}
	return ""
}

// refuseNotHoldable denies a request that needs an approval and cannot be
// held. No ask is created. A request over a limit gets the normal limits'
// refusal instead. It always returns false.
func (h *holdRequest) refuseNotHoldable(why string) bool {
	if obs := h.a.Observe; obs != nil {
		obs(h.profile, ApprovalOutcomeNotHoldable)
	}
	if h.first != nil {
		// why is a fixed phrase, never anything from the request.
		h.logger.Debug("filter: request over a limit cannot be held", "why", why)
		return h.answerFirst()
	}
	return h.refuse(reasonCodeApprovalNotHoldable, http.StatusForbidden,
		"this request matches a hold rule but cannot be held for operator approval: "+why+".", nil)
}

func (h *holdRequest) refusePending(e approvals.Entry) bool {
	a := h.a
	msg := "held for operator approval (hold " + e.ID + ")."
	if a.Wait > 0 {
		msg += " Not approved within " + shortDuration(a.Wait) + "."
	} else {
		msg += " Not approved yet."
	}
	if a.GrantTTL > 0 {
		msg += " Re-run the same command within " + shortDuration(a.GrantTTL) + " once approved."
	} else {
		msg += " Re-run the same command once approved."
	}
	return h.refuse(reasonCodeApprovalPending, http.StatusForbidden, msg, &e)
}

// refuseApprovedLate answers a request whose approval arrived just after its
// wait ended. The code stays approval_pending: the client's next attempt is the
// one that consumes the approval.
func (h *holdRequest) refuseApprovedLate(e approvals.Entry) bool {
	a := h.a
	msg := "held for operator approval (hold " + e.ID + "). It was approved just after the wait ended."
	if a.GrantTTL > 0 {
		msg += " Re-run the same command within " + shortDuration(a.GrantTTL) + "."
	} else {
		msg += " Re-run the same command."
	}
	return h.refuse(reasonCodeApprovalPending, http.StatusForbidden, msg, &e)
}

func (h *holdRequest) refuseEntry(e approvals.Entry, code string, status int) bool {
	hold := ""
	if e.ID != "" {
		hold = " (hold " + e.ID + ")"
	}
	msg := ""
	switch code {
	case reasonCodeApprovalDenied:
		msg = "an operator denied this request" + hold + "."
	case reasonCodeApprovalExpired:
		msg = "the approval for this request expired before it was used" + hold + ". Ask again."
	}
	return h.refuse(code, status, msg, &e)
}

func (h *holdRequest) refuseCancelled(e *approvals.Entry) bool {
	// Without an entry nothing was held for this request.
	if e == nil && h.first != nil {
		return h.answerFirst()
	}
	return h.refuse(reasonCodeApprovalCancelled, http.StatusForbidden,
		"the hold was canceled by a policy reload or a shutdown. Run the command again.", e)
}

func (h *holdRequest) refuseLimited(code, msg string, retryAfter time.Duration) bool {
	if h.first != nil {
		return h.answerFirst()
	}
	secs := int64((retryAfter + time.Second - 1) / time.Second)
	if secs < 1 {
		secs = 1
	}
	h.w.Header().Set("Retry-After", strconv.FormatInt(secs, 10))
	return h.refuse(code, http.StatusTooManyRequests, msg, nil)
}

// refuse writes a hold response and stamps the decision. It returns false.
func (h *holdRequest) refuse(code string, status int, msg string, e *approvals.Entry) bool {
	resp := holdResponse{Message: "sockguard: " + msg, Reason: code, ReasonCode: logging.BodyReasonCode(h.r, code)}
	if e != nil && e.ID != "" {
		resp.Approval = &holdApproval{ID: e.ID, State: string(e.State)}
		if code == reasonCodeApprovalPending && !e.Expires.IsZero() {
			resp.Approval.Expires = e.Expires.UTC().Format(time.RFC3339)
		}
	}
	if h.meta != nil {
		h.meta.Decision = string(ActionDeny)
		h.meta.ReasonCode = code
		h.meta.Reason = code
		if e != nil {
			h.meta.ApprovalID = e.ID
		}
	}
	if err := httpjson.Write(h.w, status, resp); err != nil {
		logRequestError(h.logger, h.r, slog.LevelError, "failed to encode approval response", err)
	}
	return false
}

// shortDuration prints a duration without the zero units Duration.String
// appends: 30s, 10m, 1h.
func shortDuration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}
