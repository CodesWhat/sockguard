package admin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

const (
	// maxApprovalDecisionBytes caps a decision body. A decision is a few
	// short fields, so anything near this is not one.
	maxApprovalDecisionBytes = 16 << 10
	// maxViewedKeys bounds the set that remembers who has already viewed an
	// ask. When it fills it resets, which can only repeat a viewed record.
	maxViewedKeys = 8192
	// maxApproverLabelBytes keeps the identity stored with a decision short.
	maxApproverLabelBytes = 200
)

// approvalAuditAckTimeout bounds how long an approval waits for the audit
// writer. A sink that is slower than this fails the approval closed. It is a
// variable so a test can shorten it.
var approvalAuditAckTimeout = 5 * time.Second

// errAuditNotAccepted is returned from the pre-commit hook of an approval when
// the audit sink would not take the record, so the ask stays pending.
var errAuditNotAccepted = errors.New("audit log did not accept the approval record")

// ApprovalAuditor writes approval lifecycle records to the audit sink.
type ApprovalAuditor interface {
	// Enabled reports whether an audit sink is configured. With one, an
	// approval is only recorded as made when its audit record was accepted.
	Enabled() bool
	// Record queues one record and reports whether it was accepted. It must
	// not block.
	Record(logging.ApprovalAudit) bool
	// RecordAcked writes one record and returns only once the audit writer has
	// handed it to the sink, or an error when it did not. An approval waits on
	// this, so it cannot commit unless its record is on its way to disk.
	RecordAcked(context.Context, logging.ApprovalAudit) error
}

// RuleSuggestion is the outcome of a remembered approval. Snippet is a YAML
// rule in the policy suggest format, or empty when no safe suggestion exists,
// in which case Reason says why. Path is the generalized path the snippet
// matches.
type RuleSuggestion struct {
	Snippet string
	Path    string
	Reason  string
}

// RuleSuggester builds the rule suggestion for an approved ask. It reads the
// configuration and the ask's envelope only, and never writes anything.
type RuleSuggester func(approvals.Entry) RuleSuggestion

// ApprovalsOptions configures NewApprovalsInterceptor.
type ApprovalsOptions struct {
	Registry *approvals.Registry
	// Suggest builds the rule suggestion for an approval decided with
	// remember. Nil means no suggestion is available.
	Suggest RuleSuggester
	// Audit receives one record per transition the endpoints cause. Nil
	// means no audit sink.
	Audit  ApprovalAuditor
	Logger *slog.Logger
}

// ApprovalAuditRecord builds the audit record for a step from an entry. It
// names the request envelope and the rendering digest, never a leaf value.
func ApprovalAuditRecord(step string, e approvals.Entry) logging.ApprovalAudit {
	return logging.ApprovalAudit{
		Step:               step,
		ApprovalID:         e.ID,
		RequestFingerprint: e.Fingerprint.String(),
		RenderSHA256:       e.RenderSHA256,
		Profile:            e.Profile,
		Listener:           e.Info.Listener,
		Method:             e.Info.Method,
		Path:               e.Info.Path,
		Rule:               e.Info.Rule,
		PolicyVersion:      e.Info.PolicyVersion,
		Principal:          e.Info.Principal,
		OriginRequestID:    e.Info.RequestID,
		OverLimit:          e.Info.OverLimit,
		Flags:              e.Info.Flags,
	}
}

type approvalsHandler struct {
	reg     *approvals.Registry
	suggest RuleSuggester
	audit   ApprovalAuditor
	logger  *slog.Logger
	root    string

	viewMu sync.Mutex
	viewed map[string]struct{}
}

// NewApprovalsInterceptor returns a middleware that serves the operator
// approval endpoints on the dedicated admin chain:
//
//	GET  /admin/approvals?state=pending|approved|denied|all
//	GET  /admin/approvals/{id}
//	POST /admin/approvals/{id}
//
// The routes are fixed and exist only where this middleware is installed,
// which is the admin chain and nothing else. Anything else falls through.
func NewApprovalsInterceptor(opts ApprovalsOptions) func(http.Handler) http.Handler {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	h := &approvalsHandler{
		reg:     opts.Registry,
		suggest: opts.Suggest,
		audit:   opts.Audit,
		logger:  opts.Logger,
		root:    config.ApprovalsAdminRoot,
		viewed:  make(map[string]struct{}),
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cleaned := path.Clean(r.URL.Path)
			switch {
			case cleaned == h.root:
				h.serve(w, r, "")
			case strings.HasPrefix(cleaned, h.root+"/") && !strings.Contains(cleaned[len(h.root)+1:], "/"):
				h.serve(w, r, cleaned[len(h.root)+1:])
			default:
				next.ServeHTTP(w, r)
			}
		})
	}
}

func (h *approvalsHandler) serve(w http.ResponseWriter, r *http.Request, id string) {
	w.Header().Set("Cache-Control", "no-store")
	if id != "" {
		if meta := logging.MetaForRequest(w, r); meta != nil && validApprovalID(id) {
			meta.ApprovalID = id
		}
	}
	methodOK := r.Method == http.MethodGet || (id != "" && r.Method == http.MethodPost)
	if !methodOK {
		allowed := http.MethodGet
		if id != "" {
			allowed = "GET, POST"
		}
		w.Header().Set("Allow", allowed)
		h.refuse(w, r, http.StatusMethodNotAllowed, "admin_method_not_allowed", "method not allowed")
		return
	}
	if reason := crossSiteReason(r); reason != "" {
		h.refuse(w, r, http.StatusForbidden, "admin_approval_cross_site", reason)
		return
	}
	if r.Method == http.MethodPost {
		h.decide(w, r, id)
		return
	}
	if id == "" {
		h.list(w, r)
		return
	}
	h.show(w, r, id)
}

func (h *approvalsHandler) refuse(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	logging.SetDeniedWithCode(w, r, code, message, nil)
	_ = httpjson.Write(w, status, httpjson.ErrorResponse{Message: message})
}

// crossSiteReason says why a request looks like it came from a web page on
// another site, or "" when it does not. The CLI and any scripted client send
// neither header. A browser always sends Sec-Fetch-Site, and Origin on every
// cross-origin and on same-origin POST requests.
func crossSiteReason(r *http.Request) string {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return "cross-site request refused"
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
			return "cross-origin request refused"
		}
	}
	return ""
}

func validApprovalID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

type approvalSummary struct {
	ID        string     `json:"id"`
	State     string     `json:"state"`
	Profile   string     `json:"profile"`
	Listener  string     `json:"listener,omitempty"`
	Principal string     `json:"principal,omitempty"`
	Method    string     `json:"method,omitempty"`
	Path      string     `json:"path,omitempty"`
	Rule      int        `json:"rule,omitempty"`
	OverLimit bool       `json:"over_limit,omitempty"`
	Flags     []string   `json:"risk_flags"`
	Created   time.Time  `json:"created"`
	Expires   time.Time  `json:"expires"`
	Decided   *time.Time `json:"decided,omitempty"`
	Approver  string     `json:"approver,omitempty"`
	Note      string     `json:"note,omitempty"`
}

type approvalDetail struct {
	approvalSummary
	Render       string `json:"render"`
	RenderSHA256 string `json:"render_sha256"`
}

func summarize(e approvals.Entry) approvalSummary {
	s := approvalSummary{
		ID:        e.ID,
		State:     string(e.State),
		Profile:   e.Profile,
		Listener:  e.Info.Listener,
		Principal: e.Info.Principal,
		Method:    e.Info.Method,
		Path:      e.Info.Path,
		Rule:      e.Info.Rule,
		OverLimit: e.Info.OverLimit,
		Flags:     append([]string{}, e.Info.Flags...),
		Created:   e.Created,
		Expires:   e.Expires,
		Approver:  e.Approver,
		Note:      e.Note,
	}
	if !e.Decided.IsZero() {
		d := e.Decided
		s.Decided = &d
	}
	return s
}

func (h *approvalsHandler) list(w http.ResponseWriter, r *http.Request) {
	var states []approvals.State
	switch r.URL.Query().Get("state") {
	case "", "pending":
		states = []approvals.State{approvals.StatePending}
	case "approved":
		states = []approvals.State{approvals.StateApproved}
	case "denied":
		states = []approvals.State{approvals.StateDenied}
	case "all":
	default:
		h.refuse(w, r, http.StatusBadRequest, "admin_approval_bad_state", "state must be pending, approved, denied or all")
		return
	}
	entries := h.reg.List(states...)
	out := make([]approvalSummary, 0, len(entries))
	for _, e := range entries {
		out = append(out, summarize(e))
	}
	h.write(w, r, http.StatusOK, map[string]any{"approvals": out})
}

func (h *approvalsHandler) show(w http.ResponseWriter, r *http.Request, id string) {
	if !validApprovalID(id) {
		h.refuse(w, r, http.StatusNotFound, "admin_approval_not_found", "no such approval")
		return
	}
	e, err := h.reg.Get(id)
	if err != nil {
		h.registryError(w, r, err)
		return
	}
	if who, label, ok := approverFrom(r); ok && h.firstView(e.ID, label) {
		h.record(r, logging.ApprovalStepViewed, e, who)
		h.logger.InfoContext(r.Context(), "approval viewed", "approval_id", e.ID, "approver", label)
	}
	h.write(w, r, http.StatusOK, approvalDetail{
		approvalSummary: summarize(e),
		Render:          string(e.Render),
		RenderSHA256:    e.RenderSHA256,
	})
}

// firstView reports whether this approver has not yet viewed the ask.
func (h *approvalsHandler) firstView(id, approver string) bool {
	key := id + "|" + approver
	h.viewMu.Lock()
	defer h.viewMu.Unlock()
	if _, ok := h.viewed[key]; ok {
		return false
	}
	if len(h.viewed) >= maxViewedKeys {
		clear(h.viewed)
	}
	h.viewed[key] = struct{}{}
	return true
}

type decisionRequest struct {
	Decision string `json:"decision"`
	Seen     string `json:"seen"`
	Note     string `json:"note"`
	Remember bool   `json:"remember"`
}

func (h *approvalsHandler) decide(w http.ResponseWriter, r *http.Request, id string) {
	if !validApprovalID(id) {
		h.refuse(w, r, http.StatusNotFound, "admin_approval_not_found", "no such approval")
		return
	}
	who, label, ok := approverFrom(r)
	if !ok {
		h.refuse(w, r, http.StatusForbidden, "admin_approval_unidentified", "the approver could not be identified from the connection")
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		h.refuse(w, r, http.StatusUnsupportedMediaType, "admin_approval_content_type", "Content-Type must be application/json")
		return
	}

	var req decisionRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxApprovalDecisionBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			h.refuse(w, r, http.StatusRequestEntityTooLarge, "admin_body_too_large", "request body too large")
			return
		}
		h.refuse(w, r, http.StatusBadRequest, "admin_approval_bad_body", "request body is not a valid decision")
		return
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		h.refuse(w, r, http.StatusBadRequest, "admin_approval_bad_body", "request body is not a valid decision")
		return
	}

	decision := "deny"
	step := logging.ApprovalStepDenied
	switch req.Decision {
	case "approve":
		decision = "approve"
		step = logging.ApprovalStepApproved
	case "deny":
	default:
		h.refuse(w, r, http.StatusBadRequest, "admin_approval_bad_decision", `decision must be "approve" or "deny"`)
		return
	}
	if msg := checkNote(req.Note); msg != "" {
		h.refuse(w, r, http.StatusBadRequest, "admin_approval_bad_note", msg)
		return
	}
	approve := decision == "approve"
	if approve && req.Seen == "" {
		h.refuse(w, r, http.StatusUnprocessableEntity, "admin_approval_seen_required", "seen must carry the render_sha256 of the rendering you reviewed")
		return
	}

	sink := h.audit
	auditOn := sink != nil && sink.Enabled()
	var attempt *logging.ApprovalAudit
	entry, err := h.reg.Decide(id, approvals.Decision{
		Approve:  approve,
		Seen:     req.Seen,
		Approver: label,
		Note:     req.Note,
		Precommit: func(e approvals.Entry) error {
			if !auditOn || !approve {
				return nil
			}
			rec := h.decisionRecord(r, logging.ApprovalStepApproveAttempted, e, who, req)
			attempt = &rec
			// Wait for the writer before approving. The registry rechecks the
			// ask and the policy epoch after the writer acknowledges this attempt.
			ctx, cancel := context.WithTimeout(r.Context(), approvalAuditAckTimeout)
			defer cancel()
			if err := sink.RecordAcked(ctx, rec); err != nil {
				h.logger.WarnContext(r.Context(), "approval audit write was not acknowledged", "approval_id", e.ID, "error", err)
				return errAuditNotAccepted
			}
			return nil
		},
	})
	if err != nil {
		if attempt != nil {
			attempt.Step = logging.ApprovalStepApproveFailed
			attempt.Reason = "decision_not_committed"
			if errors.Is(err, errAuditNotAccepted) {
				attempt.Reason = "audit_unavailable"
			}
			sink.Record(*attempt)
			h.logger.InfoContext(r.Context(), "approval attempt failed", "approval_id", attempt.ApprovalID, "reason", attempt.Reason)
		}
		h.registryError(w, r, err)
		return
	}
	if auditOn {
		sink.Record(h.decisionRecord(r, step, entry, who, req))
	}
	h.logger.InfoContext(r.Context(), "approval decided",
		"approval_id", entry.ID, "decision", decision, "approver", label, "profile", entry.Profile)
	resp := decidedResponse{approvalSummary: summarize(entry)}
	if approve && req.Remember {
		resp.Suggestion = h.remember(r, entry, who, req)
	}
	h.write(w, r, http.StatusOK, resp)
}

// decidedResponse is the body of a decision. Suggestion is present only when
// an approval asked to be remembered.
type decidedResponse struct {
	approvalSummary
	Suggestion *suggestionView `json:"suggestion,omitempty"`
}

// suggestionView is the rule suggestion in a decision response. It carries a
// snippet or the reason there is none, never both.
type suggestionView struct {
	Snippet string `json:"snippet,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// remember builds the suggestion for an approval that is already committed.
// It writes no config. A suggestion that exists gets a rule_suggested audit
// record. One that cannot be made never undoes the approval.
func (h *approvalsHandler) remember(r *http.Request, e approvals.Entry, who *logging.ApprovalApprover, req decisionRequest) *suggestionView {
	if h.suggest == nil {
		return &suggestionView{Reason: "no safe suggestion: rule suggestions are not available here"}
	}
	s := h.suggest(e)
	if s.Snippet == "" {
		reason := s.Reason
		if reason == "" {
			reason = "no safe suggestion"
		}
		return &suggestionView{Reason: reason}
	}
	if h.audit != nil && h.audit.Enabled() {
		rec := h.decisionRecord(r, logging.ApprovalStepRuleSuggested, e, who, req)
		rec.SuggestedPath = s.Path
		h.audit.Record(rec)
	}
	h.logger.InfoContext(r.Context(), "approval rule suggested", "approval_id", e.ID, "profile", e.Profile, "rule", e.Info.Rule)
	return &suggestionView{Snippet: s.Snippet}
}

func (h *approvalsHandler) decisionRecord(r *http.Request, step string, e approvals.Entry, who *logging.ApprovalApprover, req decisionRequest) logging.ApprovalAudit {
	rec := ApprovalAuditRecord(step, e)
	rec.RequestID = r.Header.Get("X-Request-Id")
	rec.Approver = who
	rec.Note = req.Note
	rec.Remember = req.Remember && step != logging.ApprovalStepDenied
	return rec
}

// record writes a best-effort audit record for a step that does not gate
// anything.
func (h *approvalsHandler) record(r *http.Request, step string, e approvals.Entry, who *logging.ApprovalApprover) {
	if h.audit == nil || !h.audit.Enabled() {
		return
	}
	rec := ApprovalAuditRecord(step, e)
	rec.RequestID = r.Header.Get("X-Request-Id")
	rec.Approver = who
	h.audit.Record(rec)
}

func (h *approvalsHandler) registryError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, errAuditNotAccepted):
		w.Header().Set("Retry-After", "1")
		h.refuse(w, r, http.StatusServiceUnavailable, "admin_approval_audit_unavailable",
			"the audit writer did not acknowledge the attempt, so no approval was committed")
	case errors.Is(err, approvals.ErrNotFound):
		h.refuse(w, r, http.StatusNotFound, "admin_approval_not_found", "no such approval")
	case errors.Is(err, approvals.ErrNotPending), errors.Is(err, approvals.ErrExpired), errors.Is(err, approvals.ErrCancelled):
		h.refuse(w, r, http.StatusConflict, "admin_approval_not_pending", "the approval is already decided, expired or canceled")
	case errors.Is(err, approvals.ErrSeenMismatch):
		h.refuse(w, r, http.StatusUnprocessableEntity, "admin_approval_seen_mismatch", "seen does not match the rendering. Fetch it again and review it")
	case errors.Is(err, approvals.ErrInvalid):
		h.refuse(w, r, http.StatusBadRequest, "admin_approval_invalid", "invalid decision")
	case errors.Is(err, approvals.ErrClosed):
		h.refuse(w, r, http.StatusServiceUnavailable, "admin_approval_closed", "approvals are shutting down")
	default:
		h.logger.ErrorContext(r.Context(), "admin approvals: unexpected registry error", "error", err)
		h.refuse(w, r, http.StatusInternalServerError, "admin_approval_error", "internal error")
	}
}

func (h *approvalsHandler) write(w http.ResponseWriter, r *http.Request, status int, v any) {
	if err := httpjson.Write(w, status, v); err != nil {
		h.logger.WarnContext(r.Context(), "admin approvals: failed to encode response", "error", err)
	}
}

// checkNote returns why a note is refused, or "" when it is fine. A note is the
// operator's own words, stored as given, so it is held to printable text.
func checkNote(note string) string {
	if len(note) > approvals.MaxNoteBytes {
		return fmt.Sprintf("note is over %d bytes", approvals.MaxNoteBytes)
	}
	if !utf8.ValidString(note) {
		return "note is not valid UTF-8"
	}
	for _, c := range note {
		if unicode.IsControl(c) {
			return "note must not contain control characters"
		}
	}
	return ""
}

// approverFrom identifies who is on the other end of the admin connection from
// the transport alone: a verified client certificate on a mutual TLS listener,
// or the kernel-reported peer credentials on a unix socket. Nothing a client
// sends in a header or body is trusted. ok is false when neither exists, and
// the caller then refuses the decision.
func approverFrom(r *http.Request) (*logging.ApprovalApprover, string, bool) {
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0 {
		cert := r.TLS.PeerCertificates[0]
		sum := sha256.Sum256(cert.Raw)
		fp := hex.EncodeToString(sum[:])
		return &logging.ApprovalApprover{
			Kind:        "mtls",
			CertSubject: cert.Subject.String(),
			CertSHA256:  fp,
			RemoteAddr:  r.RemoteAddr,
		}, clip("mtls:sha256:"+fp, maxApproverLabelBytes), true
	}
	if creds, ok := inbound.PeerCredentialsFromContext(r.Context()); ok {
		uid, gid := creds.UID, creds.GID
		who := &logging.ApprovalApprover{Kind: "unix_peer", UID: &uid, GID: &gid, RemoteAddr: r.RemoteAddr}
		label := fmt.Sprintf("unix:uid=%d,gid=%d", uid, gid)
		if creds.PID > 0 {
			pid := creds.PID
			who.PID = &pid
			label = fmt.Sprintf("unix:uid=%d,gid=%d,pid=%d", uid, gid, pid)
		}
		return who, label, true
	}
	return nil, "", false
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
