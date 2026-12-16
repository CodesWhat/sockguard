package admin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// recordingAuditor is an ApprovalAuditor that keeps what it is given and can
// be told to refuse.
type recordingAuditor struct {
	mu       sync.Mutex
	enabled  bool
	refuse   bool
	records  []logging.ApprovalAudit
	afterAck func()
}

func (a *recordingAuditor) Enabled() bool { return a.enabled }

func (a *recordingAuditor) Record(rec logging.ApprovalAudit) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.refuse {
		return false
	}
	a.records = append(a.records, rec)
	return true
}

func (a *recordingAuditor) RecordAcked(_ context.Context, rec logging.ApprovalAudit) error {
	if !a.Record(rec) {
		return logging.ErrApprovalAuditNotWritten
	}
	if a.afterAck != nil {
		a.afterAck()
	}
	return nil
}

func (a *recordingAuditor) steps() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]string, len(a.records))
	for i, r := range a.records {
		out[i] = r.Step
	}
	return out
}

type approvalsFixture struct {
	reg     *approvals.Registry
	audit   *recordingAuditor
	handler http.Handler
	n       byte
}

func newApprovalsFixture(t *testing.T) *approvalsFixture {
	t.Helper()
	reg, err := approvals.New(approvals.Config{
		AskTTL:               time.Minute,
		GrantTTL:             time.Minute,
		MaxPendingPerProfile: 8,
		MaxNewPerHour:        100,
		JanitorInterval:      -1,
	})
	if err != nil {
		t.Fatalf("approvals.New: %v", err)
	}
	t.Cleanup(reg.Close)
	f := &approvalsFixture{reg: reg, audit: &recordingAuditor{enabled: true}}
	terminal := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) })
	f.handler = NewApprovalsInterceptor(ApprovalsOptions{
		Registry: reg,
		Audit:    f.audit,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})(terminal)
	return f
}

func (f *approvalsFixture) ask(t *testing.T) approvals.Entry {
	t.Helper()
	f.n++
	var d approvals.Digest
	d[0] = f.n
	e, _, err := f.reg.Insert(approvals.NewAsk{
		Fingerprint: approvals.Fingerprint{Epoch: f.reg.Epoch(), Digest: d},
		Profile:     "ci",
		Render:      []byte("sockguard approval request\nmethod POST\n\nleaves:\n  Image = alpine\n"),
		Info: approvals.Info{
			Listener: "default", Principal: "uid:1000", RequestID: "req-1", Method: "POST",
			Path: "/containers/create", Rule: 3, Flags: []string{"privileged"},
		},
	})
	if err != nil {
		t.Fatalf("Insert: %v", err)
	}
	return e
}

type reqOpt func(*http.Request)

func withHeader(k, v string) reqOpt { return func(r *http.Request) { r.Header.Set(k, v) } }

func asUnixPeer(uid, gid uint32, pid int32) reqOpt {
	return func(r *http.Request) {
		*r = *r.WithContext(inbound.WithPeerCredentials(r.Context(), inbound.PeerCredentials{UID: uid, GID: gid, PID: pid}))
	}
}

func (f *approvalsFixture) do(method, target, body string, opts ...reqOpt) *httptest.ResponseRecorder {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, target, rdr)
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/json")
	}
	asUnixPeer(1000, 100, 4242)(r)
	for _, o := range opts {
		o(r)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, r)
	return rec
}

func decision(decision, seen string) string {
	b, _ := json.Marshal(map[string]any{"decision": decision, "seen": seen, "note": "ok by me"})
	return string(b)
}

func decodeInto(t *testing.T, rec *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
}

func TestApprovalsListShowsEnvelopeOnly(t *testing.T) {
	f := newApprovalsFixture(t)
	e := f.ask(t)

	rec := f.do(http.MethodGet, "/admin/approvals", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "alpine") || strings.Contains(rec.Body.String(), `"render"`) {
		t.Fatalf("list leaked rendering content: %s", rec.Body.String())
	}
	var out struct {
		Approvals []approvalSummary `json:"approvals"`
	}
	decodeInto(t, rec, &out)
	if len(out.Approvals) != 1 || out.Approvals[0].ID != e.ID || out.Approvals[0].State != "pending" ||
		out.Approvals[0].Path != "/containers/create" || len(out.Approvals[0].Flags) != 1 {
		t.Fatalf("list = %+v", out.Approvals)
	}

	for _, tc := range []struct {
		state string
		want  int
		code  int
	}{
		{"pending", 1, 200}, {"approved", 0, 200}, {"denied", 0, 200}, {"all", 1, 200}, {"bogus", 0, 400},
	} {
		rec := f.do(http.MethodGet, "/admin/approvals?state="+tc.state, "")
		if rec.Code != tc.code {
			t.Fatalf("state=%s status = %d, want %d", tc.state, rec.Code, tc.code)
		}
		if tc.code != 200 {
			continue
		}
		var got struct {
			Approvals []approvalSummary `json:"approvals"`
		}
		decodeInto(t, rec, &got)
		if len(got.Approvals) != tc.want {
			t.Fatalf("state=%s listed %d, want %d", tc.state, len(got.Approvals), tc.want)
		}
	}
}

func TestApprovalsShowReturnsRenderingAndAuditsFirstViewPerApprover(t *testing.T) {
	f := newApprovalsFixture(t)
	e := f.ask(t)

	for i := 0; i < 2; i++ {
		rec := f.do(http.MethodGet, "/admin/approvals/"+e.ID, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("show = %d %s", rec.Code, rec.Body.String())
		}
		var got approvalDetail
		decodeInto(t, rec, &got)
		if got.RenderSHA256 != e.RenderSHA256 || !strings.Contains(got.Render, "Image = alpine") {
			t.Fatalf("show body = %+v", got)
		}
	}
	if got := f.audit.steps(); len(got) != 1 || got[0] != "viewed" {
		t.Fatalf("two views by one approver audited %v, want one viewed", got)
	}
	// A different approver is a first view of their own.
	f.do(http.MethodGet, "/admin/approvals/"+e.ID, "", asUnixPeer(1001, 100, 7))
	if got := f.audit.steps(); len(got) != 2 {
		t.Fatalf("second approver audited %v, want 2 viewed records", got)
	}
	if rec := f.do(http.MethodGet, "/admin/approvals/"+strings.Repeat("a", 32), ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown id = %d, want 404", rec.Code)
	}
	if rec := f.do(http.MethodGet, "/admin/approvals/NOT-HEX", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("malformed id = %d, want 404", rec.Code)
	}
}

func TestApprovalsApproveRecordsApproverAndAuditsOnce(t *testing.T) {
	f := newApprovalsFixture(t)
	e := f.ask(t)

	rec := f.do(http.MethodPost, "/admin/approvals/"+e.ID, decision("approve", e.RenderSHA256))
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body.String())
	}
	got, err := f.reg.Get(e.ID)
	if err != nil || got.State != approvals.StateApproved {
		t.Fatalf("entry = %+v, %v", got, err)
	}
	if got.Approver != "unix:uid=1000,gid=100,pid=4242" || got.Note != "ok by me" {
		t.Fatalf("approver %q note %q", got.Approver, got.Note)
	}
	if steps := f.audit.steps(); !slices.Equal(steps, []string{"approve_attempted", "approved"}) {
		t.Fatalf("audit steps = %v, want one attempt and one committed approval", steps)
	}
	rec0 := f.audit.records[1]
	if rec0.ApprovalID != e.ID || rec0.RenderSHA256 != e.RenderSHA256 || rec0.Path != "/containers/create" ||
		rec0.Approver == nil || rec0.Approver.UID == nil || *rec0.Approver.UID != 1000 || rec0.Approver.Kind != "unix_peer" ||
		rec0.Note != "ok by me" || rec0.OriginRequestID != "req-1" {
		t.Fatalf("audit record = %+v", rec0)
	}

	// A second decision is a conflict and adds no audit record.
	for _, d := range []string{decision("approve", e.RenderSHA256), decision("deny", "")} {
		if rec := f.do(http.MethodPost, "/admin/approvals/"+e.ID, d); rec.Code != http.StatusConflict {
			t.Fatalf("second decision = %d, want 409", rec.Code)
		}
	}
	if steps := f.audit.steps(); len(steps) != 2 {
		t.Fatalf("a refused decision was audited: %v", steps)
	}
}

func TestApprovalsAuditDistinguishesCancellationAfterAcknowledgment(t *testing.T) {
	f := newApprovalsFixture(t)
	e := f.ask(t)
	f.audit.afterAck = func() {
		if err := f.reg.ActivateEpoch(f.reg.ReserveEpoch()); err != nil {
			t.Fatal(err)
		}
	}

	rec := f.do(http.MethodPost, "/admin/approvals/"+e.ID, decision("approve", e.RenderSHA256))
	if rec.Code != http.StatusConflict {
		t.Fatalf("approve = %d, want 409 after the epoch changes", rec.Code)
	}
	if steps := f.audit.steps(); !slices.Equal(steps, []string{"approve_attempted", "approve_failed"}) {
		t.Fatalf("audit steps = %v, want an attempted and a failed approval", steps)
	}
	if reason := f.audit.records[1].Reason; reason != "decision_not_committed" {
		t.Fatalf("failed approval reason = %q, want decision_not_committed", reason)
	}
}

func TestApprovalsApproveNeedsTheRenderingDigest(t *testing.T) {
	f := newApprovalsFixture(t)
	e := f.ask(t)
	for name, seen := range map[string]string{
		"missing": "",
		"wrong":   strings.Repeat("0", 64),
		"short":   e.RenderSHA256[:10],
	} {
		rec := f.do(http.MethodPost, "/admin/approvals/"+e.ID, decision("approve", seen))
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("%s seen = %d %s, want 422", name, rec.Code, rec.Body.String())
		}
		if got, _ := f.reg.Get(e.ID); got.State != approvals.StatePending {
			t.Fatalf("%s seen left the ask %s, want pending", name, got.State)
		}
	}
	if steps := f.audit.steps(); len(steps) != 0 {
		t.Fatalf("a rejected approval was audited: %v", steps)
	}
}

func TestApprovalsDenyNeedsNoDigestAndIsAudited(t *testing.T) {
	f := newApprovalsFixture(t)
	e := f.ask(t)
	if rec := f.do(http.MethodPost, "/admin/approvals/"+e.ID, decision("deny", "")); rec.Code != http.StatusOK {
		t.Fatalf("deny = %d %s", rec.Code, rec.Body.String())
	}
	if steps := f.audit.steps(); len(steps) != 1 || steps[0] != "denied" {
		t.Fatalf("audit steps = %v", steps)
	}
	if got, _ := f.reg.Get(e.ID); got.State != approvals.StateDenied {
		t.Fatalf("state = %s", got.State)
	}
}

func TestApprovalsApproveFailsClosedWhenAuditRefuses(t *testing.T) {
	f := newApprovalsFixture(t)
	e := f.ask(t)
	f.audit.refuse = true

	rec := f.do(http.MethodPost, "/admin/approvals/"+e.ID, decision("approve", e.RenderSHA256))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("approve with a refusing audit sink = %d %s, want 503", rec.Code, rec.Body.String())
	}
	if got, _ := f.reg.Get(e.ID); got.State != approvals.StatePending {
		t.Fatalf("state = %s, want the ask still pending", got.State)
	}

	// Once the sink takes records again the same ask can be approved.
	f.audit.refuse = false
	if rec := f.do(http.MethodPost, "/admin/approvals/"+e.ID, decision("approve", e.RenderSHA256)); rec.Code != http.StatusOK {
		t.Fatalf("retry = %d %s", rec.Code, rec.Body.String())
	}
}

func TestApprovalsDenyIsBestEffortWhenAuditRefuses(t *testing.T) {
	f := newApprovalsFixture(t)
	e := f.ask(t)
	f.audit.refuse = true
	if rec := f.do(http.MethodPost, "/admin/approvals/"+e.ID, decision("deny", "")); rec.Code != http.StatusOK {
		t.Fatalf("deny = %d, want 200: a denial never needs the audit record", rec.Code)
	}
}

func TestApprovalsApproveWithoutAuditSinkProceeds(t *testing.T) {
	f := newApprovalsFixture(t)
	f.audit.enabled = false
	e := f.ask(t)
	if rec := f.do(http.MethodPost, "/admin/approvals/"+e.ID, decision("approve", e.RenderSHA256)); rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body.String())
	}
	if steps := f.audit.steps(); len(steps) != 0 {
		t.Fatalf("audited with no sink: %v", steps)
	}
}

func TestApprovalsDecisionOnDeadAsks(t *testing.T) {
	f := newApprovalsFixture(t)
	e := f.ask(t)
	if err := f.reg.ActivateEpoch(f.reg.ReserveEpoch()); err != nil {
		t.Fatalf("ActivateEpoch: %v", err)
	}
	// The ask was canceled by the reload: deciding it is a conflict, never an
	// approval of a request from the old policy.
	if rec := f.do(http.MethodPost, "/admin/approvals/"+e.ID, decision("approve", e.RenderSHA256)); rec.Code != http.StatusConflict {
		t.Fatalf("approve of a canceled ask = %d, want 409", rec.Code)
	}
	if rec := f.do(http.MethodPost, "/admin/approvals/"+strings.Repeat("b", 32), decision("deny", "")); rec.Code != http.StatusNotFound {
		t.Fatalf("decision on an unknown id = %d, want 404", rec.Code)
	}
}

func TestApprovalsRefusesCrossSiteAndWrongContentType(t *testing.T) {
	f := newApprovalsFixture(t)
	e := f.ask(t)
	body := decision("approve", e.RenderSHA256)
	target := "/admin/approvals/" + e.ID

	for name, opt := range map[string]reqOpt{
		"cross-site fetch metadata": withHeader("Sec-Fetch-Site", "cross-site"),
		"same-site fetch metadata":  withHeader("Sec-Fetch-Site", "same-site"),
		"foreign origin":            withHeader("Origin", "https://evil.example"),
		"null origin":               withHeader("Origin", "null"),
	} {
		if rec := f.do(http.MethodPost, target, body, opt); rec.Code != http.StatusForbidden {
			t.Fatalf("%s = %d, want 403", name, rec.Code)
		}
		if rec := f.do(http.MethodGet, "/admin/approvals", "", opt); rec.Code != http.StatusForbidden {
			t.Fatalf("GET with %s = %d, want 403", name, rec.Code)
		}
	}
	// A same-origin browser request is allowed through the CSRF gate.
	if rec := f.do(http.MethodGet, "/admin/approvals", "", withHeader("Sec-Fetch-Site", "same-origin"), withHeader("Origin", "http://example.com")); rec.Code != http.StatusOK {
		t.Fatalf("same-origin = %d, want 200", rec.Code)
	}
	for _, ct := range []string{"text/plain", "application/x-www-form-urlencoded", "multipart/form-data", ""} {
		if rec := f.do(http.MethodPost, target, body, withHeader("Content-Type", ct)); rec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("Content-Type %q = %d, want 415", ct, rec.Code)
		}
	}
	if got, _ := f.reg.Get(e.ID); got.State != approvals.StatePending {
		t.Fatalf("a refused request changed the ask to %s", got.State)
	}
	if steps := f.audit.steps(); len(steps) != 0 {
		t.Fatalf("refused requests were audited as decisions: %v", steps)
	}
}

func TestApprovalsRefusesBadDecisionBodies(t *testing.T) {
	f := newApprovalsFixture(t)
	e := f.ask(t)
	target := "/admin/approvals/" + e.ID
	longNote, _ := json.Marshal(map[string]string{"decision": "deny", "note": strings.Repeat("x", 257)})
	ctlNote, _ := json.Marshal(map[string]string{"decision": "deny", "note": "a\x1b[31mb"})
	for name, body := range map[string]string{
		"not json":         "approve",
		"unknown field":    `{"decision":"deny","extra":1}`,
		"trailing data":    `{"decision":"deny"} {"decision":"approve"}`,
		"bad decision":     `{"decision":"maybe"}`,
		"empty decision":   `{}`,
		"note too long":    string(longNote),
		"control in note":  string(ctlNote),
		"oversize body":    `{"decision":"deny","note":"` + strings.Repeat("x", maxApprovalDecisionBytes) + `"}`,
		"wrong field type": `{"decision":"deny","remember":"yes"}`,
	} {
		rec := f.do(http.MethodPost, target, body)
		if rec.Code != http.StatusBadRequest && rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("%s = %d %s, want a 4xx refusal", name, rec.Code, rec.Body.String())
		}
	}
	if got, _ := f.reg.Get(e.ID); got.State != approvals.StatePending {
		t.Fatalf("a malformed decision changed the ask to %s", got.State)
	}
}

func TestApprovalsDecisionNeedsAnIdentifiedApprover(t *testing.T) {
	f := newApprovalsFixture(t)
	e := f.ask(t)
	// No peer credentials and no verified certificate: nothing says who this is.
	r := httptest.NewRequest(http.MethodPost, "/admin/approvals/"+e.ID, strings.NewReader(decision("deny", "")))
	r.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("anonymous decision = %d, want 403", rec.Code)
	}
	if got, _ := f.reg.Get(e.ID); got.State != approvals.StatePending {
		t.Fatalf("state = %s", got.State)
	}
}

func TestApprovalsApproverFromVerifiedCertificate(t *testing.T) {
	f := newApprovalsFixture(t)
	e := f.ask(t)
	cert := &x509.Certificate{Raw: []byte("der-bytes"), Subject: pkix.Name{CommonName: "alice"}}

	r := httptest.NewRequest(http.MethodPost, "/admin/approvals/"+e.ID, strings.NewReader(decision("approve", e.RenderSHA256)))
	r.Header.Set("Content-Type", "application/json")
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve over mTLS = %d %s", rec.Code, rec.Body.String())
	}
	rec0 := f.audit.records[0]
	if rec0.Approver == nil || rec0.Approver.Kind != "mtls" || rec0.Approver.CertSubject != "CN=alice" || len(rec0.Approver.CertSHA256) != 64 {
		t.Fatalf("approver = %+v", rec0.Approver)
	}
	if got, _ := f.reg.Get(e.ID); !strings.HasPrefix(got.Approver, "mtls:sha256:"+rec0.Approver.CertSHA256) {
		t.Fatalf("approver %q does not name the fingerprint", got.Approver)
	}

	// A certificate that was presented but not verified is not an identity.
	e2 := f.ask(t)
	r = httptest.NewRequest(http.MethodPost, "/admin/approvals/"+e2.ID, strings.NewReader(decision("deny", "")))
	r.Header.Set("Content-Type", "application/json")
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	rec = httptest.NewRecorder()
	f.handler.ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unverified certificate = %d, want 403", rec.Code)
	}
}

func TestApprovalsMethodsAndFallthrough(t *testing.T) {
	f := newApprovalsFixture(t)
	e := f.ask(t)
	if rec := f.do(http.MethodDelete, "/admin/approvals/"+e.ID, ""); rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, POST" {
		t.Fatalf("DELETE = %d Allow %q", rec.Code, rec.Header().Get("Allow"))
	}
	if rec := f.do(http.MethodPost, "/admin/approvals", `{}`); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST to the list = %d, want 405", rec.Code)
	}
	// Anything outside the fixed routes is left to the rest of the chain.
	for _, p := range []string{"/admin/approvals/" + e.ID + "/extra", "/admin/approvalsx", "/admin/other"} {
		if rec := f.do(http.MethodGet, p, ""); rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want the chain's 404", p, rec.Code)
		}
	}
	if rec := f.do(http.MethodGet, "/admin/approvals", ""); rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
}

// A real AuditLogger refuses a record when its queue is saturated, which is
// the condition the fail-closed approve exists for.
type loggerAuditor struct{ l *logging.AuditLogger }

func (a loggerAuditor) Enabled() bool                       { return true }
func (a loggerAuditor) Record(r logging.ApprovalAudit) bool { return a.l.RecordApproval(r) }
func (a loggerAuditor) RecordAcked(ctx context.Context, r logging.ApprovalAudit) error {
	return a.l.RecordApprovalAcked(ctx, r)
}

type blockedWriter struct {
	release chan struct{}
	sink    io.Writer
}

func (w blockedWriter) Write(p []byte) (int, error) {
	<-w.release
	if w.sink != nil {
		return w.sink.Write(p)
	}
	return len(p), nil
}

func TestApprovalsSaturatedAuditQueueRefusesApprove(t *testing.T) {
	release := make(chan struct{})
	logger := logging.NewAuditLogger(blockedWriter{release: release})
	t.Cleanup(func() {
		close(release)
		_ = logger.Close()
	})
	f := newApprovalsFixture(t)
	f.handler = NewApprovalsInterceptor(ApprovalsOptions{
		Registry: f.reg,
		Audit:    loggerAuditor{l: logger},
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})(http.NotFoundHandler())
	e := f.ask(t)

	// Fill the queue: the writer is stuck on the first record, so the rest
	// pile up until the logger refuses one.
	filled := false
	for i := 0; i < 5000; i++ {
		if !logger.RecordApproval(logging.ApprovalAudit{Step: "requested", ApprovalID: "filler"}) {
			filled = true
			break
		}
	}
	if !filled {
		t.Fatal("could not saturate the audit queue")
	}

	rec := f.do(http.MethodPost, "/admin/approvals/"+e.ID, decision("approve", e.RenderSHA256))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("approve with a saturated audit queue = %d %s, want 503", rec.Code, rec.Body.String())
	}
	if got, _ := f.reg.Get(e.ID); got.State != approvals.StatePending {
		t.Fatalf("state = %s, want pending", got.State)
	}
}

func TestApprovalAuditRecordNamesTheEnvelopeNotTheLeaves(t *testing.T) {
	f := newApprovalsFixture(t)
	e := f.ask(t)
	rec := ApprovalAuditRecord("requested", e)
	if rec.ApprovalID != e.ID || rec.RequestFingerprint != e.Fingerprint.String() || rec.RenderSHA256 != e.RenderSHA256 ||
		rec.Profile != "ci" || rec.Rule != 3 || rec.Principal != "uid:1000" || rec.OriginRequestID != "req-1" {
		t.Fatalf("record = %+v", rec)
	}
	if strings.Contains(strings.Join(rec.Flags, ","), "alpine") {
		t.Fatalf("record carries content: %+v", rec)
	}
}

func (f *approvalsFixture) withLogger(l *logging.AuditLogger) {
	f.handler = NewApprovalsInterceptor(ApprovalsOptions{
		Registry: f.reg,
		Audit:    loggerAuditor{l: l},
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})(http.NotFoundHandler())
}

// The writer has room in its queue but never finishes. An approval that only
// needed the record queued would commit here. It has to wait for the writer.
func TestApprovalsApproveWaitsForTheWriterNotTheQueue(t *testing.T) {
	prev := approvalAuditAckTimeout
	approvalAuditAckTimeout = 150 * time.Millisecond
	t.Cleanup(func() { approvalAuditAckTimeout = prev })

	release := make(chan struct{})
	var audit strings.Builder
	logger := logging.NewAuditLogger(blockedWriter{release: release, sink: &audit})
	finished := sync.OnceFunc(func() {
		close(release)
		_ = logger.Close()
	})
	t.Cleanup(finished)
	f := newApprovalsFixture(t)
	f.withLogger(logger)
	e := f.ask(t)

	rec := f.do(http.MethodPost, "/admin/approvals/"+e.ID, decision("approve", e.RenderSHA256))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("approve with a stuck audit writer = %d %s, want 503", rec.Code, rec.Body.String())
	}
	if got, _ := f.reg.Get(e.ID); got.State != approvals.StatePending {
		t.Fatalf("state = %s, want the ask still pending", got.State)
	}
	finished()
	var steps []string
	for line := range strings.Lines(audit.String()) {
		var event struct {
			Approval struct{ Step, Reason string }
		}
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatal(err)
		}
		steps = append(steps, event.Approval.Step)
		if event.Approval.Step == "approve_failed" && event.Approval.Reason != "audit_unavailable" {
			t.Fatalf("failed approval reason = %q, want audit_unavailable", event.Approval.Reason)
		}
	}
	if !slices.Equal(steps, []string{"approve_attempted", "approve_failed"}) {
		t.Fatalf("late audit steps = %v, want an attempted and a failed approval", steps)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestApprovalsApproveFailsClosedWhenTheSinkWriteFails(t *testing.T) {
	logger := logging.NewAuditLogger(failingWriter{})
	t.Cleanup(func() { _ = logger.Close() })
	f := newApprovalsFixture(t)
	f.withLogger(logger)
	e := f.ask(t)

	if rec := f.do(http.MethodPost, "/admin/approvals/"+e.ID, decision("approve", e.RenderSHA256)); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("approve with a failing sink = %d %s, want 503", rec.Code, rec.Body.String())
	}
	if got, _ := f.reg.Get(e.ID); got.State != approvals.StatePending {
		t.Fatalf("state = %s, want the ask still pending", got.State)
	}
}

func TestApprovalAuditRecordCarriesThePolicyVersionOfTheAsk(t *testing.T) {
	f := newApprovalsFixture(t)
	e, _, err := f.reg.Insert(approvals.NewAsk{
		Fingerprint: approvals.Fingerprint{Epoch: f.reg.Epoch(), Digest: approvals.Digest{9}},
		Profile:     "ci",
		Render:      []byte("x"),
		Info:        approvals.Info{Method: "POST", Path: "/containers/create", Rule: 1, PolicyVersion: 7},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := ApprovalAuditRecord("requested", e).PolicyVersion; got != 7 {
		t.Fatalf("PolicyVersion = %d, want 7", got)
	}
}

// With a healthy writer and the default acknowledgement timeout, an approval
// must commit. A zero timeout would expire the acknowledgement wait before the
// writer could answer and fail every audited approval closed.
func TestApprovalsApproveCommitsWithDefaultAckTimeout(t *testing.T) {
	if approvalAuditAckTimeout != 5*time.Second {
		t.Fatalf("approvalAuditAckTimeout = %s, want 5s", approvalAuditAckTimeout)
	}
	var audit strings.Builder
	logger := logging.NewAuditLogger(&audit)
	f := newApprovalsFixture(t)
	f.withLogger(logger)
	e := f.ask(t)

	rec := f.do(http.MethodPost, "/admin/approvals/"+e.ID, decision("approve", e.RenderSHA256))
	if rec.Code != http.StatusOK {
		t.Fatalf("approve with a healthy audit writer = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if got, _ := f.reg.Get(e.ID); got.State != approvals.StateApproved {
		t.Fatalf("state = %s, want approved", got.State)
	}
	_ = logger.Close()
	if !strings.Contains(audit.String(), "approve_attempted") {
		t.Fatalf("audit log lacks the approve_attempted record: %q", audit.String())
	}
}
