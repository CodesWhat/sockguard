package admin

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// deadlineLog1211 records every SetReadDeadline call the handler makes.
type deadlineLog1211 struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (d *deadlineLog1211) SetReadDeadline(t time.Time) error {
	d.deadlines = append(d.deadlines, t)
	return nil
}

// failingResponseWriter accepts headers but fails every body write.
type failingResponseWriter struct {
	*httptest.ResponseRecorder
}

func (failingResponseWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestMutationSurvivors1211ReadAdminBodyDeadline(t *testing.T) {
	tests := []struct {
		name          string
		timeout       time.Duration
		wantDeadlines int
	}{
		{"zero timeout sets no deadline", 0, 0},
		{"positive timeout sets and clears the deadline", time.Second, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := &deadlineLog1211{ResponseRecorder: httptest.NewRecorder()}
			r := httptest.NewRequest(http.MethodPost, "/admin/x", strings.NewReader("abc"))
			body, err := readAdminBody(w, r, 16, tt.timeout, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err != nil || string(body) != "abc" {
				t.Fatalf("body=%q err=%v", body, err)
			}
			if len(w.deadlines) != tt.wantDeadlines {
				t.Fatalf("SetReadDeadline calls = %d, want %d", len(w.deadlines), tt.wantDeadlines)
			}
			if tt.wantDeadlines == 2 {
				if w.deadlines[0].IsZero() || !w.deadlines[1].IsZero() {
					t.Fatalf("deadlines = %v, want a set then a cleared deadline", w.deadlines)
				}
				if until := time.Until(w.deadlines[0]); until <= tt.timeout/2 || until > tt.timeout+time.Second {
					t.Fatalf("deadline is %v from now, want about %v", until, tt.timeout)
				}
			}
		})
	}
}

func TestMutationSurvivors1211ApprovalsWriteLogsOnlyOnFailure(t *testing.T) {
	tests := []struct {
		name    string
		fail    bool
		wantLog bool
	}{
		{"encode failure is logged to the supplied logger", true, true},
		{"successful write logs nothing", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newApprovalsFixture(t)
			var buf bytes.Buffer
			handler := NewApprovalsInterceptor(ApprovalsOptions{
				Registry: f.reg,
				Audit:    f.audit,
				Logger:   slog.New(slog.NewTextHandler(&buf, nil)),
			})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
			r := httptest.NewRequest(http.MethodGet, "/admin/approvals", nil)
			var w http.ResponseWriter = httptest.NewRecorder()
			if tt.fail {
				w = failingResponseWriter{httptest.NewRecorder()}
			}
			handler.ServeHTTP(w, r)
			if got := strings.Contains(buf.String(), "failed to encode response"); got != tt.wantLog {
				t.Fatalf("logged=%v want %v; log=%q", got, tt.wantLog, buf.String())
			}
		})
	}
}

func TestMutationSurvivors1211ApprovalsRecordsApprovalIDOnMeta(t *testing.T) {
	f := newApprovalsFixture(t)
	e := f.ask(t)
	tests := []struct {
		name   string
		target string
		want   string
	}{
		{"valid id is stamped", "/admin/approvals/" + e.ID, e.ID},
		{"list has no id", "/admin/approvals", ""},
		{"invalid id is not stamped", "/admin/approvals/zz", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			meta := &logging.RequestMeta{}
			r := httptest.NewRequest(http.MethodGet, tt.target, nil)
			r = r.WithContext(logging.WithMeta(r.Context(), meta))
			f.handler.ServeHTTP(httptest.NewRecorder(), r)
			if meta.ApprovalID != tt.want {
				t.Fatalf("ApprovalID = %q, want %q", meta.ApprovalID, tt.want)
			}
		})
	}
}

func TestMutationSurvivors1211ValidApprovalID(t *testing.T) {
	tests := []struct {
		name string
		id   string
		want bool
	}{
		{"empty", "", false},
		{"one hex char", "a", true},
		{"letter then digit", "a0", true},
		{"digits only", "0123456789", true},
		{"all hex letters", "abcdef", true},
		{"just past f", "g", false},
		{"just below zero", "/", false},
		{"just past nine", ":", false},
		{"64 hex chars", strings.Repeat("a", 64), true},
		{"65 hex chars", strings.Repeat("a", 65), false},
		{"non hex", "zz", false},
		{"uppercase", "AB", false},
		{"hex then bad", "abz", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validApprovalID(tt.id); got != tt.want {
				t.Fatalf("validApprovalID(%q) = %v, want %v", tt.id, got, tt.want)
			}
		})
	}
}

func TestMutationSurvivors1211FirstViewResetsOnlyWhenFull(t *testing.T) {
	h := &approvalsHandler{viewed: make(map[string]struct{})}
	for i := 0; i < maxViewedKeys-1; i++ {
		h.viewed[string(rune('a'))+strings.Repeat("k", i%7)+"|"+time.Duration(i).String()] = struct{}{}
	}
	if len(h.viewed) != maxViewedKeys-1 {
		t.Fatalf("setup len = %d", len(h.viewed))
	}
	if !h.firstView("id", "who") {
		t.Fatal("first view should be new")
	}
	if len(h.viewed) != maxViewedKeys {
		t.Fatalf("below the cap nothing is dropped: len = %d, want %d", len(h.viewed), maxViewedKeys)
	}
	if !h.firstView("id2", "who") {
		t.Fatal("second view should be new")
	}
	if len(h.viewed) != 1 {
		t.Fatalf("at the cap the set resets: len = %d, want 1", len(h.viewed))
	}
	if h.firstView("id2", "who") {
		t.Fatal("repeat view must not be reported as new")
	}
	for len(h.viewed) < maxViewedKeys {
		h.viewed["pad|"+time.Duration(len(h.viewed)).String()] = struct{}{}
	}
	if h.firstView("id2", "who") {
		t.Fatal("repeat view with the cache full must not be reported as new")
	}
	if len(h.viewed) != maxViewedKeys {
		t.Fatalf("repeat view with the cache full must not reset the set: len = %d, want %d", len(h.viewed), maxViewedKeys)
	}
}

func TestMutationSurvivors1211CheckNoteLengthBoundary(t *testing.T) {
	tests := []struct {
		name    string
		note    string
		wantMsg bool
	}{
		{"exactly the cap", strings.Repeat("n", approvals.MaxNoteBytes), false},
		{"one over the cap", strings.Repeat("n", approvals.MaxNoteBytes+1), true},
		{"multibyte note under the byte cap", strings.Repeat("é", approvals.MaxNoteBytes/2), false},
		{"multibyte note over the byte cap but under it in runes", strings.Repeat("é", approvals.MaxNoteBytes/2+1), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := checkNote(tt.note) != ""; got != tt.wantMsg {
				t.Fatalf("checkNote refused = %v, want %v", got, tt.wantMsg)
			}
		})
	}
}

func TestMutationSurvivors1211ApproverFrom(t *testing.T) {
	t.Run("verified chain without peer certificates is not an mtls identity", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/admin/approvals", nil)
		r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{}}}
		who, label, ok := approverFrom(r)
		if ok || who != nil || label != "" {
			t.Fatalf("who=%v label=%q ok=%v, want none", who, label, ok)
		}
	})

	tests := []struct {
		name      string
		pid       int32
		wantLabel string
		wantPID   bool
	}{
		{"zero pid is omitted", 0, "unix:uid=7,gid=8", false},
		{"positive pid is recorded", 1, "unix:uid=7,gid=8,pid=1", true},
		{"larger pid is recorded", 4242, "unix:uid=7,gid=8,pid=4242", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/admin/approvals", nil)
			r = r.WithContext(inbound.WithPeerCredentials(r.Context(), inbound.PeerCredentials{UID: 7, GID: 8, PID: tt.pid}))
			who, label, ok := approverFrom(r)
			if !ok || label != tt.wantLabel {
				t.Fatalf("label=%q ok=%v, want %q", label, ok, tt.wantLabel)
			}
			if (who.PID != nil) != tt.wantPID {
				t.Fatalf("PID = %v, wantPID %v", who.PID, tt.wantPID)
			}
			if tt.wantPID && *who.PID != tt.pid {
				t.Fatalf("PID = %d, want %d", *who.PID, tt.pid)
			}
		})
	}
}

func policyDiffFixture(t *testing.T, opts PolicyDiffOptions) http.Handler {
	t.Helper()
	cfg := config.Defaults()
	opts.Path = "/admin/policy/diff"
	opts.Source = func() *PolicySnapshot { return &PolicySnapshot{Version: 1, Config: &cfg} }
	opts.Compare = func([]byte, *PolicySnapshot) PolicyDiffResponse { return PolicyDiffResponse{OK: true} }
	return NewPolicyDiffInterceptor(opts)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
}

func TestMutationSurvivors1211PolicyDiffDefaultsMaxRequestBytes(t *testing.T) {
	const defaultMax = 524288
	tests := []struct {
		name string
		size int
		want int
	}{
		{"body at the default cap is accepted", defaultMax, http.StatusOK},
		{"body one byte over the default cap is rejected", defaultMax + 1, http.StatusRequestEntityTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := policyDiffFixture(t, PolicyDiffOptions{})
			r := httptest.NewRequest(http.MethodPost, "/admin/policy/diff", strings.NewReader(strings.Repeat("x", tt.size)))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d", rec.Code, tt.want)
			}
		})
	}
}

func TestMutationSurvivors1211PolicyDiffDeadlineErrorMapping(t *testing.T) {
	tests := []struct {
		name    string
		timeout time.Duration
		want    int
	}{
		{"no timeout configured reports a plain read failure", 0, http.StatusBadRequest},
		{"timeout configured reports a body timeout", time.Second, http.StatusRequestTimeout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := policyDiffFixture(t, PolicyDiffOptions{MaxRequestBytes: 64, BodyReadTimeout: tt.timeout})
			r := httptest.NewRequest(http.MethodPost, "/admin/policy/diff", iotest.ErrReader(os.ErrDeadlineExceeded))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d", rec.Code, tt.want)
			}
		})
	}
}

func TestMutationSurvivors1211PolicyDiffLogsOnlyOnEncodeFailure(t *testing.T) {
	tests := []struct {
		name    string
		fail    bool
		wantLog bool
	}{
		{"encode failure is logged to the supplied logger", true, true},
		{"successful write logs nothing", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			handler := policyDiffFixture(t, PolicyDiffOptions{Logger: slog.New(slog.NewTextHandler(&buf, nil))})
			r := httptest.NewRequest(http.MethodPost, "/admin/policy/diff", strings.NewReader("ok"))
			var w http.ResponseWriter = httptest.NewRecorder()
			if tt.fail {
				w = failingResponseWriter{httptest.NewRecorder()}
			}
			handler.ServeHTTP(w, r.WithContext(context.Background()))
			if got := strings.Contains(buf.String(), "failed to encode response"); got != tt.wantLog {
				t.Fatalf("logged=%v want %v; log=%q", got, tt.wantLog, buf.String())
			}
		})
	}
}
