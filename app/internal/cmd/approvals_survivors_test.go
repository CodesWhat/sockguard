package cmd

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// startFakeApprovalsAdmin serves handler on a unix socket, standing in for an
// admin listener that answers with exactly what a test needs.
func startFakeApprovalsAdmin(t *testing.T, handler http.Handler) string {
	t.Helper()
	sock := shortSocketPath(t, "approvals-fake")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

// approvalsDecisionHandler shows one pending approval and answers the approve
// POST with decision.
func approvalsDecisionHandler(id string, decision map[string]any) http.Handler {
	const render = "POST /containers/create\n"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": id, "state": "pending", "render": render, "render_sha256": renderDigest(render),
				"expires": time.Now().Add(time.Minute),
			})
			return
		}
		_ = json.NewEncoder(w).Encode(decision)
	})
}

// approvals.go approve --remember: a decision with no usable suggestion says
// why. A missing suggestion and a suggestion with an empty reason both fall
// back to the generic words, and a reason the server gave is shown instead.
func TestKillApprovalsApproveRememberWithoutSnippet(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	tests := []struct {
		name       string
		suggestion any
		want       string
	}{
		{"no suggestion at all", nil, "no safe suggestion. The approval stands.\n"},
		{"suggestion with an empty reason", map[string]any{"snippet": "", "reason": ""}, "no safe suggestion. The approval stands.\n"},
		{"suggestion with a reason", map[string]any{"snippet": "", "reason": "the path is too broad."}, "the path is too broad. The approval stands.\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			decision := map[string]any{"id": id, "state": "approved", "expires": time.Now().Add(time.Minute)}
			if tt.suggestion != nil {
				decision["suggestion"] = tt.suggestion
			}
			sock := startFakeApprovalsAdmin(t, approvalsDecisionHandler(id, decision))
			out, err := runApprovalsCLI(t, sock, strings.NewReader(""), "approve", id, "--yes", "--remember")
			if err != nil {
				t.Fatalf("approve: %v\n%s", err, out)
			}
			if !strings.HasSuffix(out, tt.want) {
				t.Errorf("output = %q, want it to end with %q", out, tt.want)
			}
		})
	}
}

// approvals.go appendSnippet: a failed write is returned, not swallowed.
// /dev/full accepts an open and refuses every write.
func TestKillAppendSnippetReportsAFailedWrite(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("/dev/full is not available here")
	}
	if err := appendSnippet("/dev/full", "rules: []\n"); err == nil {
		t.Fatal("appendSnippet to a full device returned nil, want the write error")
	}
}

// approvals.go shortID: ids at or under 12 characters come back whole, longer
// ones are cut to 12.
func TestKillShortID(t *testing.T) {
	tests := []struct{ in, want string }{
		{"", ""},
		{"abc", "abc"},
		{"0123456789ab", "0123456789ab"},
		{"0123456789abc", "0123456789ab"},
		{"0123456789abcdef0123456789abcdef", "0123456789ab"},
	}
	for _, tt := range tests {
		if got := shortID(tt.in); got != tt.want {
			t.Errorf("shortID(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// approvals.go writeApprovalsTable: the FLAGS column is "-" without flags and
// the joined flags with them.
func TestKillApprovalsTableFlagsColumn(t *testing.T) {
	now := time.Unix(1000, 0)
	row := func(flags []string) []string {
		var buf bytes.Buffer
		list := []approvalView{{ID: "abc", State: "pending", Profile: "p", Method: "POST", Path: "/x", Flags: flags, Expires: now.Add(time.Minute)}}
		if err := writeApprovalsTable(&buf, list, false, now); err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
		if len(lines) != 2 {
			t.Fatalf("table = %q, want header and one row", buf.String())
		}
		return strings.Fields(lines[1])
	}
	if got := row(nil); got[len(got)-3] != "-" {
		t.Errorf("row without flags = %q, want a dash in FLAGS", got)
	}
	if got := row([]string{"privileged", "host_mount"}); got[len(got)-3] != "privileged,host_mount" {
		t.Errorf("row with flags = %q, want the joined flags in FLAGS", got)
	}
}

// approvals.go writeApprovalDetail: the approver and note lines show only when
// they are set.
func TestKillApprovalDetailOptionalLines(t *testing.T) {
	now := time.Unix(1000, 0)
	render := func(approver, note string) string {
		var buf bytes.Buffer
		d := approvalDetailView{Render: "body\n", RenderSHA256: "digest"}
		d.ID, d.State, d.Profile, d.Approver, d.Note = "abc", "approved", "p", approver, note
		if err := writeApprovalDetail(&buf, d, now); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}
	if got := render("", ""); strings.Contains(got, "decided by") || strings.Contains(got, "note ") {
		t.Errorf("detail without approver or note printed them:\n%s", got)
	}
	if got := render("scott", "checked"); !strings.Contains(got, "decided by scott\n") || !strings.Contains(got, "note     checked\n") {
		t.Errorf("detail with approver and note lacks them:\n%s", got)
	}
	if got := render("scott", ""); !strings.Contains(got, "decided by scott") || strings.Contains(got, "note ") {
		t.Errorf("approver only:\n%s", got)
	}
	if got := render("", "checked"); strings.Contains(got, "decided by") || !strings.Contains(got, "note     checked") {
		t.Errorf("note only:\n%s", got)
	}
}

// approvals.go relativeTime: an expiry equal to now has already run out.
func TestKillRelativeTimeAtTheBoundary(t *testing.T) {
	now := time.Unix(1000, 0)
	tests := []struct {
		name string
		at   time.Time
		want string
	}{
		{"exactly now", now, "expired"},
		{"under half a second away", now.Add(400 * time.Millisecond), "expired"},
		{"one second away", now.Add(time.Second), "in 1s"},
	}
	for _, tt := range tests {
		if got := relativeTime(tt.at, now); got != tt.want {
			t.Errorf("%s: relativeTime = %q, want %q", tt.name, got, tt.want)
		}
	}
}

// approvals.go call: an answer of exactly approvalsMaxResponse bytes is read
// whole, and one byte more is refused.
func TestKillApprovalsCallResponseSizeLimit(t *testing.T) {
	tests := []struct {
		name    string
		size    int
		wantErr string
	}{
		{"at the limit", approvalsMaxResponse, ""},
		{"one over the limit", approvalsMaxResponse + 1, "too large"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(bytes.Repeat([]byte("a"), tt.size))
			}))
			t.Cleanup(srv.Close)
			c := &approvalsClient{http: srv.Client(), baseURL: srv.URL, display: "test"}
			data, err := c.call(t.Context(), http.MethodGet, "/", nil)
			if tt.wantErr == "" {
				if err != nil || len(data) != tt.size {
					t.Fatalf("call = %d bytes, %v; want %d bytes", len(data), err, tt.size)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("call err = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

// approvals.go approvalsHTTPError: the server's message wins, and the status
// text stands in when it sent none.
func TestKillApprovalsHTTPErrorMessage(t *testing.T) {
	if got := approvalsHTTPError(http.StatusInternalServerError, []byte(`{"message":"disk on fire"}`)).Error(); got != "the admin listener answered HTTP 500: disk on fire" {
		t.Errorf("with message = %q", got)
	}
	if got := approvalsHTTPError(http.StatusInternalServerError, nil).Error(); got != "the admin listener answered HTTP 500: Internal Server Error" {
		t.Errorf("without message = %q", got)
	}
	if got := approvalsHTTPError(http.StatusConflict, []byte(`{"message":"already decided"}`)).Error(); got != "already decided (HTTP 409)" {
		t.Errorf("409 = %q", got)
	}
}
