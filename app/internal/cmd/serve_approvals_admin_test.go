package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/admin"
	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/metrics"
)

type approvalsAdminEnv struct {
	cfg         config.Config
	runtime     *serveRuntime
	main        http.Handler
	admin       http.Handler
	versioner   *admin.PolicyVersioner
	auditLogger *logging.AuditLogger
	auditBuf    *bytes.Buffer
}

func newApprovalsAdminEnv(t *testing.T, edit ...func(*config.Config)) *approvalsAdminEnv {
	t.Helper()
	cfg := approvalsTestConfig(t)
	cfg.Approvals.Wait = "0s"
	cfg.Admin.Enabled = true
	cfg.Admin.Listen.Socket = shortSocketPath(t, "approvals-admin")
	cfg.Log.Audit.Enabled = true
	for _, f := range edit {
		f(&cfg)
	}

	deps := newServeTestDeps()
	runtime, err := newServeRuntime(&cfg, newDiscardLogger(), deps)
	if err != nil {
		t.Fatalf("newServeRuntime: %v", err)
	}
	t.Cleanup(runtime.closeApprovals)

	env := &approvalsAdminEnv{cfg: cfg, runtime: runtime, versioner: admin.NewPolicyVersioner(), auditBuf: &bytes.Buffer{}}
	env.versioner.Update(admin.PolicySnapshot{Rules: 3})
	env.auditLogger = logging.NewAuditLogger(env.auditBuf)
	t.Cleanup(func() { _ = env.auditLogger.Close() })
	runtime.approvalAudit.bind(env.auditLogger, env.versioner)

	var teardown func()
	env.main, teardown, _ = buildServeHandlerChainWithRuntime(serveHandlerBuild{
		Cfg: &env.cfg, Logger: newDiscardLogger(), Rules: approvalsTestRules(t), Deps: deps, Runtime: runtime, Versioner: env.versioner,
	})
	t.Cleanup(teardown)
	env.admin = env.buildAdmin()
	return env
}

func (e *approvalsAdminEnv) buildAdmin() http.Handler {
	return buildAdminHandlerChain(&e.cfg, newDiscardLogger(), e.auditLogger, e.versioner, nil,
		withAdminApprovals(e.runtime.approvals, e.runtime.approvalAudit))
}

// approvalAuditRecords drains the audit logger and returns the approval
// records written so far.
func (e *approvalsAdminEnv) approvalAuditRecords(t *testing.T) []map[string]any {
	t.Helper()
	_ = e.auditLogger.Close()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(e.auditBuf.String()), "\n") {
		if line == "" {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("audit line %q: %v", line, err)
		}
		if ev["event_type"] == "approval" {
			out = append(out, ev)
		}
	}
	return out
}

func (e *approvalsAdminEnv) hold(t *testing.T) (status int, id string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"Image":"alpine"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.main.ServeHTTP(rec, req)
	var body struct {
		Approval struct {
			ID string `json:"id"`
		} `json:"approval"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec.Code, body.Approval.ID
}

func adminDo(h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	req = req.WithContext(inbound.WithPeerCredentials(req.Context(), inbound.PeerCredentials{UID: 501, GID: 20, PID: 99}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// A held request is asked on the main chain, decided on the admin chain, then
// forwarded once on retry, and every transition leaves exactly one approval
// audit record.
func TestApprovalLifecycleLeavesOneAuditRecordPerStep(t *testing.T) {
	env := newApprovalsAdminEnv(t)
	status, id := env.hold(t)
	if status != http.StatusForbidden || id == "" {
		t.Fatalf("first request = %d id %q, want 403 with an approval id", status, id)
	}

	rec := adminDo(env.admin, http.MethodGet, "/admin/approvals/"+id, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("show = %d %s", rec.Code, rec.Body.String())
	}
	var shown struct {
		RenderSHA256 string `json:"render_sha256"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &shown)

	body, _ := json.Marshal(map[string]string{"decision": "approve", "seen": shown.RenderSHA256, "note": "fine"})
	if rec := adminDo(env.admin, http.MethodPost, "/admin/approvals/"+id, string(body)); rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body.String())
	}

	if status, _ := env.hold(t); status != http.StatusOK {
		t.Fatalf("retry after approval = %d, want it forwarded", status)
	}
	// The grant is single use.
	if status, id2 := env.hold(t); status != http.StatusForbidden || id2 == "" || id2 == id {
		t.Fatalf("second retry = %d id %q, want a fresh ask", status, id2)
	}

	counts := map[string]int{}
	for _, ev := range env.approvalAuditRecords(t) {
		if ev["approval_id"] != id {
			continue
		}
		ap := ev["approval"].(map[string]any)
		counts[ap["step"].(string)]++
		if ap["render_sha256"] != shown.RenderSHA256 || ap["policy_version"] != float64(1) {
			t.Errorf("record %v lacks the digest or policy version", ap)
		}
		if ap["step"] == "approved" {
			if ev["actor_peer_uid"] != float64(501) || ap["note"] != "fine" {
				t.Errorf("approved record = %v, want the peer uid and note", ev)
			}
		}
	}
	want := map[string]int{"requested": 1, "viewed": 1, "approve_attempted": 1, "approved": 1, "consumed": 1}
	for step, n := range want {
		if counts[step] != n {
			t.Errorf("audit step %q written %d times, want %d (all: %v)", step, counts[step], n, counts)
		}
	}
	if len(counts) != len(want) {
		t.Errorf("unexpected steps in %v", counts)
	}
}

// The endpoints exist on the dedicated admin chain and nowhere else.
func TestApprovalEndpointsOnlyOnTheAdminChain(t *testing.T) {
	env := newApprovalsAdminEnv(t)

	for _, target := range []string{"/admin/approvals", "/admin/approvals/abcd"} {
		rec := httptest.NewRecorder()
		env.main.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		// The test rules allow every GET, so the request is forwarded to the
		// Docker stub (which answers "[]"). What matters is that no approval
		// handler answered it.
		if strings.Contains(rec.Body.String(), "approvals") || rec.Header().Get("Cache-Control") == "no-store" {
			t.Fatalf("main chain served %s: %d %s", target, rec.Code, rec.Body.String())
		}
	}

	// Approvals off: the admin chain has no such route either.
	off := buildAdminHandlerChain(&env.cfg, newDiscardLogger(), nil, env.versioner, nil)
	if rec := adminDo(off, http.MethodGet, "/admin/approvals", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("admin chain without approvals = %d, want 404", rec.Code)
	}
	if rec := adminDo(env.admin, http.MethodGet, "/admin/approvals", ""); rec.Code != http.StatusOK {
		t.Fatalf("admin chain = %d, want 200", rec.Code)
	}
}

// The registry belongs to the process, so rebuilding the admin chain on a
// reload keeps every ask.
func TestApprovalRegistrySurvivesAdminChainRebuild(t *testing.T) {
	env := newApprovalsAdminEnv(t)
	_, id := env.hold(t)
	rebuilt := env.buildAdmin()

	rec := adminDo(rebuilt, http.MethodGet, "/admin/approvals?state=pending", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), id) {
		t.Fatalf("list on the rebuilt chain = %d %s, want the ask %s", rec.Code, rec.Body.String(), id)
	}
}

// An approval is decided over a real unix socket, and the audit record names
// the kernel-reported peer.
func TestApprovalDecisionOverUnixSocketRecordsPeerUID(t *testing.T) {
	env := newApprovalsAdminEnv(t)
	_, id := env.hold(t)
	entry, err := env.runtime.approvals.Get(id)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	sock := shortSocketPath(t, "approvals-ctl")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := newAdminHTTPServer(env.admin)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}

	body, _ := json.Marshal(map[string]string{"decision": "approve", "seen": entry.RenderSHA256})
	resp, err := client.Post("http://sockguard/admin/approvals/"+id, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve over the socket = %d", resp.StatusCode)
	}

	var found bool
	for _, ev := range env.approvalAuditRecords(t) {
		ap := ev["approval"].(map[string]any)
		if ap["step"] != "approved" {
			continue
		}
		found = true
		if ev["actor_peer_uid"] != float64(os.Getuid()) || ap["approver"].(map[string]any)["kind"] != "unix_peer" {
			t.Fatalf("approved record = %v, want peer uid %d", ev, os.Getuid())
		}
	}
	if !found {
		t.Fatal("no approved audit record")
	}
}

// A saturated audit queue means approve returns 503 and the ask stays pending.
func TestApprovalApproveFailsClosedOnSaturatedAudit(t *testing.T) {
	env := newApprovalsAdminEnv(t)
	_, id := env.hold(t)
	entry, _ := env.runtime.approvals.Get(id)

	release := make(chan struct{})
	blocked := logging.NewAuditLogger(blockedWriter{release: release})
	t.Cleanup(func() {
		close(release)
		_ = blocked.Close()
	})
	env.runtime.approvalAudit.bind(blocked, env.versioner)
	for i := 0; i < 5000 && blocked.RecordApproval(logging.ApprovalAudit{Step: "requested", ApprovalID: "filler"}); i++ {
	}

	body, _ := json.Marshal(map[string]string{"decision": "approve", "seen": entry.RenderSHA256})
	rec := adminDo(env.admin, http.MethodPost, "/admin/approvals/"+id, string(body))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("approve = %d %s, want 503", rec.Code, rec.Body.String())
	}
	if got, _ := env.runtime.approvals.Get(id); got.State != approvals.StatePending {
		t.Fatalf("state = %s, want pending", got.State)
	}
}

type blockedWriter struct{ release chan struct{} }

func (w blockedWriter) Write(p []byte) (int, error) {
	<-w.release
	return len(p), nil
}

func TestAdminRouteClassifierLabelsApprovalRoutes(t *testing.T) {
	cfg := config.Defaults()
	r := func(p string) *http.Request { return httptest.NewRequest(http.MethodGet, p, nil) }

	off := adminRouteClassifier(&cfg)
	if got := off(r("/admin/approvals/abc")); got != "unknown" {
		t.Fatalf("approvals off: label %q, want unknown", got)
	}

	cfg.Approvals.Enabled = true
	on := adminRouteClassifier(&cfg)
	for target, want := range map[string]string{
		"/admin/approvals":         "/admin/approvals",
		"/admin/approvals/":        "/admin/approvals",
		"/admin/approvals/abc123":  "/admin/approvals/{id}",
		"/admin/approvals/ffff/..": "/admin/approvals",
		"/admin/validate":          cfg.Admin.Path,
		"/nope":                    "unknown",
	} {
		if got := on(r(target)); got != want {
			t.Errorf("label(%q) = %q, want %q", target, got, want)
		}
	}
}

func TestWarnIfApprovalsWithoutAudit(t *testing.T) {
	for _, tc := range []struct {
		name        string
		approvals   bool
		audit       bool
		wantWarning bool
	}{
		{"approvals with audit", true, true, false},
		{"approvals without audit", true, false, true},
		{"approvals off", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			cfg := config.Defaults()
			cfg.Approvals.Enabled = tc.approvals
			cfg.Log.Audit.Enabled = tc.audit
			warnIfApprovalsWithoutAudit(&cfg, slog.New(slog.NewTextHandler(&buf, nil)))
			if got := strings.Contains(buf.String(), "without log.audit"); got != tc.wantWarning {
				t.Fatalf("warned = %v, want %v (%s)", got, tc.wantWarning, buf.String())
			}
		})
	}
}

// An ask is stamped with the generation of the chain that made it, so its
// audit records name that policy even after a reload moved the active one.
func TestApprovalAuditNamesThePolicyVersionOfTheOriginatingChain(t *testing.T) {
	env := newApprovalsAdminEnv(t)
	old := env.main
	env.versioner.Update(admin.PolicySnapshot{Rules: 3}) // active generation is now 2

	var teardown func()
	env.main, teardown, _ = buildServeHandlerChainWithRuntime(serveHandlerBuild{
		Cfg: &env.cfg, Logger: newDiscardLogger(), Rules: approvalsTestRules(t), Deps: newServeTestDeps(),
		Runtime: env.runtime, Versioner: env.versioner, PolicyVersion: 5,
	})
	t.Cleanup(teardown)
	_ = old
	status, id := env.hold(t)
	if status != http.StatusForbidden || id == "" {
		t.Fatalf("hold = %d id %q", status, id)
	}
	found := false
	for _, ev := range env.approvalAuditRecords(t) {
		if ev["approval_id"] != id {
			continue
		}
		found = true
		if got := ev["approval"].(map[string]any)["policy_version"]; got != float64(5) {
			t.Errorf("policy_version = %v, want 5", got)
		}
	}
	if !found {
		t.Fatal("no audit record for the ask")
	}
}

// A grant whose forwarded bytes changed is revoked and the trail says why.
func TestApprovalObserverAuditsAStaleGrantAsCanceled(t *testing.T) {
	var buf bytes.Buffer
	l := logging.NewAuditLogger(&buf)
	auditor := &approvalAuditor{}
	auditor.bind(l, admin.NewPolicyVersioner())
	observe := approvalObserver(newDiscardLogger(), metrics.NewRegistry(), auditor)
	observe(approvals.Event{Type: approvals.EventStale, Profile: "ci", Entry: approvals.Entry{ID: "abc", Profile: "ci", Info: approvals.Info{PolicyVersion: 4}}})
	_ = l.Close()

	var ev map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &ev); err != nil {
		t.Fatalf("decode %q: %v", buf.String(), err)
	}
	ap, _ := ev["approval"].(map[string]any)
	if ev["approval_id"] != "abc" || ap["step"] != "canceled" || ap["reason"] != "stale_digest" || ap["policy_version"] != float64(4) {
		t.Fatalf("event = %v", ev)
	}
}

func approvalAdminSocketConfig(socket string) *config.Config {
	cfg := &config.Config{}
	cfg.Approvals.Enabled = true
	cfg.Admin.Listen.Socket = socket
	cfg.Admin.Listen.SocketMode = config.HardenedListenSocketMode
	return cfg
}

func TestApprovalAdminSocketRefusesAbstractAddress(t *testing.T) {
	for _, socket := range []string{"@sockguard-admin", "\x00sockguard-admin"} {
		if _, err := newServeTestDeps().createAdminListenerImpl(approvalAdminSocketConfig(socket)); err == nil || !strings.Contains(err.Error(), "abstract") {
			t.Fatalf("socket %q err = %v, want an abstract-socket refusal", socket, err)
		}
	}
}

func TestApprovalAdminSocketBindsOwnedAndPrivate(t *testing.T) {
	socket := shortSocketPath(t, "approvals-admin-ok")
	ln, err := newServeTestDeps().createAdminListenerImpl(approvalAdminSocketConfig(socket))
	if err != nil {
		t.Fatalf("createAdminListenerImpl: %v", err)
	}
	defer ln.Close()
	info, err := os.Lstat(socket)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("admin socket mode = %04o, want owner only", info.Mode().Perm())
	}
}

// The bound socket is checked after the fact: wider than configured, owned by
// someone else, or not a socket at all, and the listener is refused.
func TestVerifyApprovalAdminSocket(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sg-vfy-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "a.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	check := func(mode os.FileMode, want os.FileMode, uid *int) error {
		if err := os.Chmod(sock, mode); err != nil {
			t.Fatal(err)
		}
		info, statErr := os.Lstat(sock)
		return verifyApprovalAdminSocket(sock, info, statErr, want, uid, nil)
	}
	if err := check(0o600, 0o600, nil); err != nil {
		t.Fatalf("0600 under 0600 = %v", err)
	}
	if err := check(0o660, 0o600, nil); err == nil {
		t.Fatal("0660 under a 0600 config was accepted")
	}
	if err := check(0o666, 0o660, nil); err == nil {
		t.Fatal("a world-writable socket was accepted")
	}
	if err := check(0o640, 0o660, nil); err != nil {
		t.Fatalf("0640 under 0660 = %v", err)
	}
	other := os.Geteuid() + 1
	if err := check(0o600, 0o600, &other); err == nil || !strings.Contains(err.Error(), "owned by uid") {
		t.Fatalf("wrong owner err = %v", err)
	}

	regular := filepath.Join(dir, "plain")
	if err := os.WriteFile(regular, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	info, statErr := os.Lstat(regular)
	if err := verifyApprovalAdminSocket(regular, info, statErr, 0o600, nil, nil); err == nil {
		t.Fatal("a regular file was accepted as the admin socket")
	}
	if err := verifyApprovalAdminSocket(sock, nil, os.ErrNotExist, 0o600, nil, nil); err == nil {
		t.Fatal("an unverifiable socket was accepted")
	}
}

// A socket that comes up in a group other than the configured one is refused
// and removed, so an operator socket never serves for the wrong group.
func TestApprovalAdminSocketRefusesGroupMismatch(t *testing.T) {
	// A unix socket path is capped near 104 bytes, and the default temp root
	// plus this test's name overruns it.
	t.Setenv("TMPDIR", "/tmp")
	dir := t.TempDir()
	socket := filepath.Join(dir, "a.sock")
	// BSD-derived systems give a new file its directory's group, so the group
	// the socket comes up in is read off the directory.
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok {
		t.Skip("no Stat_t on this platform")
	}
	boundGID := int(dirStat.Gid)
	wrongGID := boundGID + 1
	cfg := approvalAdminSocketConfig(socket)
	cfg.Admin.Listen.SocketMode = config.GroupReadableListenSocketMode
	cfg.Admin.Listen.SocketGID = &wrongGID

	deps := newServeTestDeps()
	// The process umask is never touched: the bind's umask call is stubbed,
	// and the chown hook stands in for the mode the umask would have given
	// the socket. It changes no owner, so the socket keeps this process's
	// group.
	deps.umask = func(int) int { return 0o022 }
	deps.chown = func(path string, _, _ int) error { return os.Chmod(path, 0o660) }

	ln, err := deps.createAdminListenerImpl(cfg)
	if err == nil {
		_ = ln.Close()
		t.Fatal("a socket in the wrong group was served")
	}
	if ln != nil {
		t.Fatalf("listener = %v, want nil on refusal", ln)
	}
	want := fmt.Sprintf("admin.listen.socket %q is owned by gid %d after bind, want %d", socket, boundGID, wrongGID)
	if err.Error() != want {
		t.Fatalf("err = %q, want %q", err.Error(), want)
	}
	if _, statErr := os.Lstat(socket); !os.IsNotExist(statErr) {
		t.Fatalf("refused socket still on disk: %v", statErr)
	}
}

// fakeSocketInfo is a socket whose owner cannot be read, as on a platform
// without a Stat_t.
type fakeSocketInfo struct{}

func (fakeSocketInfo) Name() string       { return "a.sock" }
func (fakeSocketInfo) Size() int64        { return 0 }
func (fakeSocketInfo) Mode() os.FileMode  { return os.ModeSocket | 0o600 }
func (fakeSocketInfo) ModTime() time.Time { return time.Time{} }
func (fakeSocketInfo) IsDir() bool        { return false }
func (fakeSocketInfo) Sys() any           { return nil }

func TestVerifyApprovalAdminSocketRefusesUnreadableOwner(t *testing.T) {
	err := verifyApprovalAdminSocket("/run/a.sock", fakeSocketInfo{}, nil, 0o600, nil, nil)
	want := `admin.listen.socket "/run/a.sock": cannot read its owner after bind`
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
}
