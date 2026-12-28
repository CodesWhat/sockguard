package cmd

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// startApprovalsAdminSocket serves the env's admin chain on a unix socket and
// returns its path.
func startApprovalsAdminSocket(t *testing.T, env *approvalsAdminEnv) string {
	t.Helper()
	sock := shortSocketPath(t, "approvals-cli")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := newAdminHTTPServer(env.admin)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

// runApprovalsCLI runs `sockguard approvals ...` against the socket and returns
// what it printed.
func runApprovalsCLI(t *testing.T, sock string, stdin io.Reader, args ...string) (string, error) {
	t.Helper()
	cmd := newApprovalsCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetIn(stdin)
	cmd.SetArgs(append([]string{"--socket", sock}, args...))
	err := cmd.Execute()
	return out.String(), err
}

func withTerminal(t *testing.T, isTTY bool) {
	t.Helper()
	prev := approvalsIsTerminal
	prevOut := approvalsOutIsTerminal
	approvalsIsTerminal = func(io.Reader) bool { return isTTY }
	approvalsOutIsTerminal = func(io.Writer) bool { return isTTY }
	t.Cleanup(func() {
		approvalsIsTerminal = prev
		approvalsOutIsTerminal = prevOut
	})
}

// withTerminals sets stdin and stdout independently.
func withTerminals(t *testing.T, in, out bool) {
	t.Helper()
	withTerminal(t, in)
	approvalsOutIsTerminal = func(io.Writer) bool { return out }
}

// failingOut is a stdout that refuses writes, such as a closed pipe.
type failingOut struct{}

func (failingOut) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestApprovalsCLIReportsOutputErrors(t *testing.T) {
	env := newApprovalsAdminEnv(t)
	sock := startApprovalsAdminSocket(t, env)
	check := func(t *testing.T, args ...string) {
		t.Helper()
		cmd := newApprovalsCommand()
		cmd.SetOut(failingOut{})
		cmd.SetErr(io.Discard)
		cmd.SetArgs(append([]string{"--socket", sock}, args...))
		if err := cmd.Execute(); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("%v returned %v, want the output error", args, err)
		}
	}
	t.Run("empty list", func(t *testing.T) { check(t, "list") })
	_, id := env.hold(t)
	t.Run("list table", func(t *testing.T) { check(t, "list") })
	t.Run("show", func(t *testing.T) { check(t, "show", id) })
}

// approve fetches and prints the request, asks on a terminal, and approves
// with the digest it showed. The held request is then forwarded once.
func TestApprovalsCLIApproveEndToEnd(t *testing.T) {
	env := newApprovalsAdminEnv(t)
	sock := startApprovalsAdminSocket(t, env)
	_, id := env.hold(t)
	withTerminal(t, true)

	out, err := runApprovalsCLI(t, sock, strings.NewReader("y\n"), "approve", id[:8], "--note", "checked it")
	if err != nil {
		t.Fatalf("approve: %v\n%s", err, out)
	}
	for _, want := range []string{"approval " + id, "digest", "Approve this request? [y/N]", "approved " + id[:12], "If the client got approval_pending"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	entry, err := env.runtime.approvals.Get(id)
	if err != nil || entry.Note != "checked it" {
		t.Fatalf("entry = %+v, %v; want the note recorded", entry, err)
	}
	if status, _ := env.hold(t); status != http.StatusOK {
		t.Fatalf("retry after approve = %d, want it forwarded", status)
	}
}

func TestApprovalsCLIApproveConfirmation(t *testing.T) {
	tests := []struct {
		name      string
		tty       bool
		stdin     string
		args      []string
		wantErr   string
		wantState string
	}{
		{"declined", true, "n\n", nil, "not approved", "pending"},
		{"empty answer declines", true, "\n", nil, "not approved", "pending"},
		{"closed stdin declines", true, "", nil, "confirmation", "pending"},
		{"no terminal without --yes", false, "y\n", nil, "needs a terminal", "pending"},
		{"--yes skips the prompt", false, "", []string{"--yes"}, "", "approved"},
		{"--yes on a terminal does not prompt", true, "", []string{"--yes"}, "", "approved"},
		{"yes spelled out", true, "YES\n", nil, "", "approved"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newApprovalsAdminEnv(t)
			sock := startApprovalsAdminSocket(t, env)
			_, id := env.hold(t)
			withTerminal(t, tt.tty)

			out, err := runApprovalsCLI(t, sock, strings.NewReader(tt.stdin), append([]string{"approve", id}, tt.args...)...)
			if tt.wantErr == "" && err != nil {
				t.Fatalf("approve: %v\n%s", err, out)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("approve error = %v, want %q", err, tt.wantErr)
			}
			// The rendering is shown even when the approval is not given.
			if !strings.Contains(out, "digest") {
				t.Errorf("rendering was not printed:\n%s", out)
			}
			if strings.Contains(strings.Join(tt.args, " "), "--yes") && strings.Contains(out, "[y/N]") {
				t.Errorf("--yes still prompted:\n%s", out)
			}
			entry, err := env.runtime.approvals.Get(id)
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			if got := string(entry.State); got != tt.wantState {
				t.Errorf("state = %s, want %s", got, tt.wantState)
			}
		})
	}
}

// Approving binds to the digest the CLI fetched, so an entry that is already
// decided is refused before the POST.
func TestApprovalsCLIApproveRefusesDecidedEntry(t *testing.T) {
	env := newApprovalsAdminEnv(t)
	sock := startApprovalsAdminSocket(t, env)
	_, id := env.hold(t)
	withTerminal(t, false)

	if _, err := runApprovalsCLI(t, sock, strings.NewReader(""), "deny", id); err != nil {
		t.Fatalf("deny: %v", err)
	}
	_, err := runApprovalsCLI(t, sock, strings.NewReader(""), "approve", id, "--yes")
	if err == nil || !strings.Contains(err.Error(), "not pending") {
		t.Fatalf("approve after deny error = %v, want not pending", err)
	}
}

func TestApprovalsCLIListShowDeny(t *testing.T) {
	env := newApprovalsAdminEnv(t)
	sock := startApprovalsAdminSocket(t, env)

	out, err := runApprovalsCLI(t, sock, nil, "list")
	if err != nil || !strings.Contains(out, "no pending approvals") {
		t.Fatalf("empty list = %q, %v", out, err)
	}

	_, id := env.hold(t)
	out, err = runApprovalsCLI(t, sock, nil, "list")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	for _, want := range []string{"ID", "STATE", id[:12], "pending", "POST /containers/create"} {
		if !strings.Contains(out, want) {
			t.Errorf("list lacks %q:\n%s", want, out)
		}
	}

	out, err = runApprovalsCLI(t, sock, nil, "list", "--json")
	if err != nil || !strings.Contains(out, `"approvals"`) || !strings.Contains(out, id) {
		t.Fatalf("list --json = %q, %v", out, err)
	}
	if alias, err := runApprovalsCLI(t, sock, nil, "list", "-o", "json"); err != nil || alias != out {
		t.Fatalf("list -o json = %q, %v, want %q", alias, err, out)
	}

	out, err = runApprovalsCLI(t, sock, nil, "show", id[:10])
	if err != nil || !strings.Contains(out, "digest") || !strings.Contains(out, "approval "+id) || !strings.Contains(out, "expires  in ") {
		t.Fatalf("show = %q, %v", out, err)
	}
	out, err = runApprovalsCLI(t, sock, nil, "show", id, "--json")
	if err != nil || !strings.Contains(out, `"render_sha256"`) {
		t.Fatalf("show --json = %q, %v", out, err)
	}
	if alias, err := runApprovalsCLI(t, sock, nil, "show", id, "--output", "json", "--json"); err != nil || alias != out {
		t.Fatalf("show --output json --json = %q, %v, want %q", alias, err, out)
	}

	out, err = runApprovalsCLI(t, sock, nil, "deny", id, "--note", "no")
	if err != nil || !strings.Contains(out, "denied "+id[:12]) {
		t.Fatalf("deny = %q, %v", out, err)
	}
	if out, _ := runApprovalsCLI(t, sock, nil, "list"); !strings.Contains(out, "no pending approvals") {
		t.Errorf("list after deny = %q", out)
	}
	out, err = runApprovalsCLI(t, sock, nil, "list", "--all")
	if err != nil || !strings.Contains(out, "denied") || !strings.HasSuffix(strings.TrimSpace(out), " -") {
		t.Fatalf("list --all = %q, %v", out, err)
	}
	if out, err := runApprovalsCLI(t, sock, nil, "show", id); err != nil || !strings.Contains(out, "expires  -\n") {
		t.Fatalf("show after deny = %q, %v", out, err)
	}
	if status, _ := env.hold(t); status != http.StatusForbidden {
		t.Fatalf("retry after deny = %d, want a fresh ask", status)
	}
}

func TestApprovalsCLIArgumentErrorsNameTheID(t *testing.T) {
	for _, verb := range []string{"show", "approve", "deny"} {
		for _, ids := range [][]string{nil, {"one", "two"}} {
			_, err := runApprovalsCLI(t, "unreachable", nil, append([]string{verb}, ids...)...)
			if err == nil || !strings.Contains(err.Error(), verb+" needs one approval ID") || !strings.Contains(err.Error(), "sockguard approvals list") {
				t.Errorf("%s %v error = %v", verb, ids, err)
			}
		}
	}
}

func TestApprovalsCLIIDResolution(t *testing.T) {
	env := newApprovalsAdminEnv(t)
	sock := startApprovalsAdminSocket(t, env)
	_, id := env.hold(t)
	withTerminal(t, false)

	tests := []struct {
		name    string
		arg     string
		wantErr string
	}{
		{"too short", id[:7], "too short"},
		{"not hex", "zzzzzzzzzz", "not an approval id"},
		{"too long", id + "00", "not an approval id"},
		{"no match", "00000000", "no approval starts with"},
		{"unknown full id", strings.Repeat("0", 32), "404"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := runApprovalsCLI(t, sock, nil, "show", tt.arg)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("show %q error = %v, want %q", tt.arg, err, tt.wantErr)
			}
		})
	}
	if _, err := runApprovalsCLI(t, sock, nil, "show", strings.ToUpper(id[:8])); err != nil {
		t.Fatalf("an upper-case prefix should resolve: %v", err)
	}
}

func TestApprovalsCLIReportsUnreachableListener(t *testing.T) {
	sock := shortSocketPath(t, "approvals-none")
	_, err := runApprovalsCLI(t, sock, nil, "list")
	if err == nil || !strings.Contains(err.Error(), "unix://"+sock) || strings.Contains(err.Error(), "http://") {
		t.Fatalf("expected the real socket and no placeholder URL, got %v", err)
	}
	if err == nil || !strings.Contains(err.Error(), "reach the admin listener") {
		t.Fatalf("error = %v, want an unreachable-listener message", err)
	}
}

func TestApprovalsCLIFindsAdminListenerInConfig(t *testing.T) {
	tests := []struct {
		name        string
		mutate      func(*config.Config)
		wantNetwork string
		wantAddr    string
		wantErr     string
	}{
		{"socket", func(c *config.Config) { c.Admin.Enabled = true; c.Admin.Listen.Socket = "/run/admin.sock" }, "unix", "/run/admin.sock", ""},
		{"tcp", func(c *config.Config) { c.Admin.Enabled = true; c.Admin.Listen.Address = "127.0.0.1:2377" }, "tcp", "127.0.0.1:2377", ""},
		{"no dedicated listener", func(c *config.Config) { c.Admin.Enabled = true }, "", "", "no dedicated admin listener"},
		{"admin disabled", func(c *config.Config) { c.Admin.Listen.Socket = "/run/admin.sock" }, "", "", "no dedicated admin listener"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cfg config.Config
			tt.mutate(&cfg)
			network, addr, _, err := adminEndpointFromConfig(&cfg)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || network != tt.wantNetwork || addr != tt.wantAddr {
				t.Fatalf("got %s %s %v, want %s %s", network, addr, err, tt.wantNetwork, tt.wantAddr)
			}
		})
	}
}

func TestApprovalsCLIConfigPath(t *testing.T) {
	env := newApprovalsAdminEnv(t)
	sock := startApprovalsAdminSocket(t, env)
	_, id := env.hold(t)

	cfgPath := t.TempDir() + "/sockguard.yaml"
	yaml := "admin:\n  enabled: true\n  listen:\n    socket: " + sock + "\n"
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := cfgFile
	cfgFile = cfgPath
	t.Cleanup(func() { cfgFile = prev })

	cmd := newApprovalsCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"list"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("list via config failed: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), id[:12]) {
		t.Fatalf("list via config = %q", out.String())
	}
}

func TestApprovalsCLIRequiresClientCertificateForTCP(t *testing.T) {
	cmd := newApprovalsCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"--address", "127.0.0.1:1", "list"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--tls-cert") {
		t.Fatalf("error = %v, want a client certificate requirement", err)
	}
}

func TestTermSafe(t *testing.T) {
	tests := []struct {
		name, in string
		multi    bool
		want     string
	}{
		{"plain", "POST /containers/create", false, "POST /containers/create"},
		{"escape sequence", "a\x1b[31mred\x1b[0m", false, `a\x1b[31mred\x1b[0m`},
		{"newline single line", "a\nb", false, `a\x0ab`},
		{"newline kept in multiline", "a\nb", true, "a\nb"},
		{"carriage return", "ok\rEVIL", true, `ok\x0dEVIL`},
		{"bidi override", "a\u202eb", false, `a\u202eb`},
		{"invalid utf8", "a\xffb", false, `a\xffb`},
		{"astral", "a\U0001F600", false, `a\U0001f600`},
		{"del", "a\x7fb", false, `a\x7fb`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := termSafe(tt.in, tt.multi); got != tt.want {
				t.Fatalf("termSafe(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestRelativeTime(t *testing.T) {
	now := time.Unix(1000, 0)
	if got := relativeTime(now.Add(90*time.Second), now); got != "in 1m30s" {
		t.Errorf("future = %q", got)
	}
	if got := relativeTime(now.Add(-time.Second), now); got != "expired" {
		t.Errorf("past = %q", got)
	}
	if got := relativeTime(time.Time{}, now); got != "-" {
		t.Errorf("zero = %q", got)
	}
}

func TestApprovalsCLIClientTLSErrors(t *testing.T) {
	bad := t.TempDir() + "/bad.pem"
	if err := os.WriteFile(bad, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		cli     approvalsCLI
		wantErr string
	}{
		{"no cert", approvalsCLI{}, "--tls-cert and --tls-key"},
		{"key only", approvalsCLI{tlsKey: bad}, "--tls-cert and --tls-key"},
		{"unreadable pair", approvalsCLI{tlsCert: bad, tlsKey: bad}, "load the client certificate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.cli.clientTLS("127.0.0.1:2377")
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("clientTLS error = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

// A stdout that is not a terminal can't show the operator the prompt, so the
// confirmation is refused even though stdin is a terminal.
func TestApprovalsCLIApproveNeedsBothStdinAndStdoutTerminals(t *testing.T) {
	env := newApprovalsAdminEnv(t)
	sock := startApprovalsAdminSocket(t, env)
	_, id := env.hold(t)

	for _, tc := range []struct{ in, out bool }{{true, false}, {false, true}} {
		withTerminals(t, tc.in, tc.out)
		out, err := runApprovalsCLI(t, sock, strings.NewReader("y\n"), "approve", id)
		if err == nil || !strings.Contains(err.Error(), "terminal") {
			t.Fatalf("in=%v out=%v err = %v, want a terminal refusal\n%s", tc.in, tc.out, err, out)
		}
		if got, _ := env.runtime.approvals.Get(id); got.State != approvals.StatePending {
			t.Fatalf("in=%v out=%v state = %s, want pending", tc.in, tc.out, got.State)
		}
	}
}

// The operator has to be shown the request before it is approved. When the
// rendering can't be written, nothing is sent, --yes or not.
func TestApprovalsCLIApproveStopsWhenTheRenderingCannotBeShown(t *testing.T) {
	env := newApprovalsAdminEnv(t)
	sock := startApprovalsAdminSocket(t, env)
	_, id := env.hold(t)

	for _, yes := range []bool{false, true} {
		withTerminal(t, true)
		cmd := newApprovalsCommand()
		cmd.SetOut(failingOut{})
		cmd.SetErr(io.Discard)
		cmd.SetIn(strings.NewReader("y\n"))
		args := []string{"--socket", sock, "approve", id}
		if yes {
			args = append(args, "--yes")
		}
		cmd.SetArgs(args)
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), "nothing was approved") {
			t.Fatalf("yes=%v err = %v, want nothing approved", yes, err)
		}
		if got, _ := env.runtime.approvals.Get(id); got.State != approvals.StatePending {
			t.Fatalf("yes=%v state = %s, want pending", yes, got.State)
		}
	}
}

// A rendering that does not hash to the digest the server reported is never
// approved: the digest sent back is computed from the text that was shown.
func TestApprovalsCLIApproveRefusesARenderingThatDoesNotMatchItsDigest(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	posted := false
	sock := shortSocketPath(t, "approvals-mismatch")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posted = true
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"` + id + `","state":"pending","render":"POST /containers/create\n","render_sha256":"` + strings.Repeat("0", 64) + `"}`))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	withTerminal(t, true)

	for _, yes := range []bool{false, true} {
		args := []string{"approve", id}
		if yes {
			args = append(args, "--yes")
		}
		out, err := runApprovalsCLI(t, sock, strings.NewReader("y\n"), args...)
		if err == nil || !strings.Contains(err.Error(), "does not match the digest") {
			t.Fatalf("yes=%v err = %v, want a digest mismatch\n%s", yes, err, out)
		}
	}
	if posted {
		t.Fatal("a decision was posted for a rendering that did not match its digest")
	}
}

func TestIsCharDeviceRejectsDevNull(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Skipf("no %s: %v", os.DevNull, err)
	}
	defer f.Close()
	if isCharDevice(f) || approvalsIsTerminal(f) || approvalsOutIsTerminal(f) {
		t.Fatalf("%s was accepted as a terminal", os.DevNull)
	}
	if isCharDevice(strings.NewReader("x")) {
		t.Fatal("a non-file reader was accepted as a terminal")
	}
}

func TestConfirmReportsAPromptThatCouldNotBeWritten(t *testing.T) {
	if ok, err := confirm(strings.NewReader("y\n"), failingOut{}, "go? "); ok || err == nil {
		t.Fatalf("confirm = %v, %v, want a refusal", ok, err)
	}
}
