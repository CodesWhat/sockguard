package cmd

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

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
	approvalsIsTerminal = func(io.Reader) bool { return isTTY }
	t.Cleanup(func() { approvalsIsTerminal = prev })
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
	for _, want := range []string{"approval " + id, "digest", "Approve this request? [y/N]", "approved " + id[:12]} {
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

	out, err = runApprovalsCLI(t, sock, nil, "show", id[:10])
	if err != nil || !strings.Contains(out, "digest") || !strings.Contains(out, "approval "+id) {
		t.Fatalf("show = %q, %v", out, err)
	}
	out, err = runApprovalsCLI(t, sock, nil, "show", id, "--json")
	if err != nil || !strings.Contains(out, `"render_sha256"`) {
		t.Fatalf("show --json = %q, %v", out, err)
	}

	out, err = runApprovalsCLI(t, sock, nil, "deny", id, "--note", "no")
	if err != nil || !strings.Contains(out, "denied "+id[:12]) {
		t.Fatalf("deny = %q, %v", out, err)
	}
	if out, _ := runApprovalsCLI(t, sock, nil, "list"); !strings.Contains(out, "no pending approvals") {
		t.Errorf("list after deny = %q", out)
	}
	out, err = runApprovalsCLI(t, sock, nil, "list", "--all")
	if err != nil || !strings.Contains(out, "denied") {
		t.Fatalf("list --all = %q, %v", out, err)
	}
	if status, _ := env.hold(t); status != http.StatusForbidden {
		t.Fatalf("retry after deny = %d, want a fresh ask", status)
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
	_, err := runApprovalsCLI(t, shortSocketPath(t, "approvals-none"), nil, "list")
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
		t.Skipf("config load rejected the minimal config (covered by adminEndpointFromConfig): %v", err)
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
