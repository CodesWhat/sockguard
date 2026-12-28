package cmd

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

func runHealthcheckCLI(t *testing.T, procRoot string, args ...string) (string, string, error) {
	t.Helper()
	root := &cobra.Command{Use: "sockguard"}
	registerRootFlags(root, new(string), filepath.Join(t.TempDir(), "absent.yaml"))
	root.AddCommand(newHealthcheckCmd(procRoot))
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs(append([]string{"healthcheck"}, args...))
	err := root.Execute()
	return stdout.String(), stderr.String(), err
}

func writeHealthcheckFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

func writeCmdline(t *testing.T, argv ...string) string {
	t.Helper()
	return writeHealthcheckFile(t, "cmdline", strings.Join(argv, "\x00")+"\x00")
}

// writeProcRoot fakes the /proc a check reads, with PID 1 running argv.
func writeProcRoot(t *testing.T, argv ...string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "1"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	data := []byte(strings.Join(argv, "\x00") + "\x00")
	if err := os.WriteFile(filepath.Join(root, "1", "cmdline"), data, 0o600); err != nil {
		t.Fatalf("write cmdline: %v", err)
	}
	return root
}

func startStatusServer(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server.Listener.Addr().String()
}

func statusHandler(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "secret-body")
	}
}

func closedAddress(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	address := ln.Addr().String()
	_ = ln.Close()
	return address
}

func TestHealthcheckTarget(t *testing.T) {
	mtls := config.ListenTLSConfig{CertFile: "c", KeyFile: "k", ClientCAFile: "ca"}
	unix := config.ListenerConfig{Name: "u", ListenConfig: config.ListenConfig{Socket: "/run/s.sock"}}
	plain := config.ListenerConfig{Name: "p", ListenConfig: config.ListenConfig{Address: "10.1.2.3:2375"}}
	secure := config.ListenerConfig{Name: "s", ListenConfig: config.ListenConfig{Address: "0.0.0.0:2376", TLS: mtls}}

	tests := []struct {
		name      string
		listeners []config.ListenerConfig
		probe     string
		disabled  bool
		want      healthcheckTarget
	}{
		{name: "probe address first", listeners: []config.ListenerConfig{unix}, probe: ":9080",
			want: healthcheckTarget{network: "tcp", address: "127.0.0.1:9080", path: "/health"}},
		{name: "unix before tcp", listeners: []config.ListenerConfig{secure, plain, unix},
			want: healthcheckTarget{network: "unix", address: "/run/s.sock", path: "/health"}},
		{name: "plain tcp before mtls keeps specific bind", listeners: []config.ListenerConfig{secure, plain},
			want: healthcheckTarget{network: "tcp", address: "10.1.2.3:2375", path: "/health"}},
		{name: "mtls connects only", listeners: []config.ListenerConfig{secure},
			want: healthcheckTarget{network: "tcp", address: "127.0.0.1:2376"}},
		{name: "health disabled connects only", listeners: []config.ListenerConfig{plain}, disabled: true,
			want: healthcheckTarget{network: "tcp", address: "10.1.2.3:2375"}},
		{name: "legacy listen block",
			want: healthcheckTarget{network: "tcp", address: "127.0.0.1:2375", path: "/health"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Health.Enabled = !tt.disabled
			cfg.Health.Path = "/health"
			cfg.Listeners = tt.listeners
			got := healthcheckSettings{cfg: &cfg, probeAddress: tt.probe}.target()
			if got != tt.want {
				t.Fatalf("target() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestHealthcheckDialAddress(t *testing.T) {
	tests := map[string]string{
		":2375":              "127.0.0.1:2375",
		"0.0.0.0:2375":       "127.0.0.1:2375",
		"[::]:2375":          "[::1]:2375",
		"[::1]:2375":         "[::1]:2375",
		"127.0.0.2:2375":     "127.0.0.2:2375",
		"192.0.2.10:2375":    "192.0.2.10:2375",
		"sockguard:2375":     "sockguard:2375",
		"[2001:db8::1]:2375": "[2001:db8::1]:2375",
		"no-port":            "no-port",
	}
	for in, want := range tests {
		if got := healthcheckDialAddress(in); got != want {
			t.Errorf("healthcheckDialAddress(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHealthcheckStatusMapping(t *testing.T) {
	tests := []struct {
		status  int
		healthy bool
	}{
		{http.StatusOK, true},
		{http.StatusUnauthorized, true},
		{http.StatusForbidden, true},
		{http.StatusTooManyRequests, true},
		{http.StatusNoContent, false},
		{http.StatusNotFound, false},
		{http.StatusInternalServerError, false},
		{http.StatusBadGateway, false},
		{http.StatusServiceUnavailable, false},
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			address := startStatusServer(t, statusHandler(tt.status))
			stdout, stderr, err := runHealthcheckCLI(t, "", "--health-probe-address", address)
			if (err == nil) != tt.healthy {
				t.Fatalf("error = %v, want healthy=%v", err, tt.healthy)
			}
			out := stdout + stderr
			if strings.Count(out, "\n") != 1 || strings.Contains(out, "secret-body") {
				t.Fatalf("output = %q, want one line without the body", out)
			}
		})
	}
}

func TestHealthcheckDoesNotFollowRedirects(t *testing.T) {
	var followed bool
	address := startStatusServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			http.Redirect(w, r, "/ok", http.StatusFound)
			return
		}
		followed = true
	})
	_, _, err := runHealthcheckCLI(t, "", "--health-probe-address", address)
	if err == nil || followed {
		t.Fatalf("error = %v, followed = %v; want unhealthy and not followed", err, followed)
	}
}

// ProxyFromEnvironment reads the environment once per process and skips
// loopback, so setting HTTP_PROXY here would prove nothing.
func TestHealthcheckClientHasNoProxy(t *testing.T) {
	transport, ok := healthcheckClient(nil).Transport.(*http.Transport)
	if !ok || transport.Proxy != nil {
		t.Fatal("healthcheck transport must not use a proxy")
	}
}

func TestHealthcheckTimeout(t *testing.T) {
	release := make(chan struct{})
	address := startStatusServer(t, func(http.ResponseWriter, *http.Request) { <-release })
	t.Cleanup(func() { close(release) })

	start := time.Now()
	_, stderr, err := runHealthcheckCLI(t, "", "--health-probe-address", address, "--timeout", "100ms")
	if err == nil || !strings.Contains(stderr, "timed out") {
		t.Fatalf("error = %v, stderr = %q; want timeout", err, stderr)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("took %s", elapsed)
	}
}

// A non-200 whose body stalls is a hung proxy, not a plain status answer: with
// a config edited after startup a completed 404 is "not checked", but the
// stalled one must stay unhealthy.
func TestHealthcheckStalledBodyOnNonOKIsATimeout(t *testing.T) {
	for _, tt := range []struct {
		name        string
		stall       bool
		wantTimeout bool
		wantUnknown bool
	}{
		{name: "stalled 404", stall: true, wantTimeout: true},
		{name: "completed 404", wantUnknown: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			release := make(chan struct{})
			address := startStatusServer(t, func(w http.ResponseWriter, _ *http.Request) {
				if !tt.stall {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.Header().Set("Content-Length", "64")
				w.WriteHeader(http.StatusNotFound)
				w.(http.Flusher).Flush()
				<-release
			})
			t.Cleanup(func() { close(release) })

			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			target := healthcheckTarget{network: "tcp", address: address, path: "/health"}
			_, err := probeHealth(ctx, target)
			if err == nil {
				t.Fatal("probeHealth() succeeded on a 404")
			}
			if got := errors.Is(err, errHealthTimeout); got != tt.wantTimeout {
				t.Fatalf("errors.Is(%v, errHealthTimeout) = %v, want %v", err, got, tt.wantTimeout)
			}
			reason := healthcheckUnknown(err, target, healthcheckSettings{configChanged: true})
			if got := reason != ""; got != tt.wantUnknown {
				t.Fatalf("healthcheckUnknown() = %q, want unknown = %v", reason, tt.wantUnknown)
			}
		})
	}
}

func TestHealthcheckBadInvocation(t *testing.T) {
	for _, args := range [][]string{{"--timeout", "0s"}, {"--timeout", "soon"}, {"extra"}, {"--nope"}} {
		_, stderr, err := runHealthcheckCLI(t, "", args...)
		const hint = "\nRun 'sockguard healthcheck --help' for usage.\n"
		if err == nil || strings.Count(stderr, "\n") != 2 || !strings.HasSuffix(stderr, hint) {
			t.Errorf("%v: error = %v, stderr = %q; want one line, the help hint and an error", args, err, stderr)
		}
	}
}

func TestHealthcheckNonHTTPAnswerIsNotQuoted(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Read(make([]byte, 1024))
		_, _ = io.WriteString(conn, "secret-banner\r\n\r\n")
	}()
	_, stderr, err := runHealthcheckCLI(t, "", "--health-probe-address", ln.Addr().String())
	if err == nil || strings.Contains(stderr, "secret-banner") {
		t.Fatalf("error = %v, stderr = %q", err, stderr)
	}
}

func TestHealthcheckUnixAndDisabledHealth(t *testing.T) {
	socket := shortSocketPath(t, "hcheck")
	startUnixHTTPUpstream(t, socket, statusHandler(http.StatusOK))
	stdout, _, err := runHealthcheckCLI(t, "", "--listen-socket", socket)
	if err != nil || !strings.Contains(stdout, "unix://"+socket) {
		t.Fatalf("unix: error = %v, stdout = %q", err, stdout)
	}

	// --listen-socket wins over a listeners list.
	cfg := writeHealthcheckFile(t, "l.yaml", "listeners:\n  - name: a\n    address: "+closedAddress(t)+"\n    allowed_profiles: ['*']\n")
	if _, _, err := runHealthcheckCLI(t, "", "-c", cfg, "--listen-socket", socket); err != nil {
		t.Fatalf("listen-socket over listeners: %v", err)
	}

	address := startStatusServer(t, statusHandler(http.StatusServiceUnavailable))
	disabled := writeHealthcheckFile(t, "d.yaml", "health:\n  enabled: false\nlisten:\n  address: "+address+"\n")
	if _, _, err := runHealthcheckCLI(t, "", "-c", disabled); err != nil {
		t.Fatalf("health disabled: %v", err)
	}
	down := writeHealthcheckFile(t, "down.yaml", "health:\n  enabled: false\nlisten:\n  address: "+closedAddress(t)+"\n")
	if _, _, err := runHealthcheckCLI(t, "", "-c", down); err == nil {
		t.Fatal("health disabled with nothing listening: want unhealthy")
	}
}

func TestSockguardArgs(t *testing.T) {
	tests := []struct {
		name  string
		argv  []string
		want  []string
		found bool
	}{
		{"direct", []string{"/sockguard", "serve"}, []string{"serve"}, true},
		{"docker-init", []string{"/sbin/docker-init", "--", "/sockguard", "-c", "x"}, []string{"-c", "x"}, true},
		{"bare name", []string{"sockguard"}, []string{}, true},
		{"missing", []string{"/sbin/init", "splash"}, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, found := sockguardArgs(writeCmdline(t, tt.argv...))
			if found != tt.found || !slices.Equal(got, tt.want) {
				t.Fatalf("sockguardArgs = %q, %v; want %q, %v", got, found, tt.want, tt.found)
			}
		})
	}
	for _, path := range []string{"", filepath.Join(t.TempDir(), "absent")} {
		if _, found := sockguardArgs(path); found {
			t.Fatalf("sockguardArgs(%q) found", path)
		}
	}
}

func TestParseServeArgs(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		isServe bool
		config  string
		socket  string
		probe   string
		wantErr bool
	}{
		{name: "serve", args: []string{"serve"}, isServe: true, config: "/default"},
		{name: "no subcommand", isServe: true, config: "/default"},
		{name: "short config", args: []string{"-c", "x", "serve"}, isServe: true, config: "x"},
		{name: "equals config", args: []string{"serve", "--config=x"}, isServe: true, config: "x"},
		{name: "listener flags", args: []string{"serve", "--listen-socket", "/s", "--health-probe-address=:9080", "--log-level=debug"},
			isServe: true, config: "/default", socket: "/s", probe: ":9080"},
		{name: "validate", args: []string{"validate", "--strict"}},
		{name: "match", args: []string{"match", "-X", "GET", "--path", "/x"}},
		{name: "unknown serve flag", args: []string{"serve", "--nope"}, wantErr: true},
		{name: "missing value", args: []string{"serve", "--config"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd, isServe, err := parseServeArgs(tt.args, "/default")
			if (err != nil) != tt.wantErr || isServe != tt.isServe {
				t.Fatalf("isServe = %v, err = %v", isServe, err)
			}
			if !isServe {
				return
			}
			for flag, want := range map[string]string{"config": tt.config, "listen-socket": tt.socket, "health-probe-address": tt.probe} {
				if got := cmd.Flag(flag).Value.String(); got != want {
					t.Errorf("--%s = %q, want %q", flag, got, want)
				}
			}
		})
	}
	if serveCmd.Flags().Changed("listen-socket") {
		t.Fatal("global serveCmd was mutated")
	}
}

func TestHealthcheckContainerMode(t *testing.T) {
	up := startStatusServer(t, statusHandler(http.StatusOK))
	sick := startStatusServer(t, statusHandler(http.StatusServiceUnavailable))
	upConfig := writeHealthcheckFile(t, "up.yaml", "listen:\n  address: "+up+"\n")
	sickConfig := writeHealthcheckFile(t, "sick.yaml", "listen:\n  address: "+sick+"\n")
	broken := writeHealthcheckFile(t, "broken.yaml", "listen: [")
	absent := filepath.Join(t.TempDir(), "absent.yaml")

	tests := []struct {
		name    string
		argv    []string
		env     string
		healthy bool
		want    string
	}{
		{name: "config from serve args", argv: []string{"/sockguard", "serve", "-c", upConfig}, healthy: true, want: up},
		{name: "docker-init in front", argv: []string{"/sbin/docker-init", "--", "/sockguard", "--config=" + upConfig}, healthy: true, want: up},
		{name: "probe address from args", argv: []string{"/sockguard", "serve", "-c", sickConfig, "--health-probe-address", up}, healthy: true, want: up},
		{name: "failed probe", argv: []string{"/sockguard", "serve", "-c", sickConfig}, want: "503"},
		{name: "broken config", argv: []string{"/sockguard", "serve", "-c", broken}, healthy: true, want: "not checked: config load"},
		{name: "absent explicit config", argv: []string{"/sockguard", "serve", "-c", absent}, healthy: true, want: "not checked"},
		{name: "unparseable args", argv: []string{"/sockguard", "serve", "--nope"}, healthy: true, want: "not checked: serve arguments"},
		{name: "validate falls back to env", argv: []string{"/sockguard", "validate", "-c", sickConfig}, env: up, healthy: true, want: up},
		{name: "no sockguard falls back to env", argv: []string{"/sbin/init"}, env: sick, want: "503"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.env != "" {
				t.Setenv("SOCKGUARD_LISTEN_ADDRESS", tt.env)
			}
			stdout, stderr, err := runHealthcheckCLI(t, writeProcRoot(t, tt.argv...))
			if (err == nil) != tt.healthy || !strings.Contains(stdout+stderr, tt.want) {
				t.Fatalf("error = %v, output = %q; want healthy=%v containing %q", err, stdout+stderr, tt.healthy, tt.want)
			}
		})
	}

	t.Run("explicit broken config", func(t *testing.T) {
		if _, _, err := runHealthcheckCLI(t, "", "--config", broken); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("explicit absent config", func(t *testing.T) {
		if _, _, err := runHealthcheckCLI(t, "", "--config", absent); err == nil {
			t.Fatal("want error")
		}
	})
}

// A client ACL answers ahead of the health handler, so a CIDR list that leaves
// the probe out still proves the listener is up.
func TestHealthcheckThroughServeChain(t *testing.T) {
	tests := []struct {
		name  string
		cidrs []string
		want  string
	}{
		{name: "admitted", want: "returned 200"},
		{name: "excluded by client CIDR", cidrs: []string{"10.0.0.0/8"}, want: "returned 403"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, _, cfg := headerCredentialChain(t, func(cfg *config.Config) {
				cfg.Clients.AllowedCIDRs = tt.cidrs
				cfg.Health.Enabled = true
				cfg.Health.Path = "/health"
			})
			server := httptest.NewServer(h)
			t.Cleanup(server.Close)
			path := writeHealthcheckFile(t, "c.yaml",
				"health:\n  path: "+cfg.Health.Path+"\nlisten:\n  address: "+server.Listener.Addr().String()+"\n")

			stdout, stderr, err := runHealthcheckCLI(t, "", "-c", path)
			if err != nil || !strings.Contains(stdout, tt.want) {
				t.Fatalf("error = %v, output = %q; want %q", err, stdout+stderr, tt.want)
			}
		})
	}
}

// Without serve's arguments the address is a guess, so failing to connect to it
// says nothing about the proxy. Anything that answers is still judged.
func TestHealthcheckContainerModeConnectFailure(t *testing.T) {
	refused := closedAddress(t)
	sick := startStatusServer(t, statusHandler(http.StatusServiceUnavailable))
	release := make(chan struct{})
	stuck := startStatusServer(t, func(http.ResponseWriter, *http.Request) { <-release })
	t.Cleanup(func() { close(release) })
	missing := filepath.Join(t.TempDir(), "missing.sock")

	const guessed = "not checked: serve's arguments couldn't be read"
	tests := []struct {
		name    string
		argv    []string // nil means the command line can't be read
		env     map[string]string
		healthy bool
		want    string
	}{
		{name: "unreadable cmdline, refused", env: map[string]string{"SOCKGUARD_LISTEN_ADDRESS": refused}, healthy: true, want: guessed},
		{name: "pid 1 is not sockguard, refused", argv: []string{"/sbin/init"}, env: map[string]string{"SOCKGUARD_LISTEN_ADDRESS": refused}, healthy: true, want: guessed},
		{name: "another subcommand, missing socket", argv: []string{"/sockguard", "validate"}, env: map[string]string{"SOCKGUARD_LISTEN_SOCKET": missing}, healthy: true, want: guessed},
		{name: "guessed address answers 503", argv: []string{"/sbin/init"}, env: map[string]string{"SOCKGUARD_LISTEN_ADDRESS": sick}, want: "503"},
		{name: "guessed address times out after connecting", argv: []string{"/sbin/init"}, env: map[string]string{"SOCKGUARD_LISTEN_ADDRESS": stuck}, want: "timed out"},
		{name: "serve, refused", argv: []string{"/sockguard", "serve"}, env: map[string]string{"SOCKGUARD_LISTEN_ADDRESS": refused}, want: "unhealthy"},
		{name: "serve, missing socket", argv: []string{"/sockguard", "serve", "--listen-socket", missing}, want: "unhealthy"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for key, value := range tt.env {
				t.Setenv(key, value)
			}
			cmdline := ""
			if tt.argv != nil {
				cmdline = writeProcRoot(t, tt.argv...)
			}
			stdout, stderr, err := runHealthcheckCLI(t, cmdline, "--timeout", "200ms")
			if (err == nil) != tt.healthy || !strings.Contains(stdout+stderr, tt.want) {
				t.Fatalf("error = %v, output = %q; want healthy=%v containing %q", err, stdout+stderr, tt.healthy, tt.want)
			}
		})
	}
}

// A socket the check isn't allowed to open proves nothing about the proxy,
// unless the caller named it.
func TestHealthcheckSocketPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir, err := os.MkdirTemp("/tmp", "dp-hc-")
	if err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(dir, 0o700) // #nosec G302 -- restores the test's own directory.
		_ = os.RemoveAll(dir)
	})
	socket := filepath.Join(dir, "s.sock")
	startUnixHTTPUpstream(t, socket, statusHandler(http.StatusOK))
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	tests := []struct {
		name    string
		argv    []string
		env     string
		args    []string
		healthy bool
	}{
		{name: "serve arguments", argv: []string{"/sockguard", "serve", "--listen-socket", socket}, healthy: true},
		{name: "guessed from env", argv: []string{"/sbin/init"}, env: socket, healthy: true},
		{name: "explicit", args: []string{"--listen-socket", socket}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.env != "" {
				t.Setenv("SOCKGUARD_LISTEN_SOCKET", tt.env)
			}
			cmdline := ""
			if tt.argv != nil {
				cmdline = writeProcRoot(t, tt.argv...)
			}
			stdout, stderr, err := runHealthcheckCLI(t, cmdline, tt.args...)
			out := stdout + stderr
			if (err == nil) != tt.healthy || (tt.healthy && !strings.Contains(out, "not checked: no permission")) {
				t.Fatalf("error = %v, output = %q; want healthy=%v", err, out, tt.healthy)
			}
		})
	}
}

// writeProcStart adds the stat files that say when PID 1 started.
func writeProcStart(t *testing.T, root, comm string, start time.Time) {
	t.Helper()
	const btime = 1_000_000
	// Fields 3 to 21, then starttime (22) in USER_HZ ticks since boot.
	pid := "1 (" + comm + ") S" + strings.Repeat(" 0", 18) + " " + strconv.FormatInt((start.Unix()-btime)*100, 10) + " 0 0\n"
	for name, content := range map[string]string{
		"1/stat": pid,
		"stat":   "cpu  0 0 0 0\nbtime " + strconv.Itoa(btime) + "\nprocesses 1\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
}

// serve fixes its listeners and health settings when it starts, so a file saved
// after that can describe something the running proxy never had.
func TestHealthcheckConfigChangedSinceStart(t *testing.T) {
	healthOnly := startStatusServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			w.WriteHeader(http.StatusNotFound)
		}
	})
	up := startStatusServer(t, statusHandler(http.StatusOK))
	sick := startStatusServer(t, statusHandler(http.StatusServiceUnavailable))
	denied := startStatusServer(t, statusHandler(http.StatusForbidden))
	release := make(chan struct{})
	stuck := startStatusServer(t, func(http.ResponseWriter, *http.Request) { <-release })
	t.Cleanup(func() { close(release) })
	banner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = banner.Close() })
	go func() {
		for {
			conn, err := banner.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Read(make([]byte, 1024))
			_, _ = io.WriteString(conn, "not http\r\n\r\n")
			_ = conn.Close()
		}
	}()
	refused := closedAddress(t)
	listen := func(address string) string { return "listen:\n  address: " + address + "\n" }

	const notChecked = "not checked: the config file changed after sockguard started"
	const (
		before = -time.Minute // the file is newer than the process
		after  = time.Minute  // the file is older than the process
	)
	tests := []struct {
		name    string
		config  string
		comm    string
		start   time.Duration // relative to now; zero writes no stat files
		healthy bool
		want    string
	}{
		{name: "changed listener address", config: listen(refused), start: before, healthy: true, want: notChecked},
		{name: "changed health path", config: listen(healthOnly) + "health:\n  path: /new\n", start: before, healthy: true, want: notChecked},
		{name: "changed, not HTTP", config: listen(banner.Addr().String()), start: before, healthy: true, want: notChecked},
		{name: "changed, mtls connect refused", config: listen(refused) + "  tls:\n    cert_file: c\n    key_file: k\n    client_ca_file: a\n", start: before, healthy: true, want: notChecked},
		{name: "changed, 200", config: listen(up), start: before, healthy: true, want: "returned 200"},
		{name: "changed, 403", config: listen(denied), start: before, healthy: true, want: "returned 403"},
		{name: "changed, 503", config: listen(sick), start: before, want: "503"},
		{name: "changed, timeout after connecting", config: listen(stuck), start: before, want: "timed out"},
		{name: "comm with spaces and parentheses", config: listen(refused), comm: "a) S 1 (b c", start: before, healthy: true, want: notChecked},
		{name: "unchanged, refused", config: listen(refused), start: after, want: "unhealthy"},
		{name: "unchanged, 404", config: listen(healthOnly) + "health:\n  path: /new\n", start: after, want: "404"},
		{name: "unreadable stat", config: listen(refused), want: "unhealthy"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeHealthcheckFile(t, "c.yaml", tt.config)
			root := writeProcRoot(t, "/sockguard", "serve", "-c", path)
			if tt.start != 0 {
				writeProcStart(t, root, cmp.Or(tt.comm, "sockguard"), time.Now().Add(tt.start))
			}
			stdout, stderr, err := runHealthcheckCLI(t, root, "--timeout", "200ms")
			if (err == nil) != tt.healthy || !strings.Contains(stdout+stderr, tt.want) {
				t.Fatalf("error = %v, output = %q; want healthy=%v containing %q", err, stdout+stderr, tt.healthy, tt.want)
			}
		})
	}
}

// A rename or a copy that keeps the old mtime still moves ctime.
func TestHealthcheckConfigChangedPreservedMtime(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("ctime is only read on Linux")
	}
	path := writeHealthcheckFile(t, "c.yaml", "listen:\n  address: "+closedAddress(t)+"\n")
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	root := writeProcRoot(t, "/sockguard", "serve", "-c", path)
	writeProcStart(t, root, "sockguard", time.Now().Add(-time.Minute))
	stdout, stderr, err := runHealthcheckCLI(t, root)
	if err != nil || !strings.Contains(stdout, "not checked: the config file changed") {
		t.Fatalf("error = %v, output = %q", err, stdout+stderr)
	}
}

func TestSockguardArgsTooLong(t *testing.T) {
	long := strings.Repeat("x", healthcheckMaxCmdline)
	if args, found := sockguardArgs(writeCmdline(t, "/sockguard", "serve", "--config", long)); found {
		t.Fatalf("found %d arguments in a truncated command line", len(args))
	}
	// The limit itself still reads: "sockguard", NUL, the argument, NUL.
	exact := long[:healthcheckMaxCmdline-len("sockguard")-2]
	if _, found := sockguardArgs(writeCmdline(t, "sockguard", exact)); !found {
		t.Fatal("a command line at the limit was refused")
	}
}
