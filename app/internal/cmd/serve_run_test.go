package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/spf13/cobra"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/policybundle"
	"github.com/codeswhat/sockguard/v3/app/internal/testhelp"
	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

type serveTestConn struct {
	closeErr error
}

func (c *serveTestConn) Read(b []byte) (int, error)       { return 0, io.EOF }
func (c *serveTestConn) Write(b []byte) (int, error)      { return len(b), nil }
func (c *serveTestConn) Close() error                     { return c.closeErr }
func (c *serveTestConn) LocalAddr() net.Addr              { return &net.UnixAddr{Name: "local", Net: "unix"} }
func (c *serveTestConn) RemoteAddr() net.Addr             { return &net.UnixAddr{Name: "remote", Net: "unix"} }
func (c *serveTestConn) SetDeadline(time.Time) error      { return nil }
func (c *serveTestConn) SetReadDeadline(time.Time) error  { return nil }
func (c *serveTestConn) SetWriteDeadline(time.Time) error { return nil }

type serveTestListener struct {
	addr       net.Addr
	acceptErr  error
	closeErr   error
	closeCalls int
}

func (l *serveTestListener) Accept() (net.Conn, error) {
	if l.acceptErr == nil {
		l.acceptErr = errors.New("accept failed")
	}
	return nil, l.acceptErr
}

func (l *serveTestListener) Close() error {
	l.closeCalls++
	return l.closeErr
}

func (l *serveTestListener) Addr() net.Addr {
	if l.addr == nil {
		l.addr = &net.TCPAddr{IP: net.IPv4zero, Port: 0}
	}
	return l.addr
}

type serveTestSequentialCloseListener struct {
	serveTestListener
	closeErrs []error
}

func (l *serveTestSequentialCloseListener) Close() error {
	l.closeCalls++
	if len(l.closeErrs) == 0 {
		return nil
	}
	idx := l.closeCalls - 1
	if idx >= len(l.closeErrs) {
		return l.closeErrs[len(l.closeErrs)-1]
	}
	return l.closeErrs[idx]
}

type serveTestCloser struct {
	err error
}

func (c *serveTestCloser) Close() error {
	return c.err
}

type serveTestAuditCloser struct {
	logger *logging.AuditLogger
	err    error
}

func (c *serveTestAuditCloser) Close() error {
	if c.logger != nil {
		_ = c.logger.Close()
	}
	return c.err
}

type serveTestFileInfo struct {
	mode os.FileMode
}

func (i serveTestFileInfo) Name() string       { return "sock" }
func (i serveTestFileInfo) Size() int64        { return 0 }
func (i serveTestFileInfo) Mode() os.FileMode  { return i.mode }
func (i serveTestFileInfo) ModTime() time.Time { return time.Time{} }
func (i serveTestFileInfo) IsDir() bool        { return false }
func (i serveTestFileInfo) Sys() any {
	return &syscall.Stat_t{Dev: 1, Ino: 1}
}

func newServeTestDeps() *serveDeps {
	deps := newServeDeps()
	deps.umaskMu = &sync.Mutex{}
	// Every runServeWithDeps test here stubs the upstream dial rather than
	// standing up a daemon, so the "auto" flavor probe has nothing to talk to
	// and would fail startup before the behavior under test runs. Stub it to
	// the pre-detection answer; the probe itself is covered by
	// internal/upstreamflavor and by upstream_flavor_test.go, and
	// TestServeDepsBindTheRealUpstreamFlavorProbe pins that production still
	// binds the real one.
	deps.probeUpstream = func(context.Context, *http.Client) (upstreamflavor.Capabilities, error) {
		return upstreamflavor.Capabilities{Flavor: upstreamflavor.Docker}, nil
	}
	return deps
}

func newDiscardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newServeCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "serve"}
	cmd.Flags().String("listen-socket", "", "")
	cmd.Flags().String("upstream-socket", "", "")
	cmd.Flags().String("log-level", "", "")
	cmd.Flags().String("log-format", "", "")
	cmd.Flags().String("deny-verbosity", "", "")
	// Cobra sets the command context when Execute/ExecuteContext is called.
	// Tests construct commands directly, so set a background context to
	// match the non-nil ctx that runServeWithDeps now propagates via cmd.Context().
	cmd.SetContext(context.Background())
	return cmd
}

func TestRunServeWithDepsUsesInjectedLoadConfig(t *testing.T) {
	t.Parallel()

	deps := newServeDeps()
	deps.loadConfig = func(string) (*config.Config, error) {
		return nil, errors.New("boom")
	}

	err := runServeWithDeps(newServeCommand(), nil, deps)
	if err == nil || !strings.Contains(err.Error(), "config load: boom") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRunServeDoesNotOpenConfiguredLogBeforeValidation(t *testing.T) {
	cfg := testServeConfig()
	cfg.Log.Output = filepath.Join(t.TempDir(), "untrusted.log")

	deps := newServeTestDeps()
	deps.loadConfig = func(string) (*config.Config, error) { return cfg, nil }
	loggerCalls := 0
	deps.newLogger = func(string, string, string) (*slog.Logger, io.Closer, error) {
		loggerCalls++
		return newDiscardLogger(), nil, nil
	}
	deps.validateRules = func(*config.Config) ([]*filter.CompiledRule, error) {
		return nil, errors.New("invalid policy")
	}

	err := runServeWithDeps(newServeCommand(), nil, deps)
	if err == nil || !strings.Contains(err.Error(), "config validation: invalid policy") {
		t.Fatalf("runServeWithDeps() error = %v, want validation failure", err)
	}
	if loggerCalls != 0 {
		t.Fatalf("newLogger calls = %d, want 0 before config validation", loggerCalls)
	}
	if _, statErr := os.Stat(cfg.Log.Output); !os.IsNotExist(statErr) {
		t.Fatalf("untrusted log path exists after rejected config: %v", statErr)
	}
}

func TestRunServePinsSignedPolicyTrustOutOfBand(t *testing.T) {
	const trustPath = "/operator/policy-trust.yaml"
	const candidateYAML = `policy_bundle:
  enabled: false
  signature_path: /candidate/cfg.bundle.json
  allowed_signing_keys:
    - pem: hostile-key
`
	const trustYAML = `policy_bundle:
  enabled: true
  allowed_signing_keys:
    - pem: pinned-key
`

	cmd := newServeCommand()
	cmd.Flags().String("policy-bundle-trust-config", "", "")
	if err := cmd.Flags().Set("policy-bundle-trust-config", trustPath); err != nil {
		t.Fatalf("set policy trust flag: %v", err)
	}

	candidate, err := config.LoadBytes([]byte(candidateYAML))
	if err != nil {
		t.Fatalf("parse candidate fixture: %v", err)
	}
	deps := newServeTestDeps()
	deps.loadConfig = func(string) (*config.Config, error) { return candidate, nil }
	deps.readConfigBytes = func(path string) ([]byte, error) {
		if path == trustPath {
			return []byte(trustYAML), nil
		}
		return []byte(candidateYAML), nil
	}
	deps.loadConfigBytes = config.LoadBytes
	deps.loadBundleEntity = func(string) (verify.SignedEntity, error) { return &stubEntity{}, nil }
	var builtFrom config.PolicyBundleConfig
	deps.buildBundleVerifier = func(pb config.PolicyBundleConfig) (policybundle.Verifier, error) {
		builtFrom = pb
		return &stubBundleVerifier{res: policybundle.VerifyResult{Signer: "keyed:pinned"}}, nil
	}
	deps.newLogger = func(string, string, string) (*slog.Logger, io.Closer, error) {
		return newDiscardLogger(), nil, nil
	}
	stop := errors.New("stop after verified config capture")
	var applied *config.Config
	deps.validateRules = func(cfg *config.Config) ([]*filter.CompiledRule, error) {
		applied = cfg
		return nil, stop
	}

	err = runServeWithDeps(cmd, nil, deps)
	if !errors.Is(err, stop) {
		t.Fatalf("runServeWithDeps() error = %v, want wrapped %v", err, stop)
	}
	if !builtFrom.Enabled || len(builtFrom.AllowedSigningKeys) != 1 || builtFrom.AllowedSigningKeys[0].PEM != "pinned-key" {
		t.Fatalf("verifier trust = %+v, want enabled pinned-key trust", builtFrom)
	}
	if applied == nil {
		t.Fatal("verified config never reached validation")
	}
	if !applied.PolicyBundle.Enabled || len(applied.PolicyBundle.AllowedSigningKeys) != 1 || applied.PolicyBundle.AllowedSigningKeys[0].PEM != "pinned-key" {
		t.Fatalf("applied policy trust = %+v, want pinned trust", applied.PolicyBundle)
	}
	if applied.PolicyBundle.SignaturePath != "/candidate/cfg.bundle.json" {
		t.Fatalf("signature path = %q, want signed candidate path", applied.PolicyBundle.SignaturePath)
	}
}

func TestRunServeRejectsSelfAuthenticatedPolicyBundle(t *testing.T) {
	cfg := testServeConfig()
	cfg.PolicyBundle.Enabled = true
	cfg.PolicyBundle.SignaturePath = "/candidate/cfg.bundle.json"
	cfg.PolicyBundle.AllowedSigningKeys = []config.PolicyBundleSigningKey{{PEM: "candidate-key"}}

	deps := newServeTestDeps()
	deps.loadConfig = func(string) (*config.Config, error) { return cfg, nil }
	loggerCalls := 0
	deps.newLogger = func(string, string, string) (*slog.Logger, io.Closer, error) {
		loggerCalls++
		return newDiscardLogger(), nil, nil
	}

	err := runServeWithDeps(newServeCommand(), nil, deps)
	if err == nil || !strings.Contains(err.Error(), "policy-bundle-trust-config") {
		t.Fatalf("runServeWithDeps() error = %v, want out-of-band trust guidance", err)
	}
	if loggerCalls != 0 {
		t.Fatalf("newLogger calls = %d, want 0 for self-authenticated candidate", loggerCalls)
	}
}

func TestRunServeRejectsTrustConfigThatIsTheCandidateFile(t *testing.T) {
	sharedPath := filepath.Join(t.TempDir(), "candidate.yaml")
	trustPath := sharedPath + ".trust"
	const sharedYAML = `policy_bundle:
  enabled: true
  signature_path: /candidate/cfg.bundle.json
  allowed_signing_keys:
    - pem: self-authenticated-key
`
	if err := os.WriteFile(sharedPath, []byte(sharedYAML), 0o600); err != nil {
		t.Fatalf("write shared config: %v", err)
	}
	if err := os.Symlink(sharedPath, trustPath); err != nil {
		t.Fatalf("symlink trust config to candidate: %v", err)
	}
	originalCfgFile := cfgFile
	cfgFile = sharedPath
	t.Cleanup(func() { cfgFile = originalCfgFile })

	cmd := newServeCommand()
	cmd.Flags().String("policy-bundle-trust-config", "", "")
	if err := cmd.Flags().Set("policy-bundle-trust-config", trustPath); err != nil {
		t.Fatalf("set policy trust flag: %v", err)
	}
	candidate, err := config.LoadBytes([]byte(sharedYAML))
	if err != nil {
		t.Fatalf("parse shared fixture: %v", err)
	}
	deps := newServeTestDeps()
	deps.loadConfig = func(string) (*config.Config, error) { return candidate, nil }
	deps.readConfigBytes = func(string) ([]byte, error) { return []byte(sharedYAML), nil }
	deps.loadConfigBytes = config.LoadBytes
	deps.buildBundleVerifier = func(config.PolicyBundleConfig) (policybundle.Verifier, error) {
		return &stubBundleVerifier{}, nil
	}

	err = runServeWithDeps(cmd, nil, deps)
	if err == nil || !strings.Contains(err.Error(), "must be a different file") {
		t.Fatalf("runServeWithDeps() error = %v, want same-file trust rejection", err)
	}
}

func TestRunServeRejectsCompatEnvironmentInSignedMode(t *testing.T) {
	t.Setenv("CONTAINERS", "1")
	const trustPath = "/operator/policy-trust.yaml"
	const candidateYAML = `policy_bundle:
  signature_path: /candidate/cfg.bundle.json
`
	const trustYAML = `policy_bundle:
  enabled: true
  allowed_signing_keys:
    - pem: pinned-key
`

	cmd := newServeCommand()
	cmd.Flags().String("policy-bundle-trust-config", "", "")
	if err := cmd.Flags().Set("policy-bundle-trust-config", trustPath); err != nil {
		t.Fatalf("set policy trust flag: %v", err)
	}

	candidate, err := config.LoadBytes([]byte(candidateYAML))
	if err != nil {
		t.Fatalf("parse candidate fixture: %v", err)
	}
	deps := newServeTestDeps()
	deps.loadConfig = func(string) (*config.Config, error) { return candidate, nil }
	deps.readConfigBytes = func(path string) ([]byte, error) {
		if path == trustPath {
			return []byte(trustYAML), nil
		}
		return []byte(candidateYAML), nil
	}
	deps.loadConfigBytes = config.LoadBytes
	deps.loadBundleEntity = func(string) (verify.SignedEntity, error) { return &stubEntity{}, nil }
	deps.buildBundleVerifier = func(config.PolicyBundleConfig) (policybundle.Verifier, error) {
		return &stubBundleVerifier{res: policybundle.VerifyResult{Signer: "keyed:pinned"}}, nil
	}
	validationCalls := 0
	deps.validateRules = func(*config.Config) ([]*filter.CompiledRule, error) {
		validationCalls++
		return nil, nil
	}

	err = runServeWithDeps(cmd, nil, deps)
	if err == nil || !strings.Contains(err.Error(), "compatibility environment") {
		t.Fatalf("runServeWithDeps() error = %v, want signed-policy compat rejection", err)
	}
	if validationCalls != 0 {
		t.Fatalf("validateRules calls = %d, want 0 after compat rejection", validationCalls)
	}
}

func TestRunServeWrapperPropagatesConfigLoadError(t *testing.T) {
	originalCfgFile := cfgFile
	cfgFile = filepath.Join(t.TempDir(), "invalid.yaml")
	if err := os.WriteFile(cfgFile, []byte("rules: [:"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	t.Cleanup(func() {
		cfgFile = originalCfgFile
	})

	err := runServe(newServeCommand(), nil)
	if err == nil || !strings.Contains(err.Error(), "config load:") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRunServeWithDepsRejectsMissingExplicitConfig(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.yaml")

	originalCfgFile := cfgFile
	cfgFile = missing
	t.Cleanup(func() {
		cfgFile = originalCfgFile
	})

	cmd := newServeCommand()
	cmd.Flags().String("config", "", "")
	if err := cmd.Flags().Set("config", missing); err != nil {
		t.Fatalf("set config flag: %v", err)
	}

	loadCalled := false
	deps := newServeDeps()
	deps.loadConfig = func(string) (*config.Config, error) {
		loadCalled = true
		return nil, errors.New("load should not be called")
	}

	err := runServeWithDeps(cmd, nil, deps)
	if err == nil {
		t.Fatal("expected runServeWithDeps() to fail when explicit config file is missing")
	}
	if !strings.Contains(err.Error(), "config preflight:") {
		t.Fatalf("expected config preflight error, got: %v", err)
	}
	if strings.Contains(err.Error(), "config load:") {
		t.Fatalf("expected preflight error not to be reported as config load, got: %v", err)
	}
	if loadCalled {
		t.Fatal("expected explicit config preflight to fail before loading config")
	}
}

func TestRunServeWithDepsRejectsEmptyExplicitConfig(t *testing.T) {
	originalCfgFile := cfgFile
	cfgFile = ""
	t.Cleanup(func() {
		cfgFile = originalCfgFile
	})

	cmd := newServeCommand()
	cmd.Flags().String("config", "", "")
	if err := cmd.Flags().Set("config", ""); err != nil {
		t.Fatalf("set config flag: %v", err)
	}

	loadCalled := false
	deps := newServeDeps()
	deps.loadConfig = func(string) (*config.Config, error) {
		loadCalled = true
		return nil, errors.New("load should not be called")
	}

	err := runServeWithDeps(cmd, nil, deps)
	if err == nil {
		t.Fatal("expected runServeWithDeps() to fail when explicit config file is empty")
	}
	if !strings.Contains(err.Error(), "config preflight:") {
		t.Fatalf("expected config preflight error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "empty") {
		t.Fatalf("expected empty config guidance, got: %v", err)
	}
	if loadCalled {
		t.Fatal("expected explicit config preflight to fail before loading config")
	}
}

func TestRunServeWithDepsLoadsExistingExplicitConfig(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "sockguard.yaml")
	if err := os.WriteFile(cfgPath, []byte("upstream:\n  socket: /var/run/docker.sock\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	originalCfgFile := cfgFile
	cfgFile = cfgPath
	t.Cleanup(func() {
		cfgFile = originalCfgFile
	})

	cmd := newServeCommand()
	cmd.Flags().String("config", "", "")
	if err := cmd.Flags().Set("config", cfgPath); err != nil {
		t.Fatalf("set config flag: %v", err)
	}

	stopErr := errors.New("load reached")
	loadCalled := false
	var loadedPath string
	deps := newServeDeps()
	deps.loadConfig = func(path string) (*config.Config, error) {
		loadCalled = true
		loadedPath = path
		return nil, stopErr
	}

	err := runServeWithDeps(cmd, nil, deps)
	if !errors.Is(err, stopErr) {
		t.Fatalf("runServeWithDeps() error = %v, want wrapped %v", err, stopErr)
	}
	if !loadCalled {
		t.Fatal("expected existing explicit config file to proceed to config loading")
	}
	if loadedPath != cfgPath {
		t.Fatalf("loaded config path = %q, want %q", loadedPath, cfgPath)
	}
	if strings.Contains(err.Error(), "config preflight:") {
		t.Fatalf("expected load error not to be reported as preflight, got: %v", err)
	}
}

func captureMergedServeConfig(t *testing.T, deps *serveDeps, cmd *cobra.Command, configPath string) *config.Config {
	t.Helper()

	originalCfgFile := cfgFile
	cfgFile = configPath
	t.Cleanup(func() {
		cfgFile = originalCfgFile
	})

	deps.newLogger = func(level, format, output string) (*slog.Logger, io.Closer, error) {
		return newDiscardLogger(), nil, nil
	}

	stopErr := errors.New("stop after merged config capture")
	var captured *config.Config
	deps.validateRules = func(cfg *config.Config) ([]*filter.CompiledRule, error) {
		clone := *cfg
		clone.Rules = append([]config.RuleConfig(nil), cfg.Rules...)
		captured = &clone
		return nil, stopErr
	}

	err := runServeWithDeps(cmd, nil, deps)
	if !errors.Is(err, stopErr) {
		t.Fatalf("runServe() error = %v, want wrapped %v", err, stopErr)
	}
	if captured == nil {
		t.Fatal("expected merged config to be captured before validation failure")
	}

	return captured
}

func testServeConfig() *config.Config {
	cfg := config.Defaults()
	cfg.Listen.Socket = ""
	cfg.Listen.Address = "127.0.0.1:0"
	cfg.Health.Enabled = false
	cfg.Log.AccessLog = false
	return &cfg
}

func stubCompiledRules() []*filter.CompiledRule {
	return []*filter.CompiledRule{}
}

func TestApplyFlagOverridesErrorBranches(t *testing.T) {
	tests := []string{
		"listen-socket",
		"upstream-socket",
		"log-format",
		"deny-verbosity",
	}

	for _, name := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := config.Defaults()
			cmd := &cobra.Command{Use: "serve"}
			cmd.Flags().Int(name, 0, "")
			if err := cmd.Flags().Set(name, "1"); err != nil {
				t.Fatalf("set %s: %v", name, err)
			}

			err := applyFlagOverrides(cmd, &cfg)
			if err == nil {
				t.Fatal("expected applyFlagOverrides() to fail")
			}
			if !strings.Contains(err.Error(), "get "+name+" flag") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestCreateListenerAndListenUnixSocketErrorPaths(t *testing.T) {
	addrInUseErr := fmt.Errorf("listen unix: %w", syscall.EADDRINUSE)

	t.Run("create listener returns unix listen error", func(t *testing.T) {
		deps := newServeTestDeps()
		deps.listenNetwork = func(network, address string) (net.Listener, error) {
			return nil, errors.New("boom")
		}

		_, err := deps.createListener(&config.Config{
			Listen: config.ListenConfig{
				Socket:     "/tmp/test.sock",
				SocketMode: "0600",
			},
		})
		if err == nil || !strings.Contains(err.Error(), "boom") {
			t.Fatalf("expected unix listen error, got: %v", err)
		}
	})

	t.Run("listen unix socket returns non address-in-use error", func(t *testing.T) {
		deps := newServeTestDeps()
		deps.listenNetwork = func(network, address string) (net.Listener, error) {
			return nil, errors.New("boom")
		}

		_, err := deps.listenUnixSocket("/tmp/test.sock")
		if err == nil || !strings.Contains(err.Error(), "boom") {
			t.Fatalf("expected direct listen error, got: %v", err)
		}
	})

	t.Run("listen unix socket returns stat error", func(t *testing.T) {
		deps := newServeTestDeps()
		listenNetworkCalls := 0
		deps.isAddrInUse = func(error) bool { return true }
		deps.listenNetwork = func(network, address string) (net.Listener, error) {
			listenNetworkCalls++
			return nil, addrInUseErr
		}
		deps.lstatPath = func(string) (os.FileInfo, error) {
			return nil, errors.New("stat failed")
		}

		_, err := deps.listenUnixSocket("/tmp/test.sock")
		if err == nil || !strings.Contains(err.Error(), "could not inspect") {
			t.Fatalf("expected stat error, got: %v", err)
		}
		if listenNetworkCalls != 1 {
			t.Fatalf("listen calls = %d, want 1", listenNetworkCalls)
		}
	})

	t.Run("listen unix socket returns remove error", func(t *testing.T) {
		deps := newServeTestDeps()
		deps.isAddrInUse = func(error) bool { return true }
		deps.listenNetwork = func(network, address string) (net.Listener, error) {
			return nil, addrInUseErr
		}
		deps.lstatPath = func(string) (os.FileInfo, error) {
			return serveTestFileInfo{mode: os.ModeSocket | 0o600}, nil
		}
		deps.probeUnixSocket = func(string) error { return syscall.ECONNREFUSED }
		deps.removePath = func(string) error {
			return errors.New("remove failed")
		}

		_, err := deps.listenUnixSocket("/tmp/test.sock")
		if err == nil {
			t.Fatal("expected listenUnixSocket() to fail")
		}
		if !strings.Contains(err.Error(), "remove stale socket") && !strings.Contains(err.Error(), "address already in use") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("listen unix socket ignores not exist on remove", func(t *testing.T) {
		deps := newServeTestDeps()
		listenCalls := 0
		deps.isAddrInUse = func(error) bool { return true }
		deps.listenNetwork = func(network, address string) (net.Listener, error) {
			listenCalls++
			if listenCalls == 1 {
				return nil, addrInUseErr
			}
			return &serveTestListener{}, nil
		}
		deps.lstatPath = func(string) (os.FileInfo, error) {
			return serveTestFileInfo{mode: os.ModeSocket | 0o600}, nil
		}
		deps.probeUnixSocket = func(string) error { return syscall.ECONNREFUSED }
		deps.removePath = func(string) error {
			return os.ErrNotExist
		}

		ln, err := deps.listenUnixSocket("/tmp/test.sock")
		if err != nil {
			t.Fatalf("expected success, got: %v", err)
		}
		_ = ln.Close()
		if listenCalls != 2 {
			t.Fatalf("listen calls = %d, want 2", listenCalls)
		}
	})

	t.Run("listen unix socket returns second listen error", func(t *testing.T) {
		deps := newServeTestDeps()
		listenCalls := 0
		deps.isAddrInUse = func(error) bool { return true }
		deps.listenNetwork = func(network, address string) (net.Listener, error) {
			listenCalls++
			if listenCalls == 1 {
				return nil, addrInUseErr
			}
			return nil, errors.New("second boom")
		}
		deps.lstatPath = func(string) (os.FileInfo, error) {
			return serveTestFileInfo{mode: os.ModeSocket | 0o600}, nil
		}
		deps.probeUnixSocket = func(string) error { return syscall.ECONNREFUSED }
		deps.removePath = func(string) error {
			return nil
		}

		_, err := deps.listenUnixSocket("/tmp/test.sock")
		if err == nil || !strings.Contains(err.Error(), "second boom") {
			t.Fatalf("expected second listen error, got: %v", err)
		}
	})
}

func TestRunServeErrorPaths(t *testing.T) {
	newRunServeDeps := func() *serveDeps {
		deps := newServeTestDeps()
		deps.loadConfig = func(string) (*config.Config, error) {
			return testServeConfig(), nil
		}
		deps.newLogger = func(level, format, output string) (*slog.Logger, io.Closer, error) {
			return newDiscardLogger(), nil, nil
		}
		deps.validateRules = func(*config.Config) ([]*filter.CompiledRule, error) {
			return stubCompiledRules(), nil
		}
		return deps
	}

	t.Run("load config", func(t *testing.T) {
		deps := newRunServeDeps()
		deps.loadConfig = func(string) (*config.Config, error) {
			return nil, errors.New("boom")
		}

		err := runServeWithDeps(newServeCommand(), nil, deps)
		if err == nil || !strings.Contains(err.Error(), "config load: boom") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("flag overrides", func(t *testing.T) {
		deps := newRunServeDeps()
		cmd := &cobra.Command{Use: "serve"}
		cmd.Flags().Int("listen-socket", 0, "")
		if err := cmd.Flags().Set("listen-socket", "1"); err != nil {
			t.Fatalf("set listen-socket: %v", err)
		}

		err := runServeWithDeps(cmd, nil, deps)
		if err == nil || !strings.Contains(err.Error(), "apply flag overrides") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("logger", func(t *testing.T) {
		deps := newRunServeDeps()
		deps.newLogger = func(level, format, output string) (*slog.Logger, io.Closer, error) {
			return nil, nil, errors.New("boom")
		}

		err := runServeWithDeps(newServeCommand(), nil, deps)
		if err == nil || !strings.Contains(err.Error(), "logger: boom") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("audit logger", func(t *testing.T) {
		deps := newRunServeDeps()
		cfg := testServeConfig()
		cfg.Log.Audit.Enabled = true
		deps.loadConfig = func(string) (*config.Config, error) {
			return cfg, nil
		}
		deps.newAuditLogger = func(format, output string) (*logging.AuditLogger, io.Closer, error) {
			return nil, nil, errors.New("audit boom")
		}

		err := runServeWithDeps(newServeCommand(), nil, deps)
		if err == nil || !strings.Contains(err.Error(), "audit logger: audit boom") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("validate before opening log output", func(t *testing.T) {
		// The unknown-variable warning goes to stderr before validation on
		// purpose, so this clean-stderr assertion needs a clean SOCKGUARD_*
		// environment: the podman integration job exports
		// SOCKGUARD_TEST_PODMAN_SOCKET, which binds to no config key.
		clearSockguardEnv(t)
		deps := newRunServeDeps()
		var errOut strings.Builder
		cmd := newServeCommand()
		cmd.SetErr(&errOut)

		loggerCalls := 0
		deps.newLogger = func(level, format, output string) (*slog.Logger, io.Closer, error) {
			loggerCalls++
			return newDiscardLogger(), &serveTestCloser{err: errors.New("close boom")}, nil
		}
		deps.validateRules = func(*config.Config) ([]*filter.CompiledRule, error) {
			return nil, errors.New("validation boom")
		}

		err := runServeWithDeps(cmd, nil, deps)
		if err == nil || !strings.Contains(err.Error(), "config validation: validation boom") {
			t.Fatalf("unexpected error: %v", err)
		}
		if loggerCalls != 0 {
			t.Fatalf("newLogger calls = %d, want 0 for invalid config", loggerCalls)
		}
		if errOut.String() != "" {
			t.Fatalf("unexpected pre-validation logger output: %q", errOut.String())
		}
	})

	t.Run("close audit log output", func(t *testing.T) {
		deps := newRunServeDeps()
		cfg := testServeConfig()
		cfg.Log.Audit.Enabled = true
		deps.loadConfig = func(string) (*config.Config, error) {
			return cfg, nil
		}

		var errOut strings.Builder
		cmd := newServeCommand()
		cmd.SetErr(&errOut)

		deps.newAuditLogger = func(format, output string) (*logging.AuditLogger, io.Closer, error) {
			auditLogger := logging.NewAuditLogger(io.Discard)
			return auditLogger, &serveTestAuditCloser{logger: auditLogger, err: errors.New("audit close boom")}, nil
		}
		deps.dialUpstream = func(network, address string, timeout time.Duration) (net.Conn, error) {
			return &serveTestConn{}, nil
		}
		deps.createServeListener = func(*config.Config) (net.Listener, error) {
			return &serveTestListener{}, nil
		}
		deps.startServing = func(server *http.Server, ln net.Listener, errCh chan<- error) {
			errCh <- http.ErrServerClosed
		}
		deps.notifySignals = func(c chan<- os.Signal, _ ...os.Signal) {}
		deps.shutdownServer = func(server *http.Server, ctx context.Context) error {
			return nil
		}

		if err := runServeWithDeps(cmd, nil, deps); err == nil || !strings.Contains(err.Error(), "server error") {
			t.Fatalf("runServeWithDeps() error = %v, want premature Serve error", err)
		}
		if !strings.Contains(errOut.String(), "failed to close audit log output: audit close boom") {
			t.Fatalf("expected audit log output close warning, got: %q", errOut.String())
		}
	})

	t.Run("nil audit log closer", func(t *testing.T) {
		deps := newRunServeDeps()
		cfg := testServeConfig()
		cfg.Log.Audit.Enabled = true
		deps.loadConfig = func(string) (*config.Config, error) {
			return cfg, nil
		}

		auditLogger := logging.NewAuditLogger(io.Discard)
		t.Cleanup(func() {
			_ = auditLogger.Close()
		})
		deps.newAuditLogger = func(format, output string) (*logging.AuditLogger, io.Closer, error) {
			return auditLogger, nil, nil
		}
		deps.validateRules = func(*config.Config) ([]*filter.CompiledRule, error) {
			return nil, errors.New("validation boom")
		}

		err := runServeWithDeps(newServeCommand(), nil, deps)
		if err == nil || !strings.Contains(err.Error(), "config validation: validation boom") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("audit log pipeline", func(t *testing.T) {
		deps := newRunServeDeps()
		cfg := testServeConfig()
		cfg.Log.Audit.Enabled = true
		deps.loadConfig = func(string) (*config.Config, error) {
			return cfg, nil
		}

		var auditBuf bytes.Buffer
		deps.newAuditLogger = func(format, output string) (*logging.AuditLogger, io.Closer, error) {
			auditLogger := logging.NewAuditLogger(&auditBuf)
			return auditLogger, auditLogger, nil
		}
		deps.dialUpstream = func(network, address string, timeout time.Duration) (net.Conn, error) {
			return &serveTestConn{}, nil
		}
		deps.createServeListener = func(*config.Config) (net.Listener, error) {
			return &serveTestListener{addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2375}}, nil
		}
		deps.startServing = func(server *http.Server, ln net.Listener, errCh chan<- error) {
			req := httptest.NewRequest(http.MethodGet, "/v1.45/denied", nil)
			req.RemoteAddr = "198.51.100.10:4444"
			req.Header.Set("X-Request-ID", "client-123")
			rec := httptest.NewRecorder()
			server.Handler.ServeHTTP(rec, req)
			errCh <- http.ErrServerClosed
		}

		if err := runServeWithDeps(newServeCommand(), nil, deps); err == nil || !strings.Contains(err.Error(), "server error") {
			t.Fatalf("runServeWithDeps() error = %v, want premature Serve error", err)
		}

		var event map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(auditBuf.Bytes()), &event); err != nil {
			t.Fatalf("json.Unmarshal(audit event): %v\nbody: %s", err, auditBuf.String())
		}
		if got := event["decision"]; got != "deny" {
			t.Fatalf("decision = %#v, want %q", got, "deny")
		}
		if got := event["normalized_path"]; got != "/denied" {
			t.Fatalf("normalized_path = %#v, want %q", got, "/denied")
		}
		if got := event["reason_code"]; got != "no_matching_allow_rule" {
			t.Fatalf("reason_code = %#v, want %q", got, "no_matching_allow_rule")
		}
		if got := event["client_request_id"]; got != "client-123" {
			t.Fatalf("client_request_id = %#v, want %q", got, "client-123")
		}
	})

	t.Run("upstream dial variants", func(t *testing.T) {
		tests := []struct {
			name string
			err  error
			want string
		}{
			{name: "not found", err: os.ErrNotExist, want: "upstream socket not found"},
			{name: "permission", err: os.ErrPermission, want: "permission denied on upstream socket"},
			{name: "unreachable", err: errors.New("boom"), want: "upstream socket unreachable"},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				deps := newRunServeDeps()
				deps.dialUpstream = func(network, address string, timeout time.Duration) (net.Conn, error) {
					return nil, tt.err
				}

				err := runServeWithDeps(newServeCommand(), nil, deps)
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("unexpected error: %v", err)
				}
			})
		}
	})

	t.Run("listener", func(t *testing.T) {
		deps := newRunServeDeps()
		deps.dialUpstream = func(network, address string, timeout time.Duration) (net.Conn, error) {
			return &serveTestConn{}, nil
		}
		deps.createServeListener = func(*config.Config) (net.Listener, error) {
			return nil, errors.New("listen boom")
		}

		err := runServeWithDeps(newServeCommand(), nil, deps)
		if err == nil || !strings.Contains(err.Error(), "listener: listen boom") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestRunServeConfigSourcePrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sockguard.yaml")

	yaml := `
listen:
  socket: /file/sockguard.sock
upstream:
  socket: /file/docker.sock
log:
  level: error
  format: text
  output: file.log
response:
  deny_verbosity: minimal
`
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	t.Setenv("SOCKGUARD_LISTEN_SOCKET", "/env/sockguard.sock")
	t.Setenv("SOCKGUARD_UPSTREAM_SOCKET", "/env/docker.sock")
	t.Setenv("SOCKGUARD_LOG_LEVEL", "warn")
	t.Setenv("SOCKGUARD_LOG_FORMAT", "json")
	t.Setenv("SOCKGUARD_LOG_OUTPUT", "stdout")
	t.Setenv("SOCKGUARD_RESPONSE_DENY_VERBOSITY", "verbose")

	cmd := newServeCommand()
	if err := cmd.Flags().Set("listen-socket", "/flag/sockguard.sock"); err != nil {
		t.Fatalf("set listen-socket: %v", err)
	}
	if err := cmd.Flags().Set("upstream-socket", "/flag/docker.sock"); err != nil {
		t.Fatalf("set upstream-socket: %v", err)
	}
	if err := cmd.Flags().Set("log-level", "debug"); err != nil {
		t.Fatalf("set log-level: %v", err)
	}
	if err := cmd.Flags().Set("log-format", "console"); err != nil {
		t.Fatalf("set log-format: %v", err)
	}
	if err := cmd.Flags().Set("deny-verbosity", "minimal"); err != nil {
		t.Fatalf("set deny-verbosity: %v", err)
	}

	cfg := captureMergedServeConfig(t, newServeTestDeps(), cmd, cfgPath)

	tests := []struct {
		name string
		got  func(*config.Config) string
		want string
	}{
		{
			name: "listen socket uses flag over env, file, and default",
			got:  func(cfg *config.Config) string { return cfg.Listen.Socket },
			want: "/flag/sockguard.sock",
		},
		{
			name: "upstream socket uses flag over env, file, and default",
			got:  func(cfg *config.Config) string { return cfg.Upstream.Socket },
			want: "/flag/docker.sock",
		},
		{
			name: "log level uses flag over env, file, and default",
			got:  func(cfg *config.Config) string { return cfg.Log.Level },
			want: "debug",
		},
		{
			name: "log format uses flag over env, file, and default",
			got:  func(cfg *config.Config) string { return cfg.Log.Format },
			want: "console",
		},
		{
			name: "deny verbosity uses flag over env, file, and default",
			got:  func(cfg *config.Config) string { return cfg.Response.DenyVerbosity },
			want: "minimal",
		},
		{
			name: "log output uses env over file and default when no flag exists",
			got:  func(cfg *config.Config) string { return cfg.Log.Output },
			want: "stdout",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.got(cfg); got != tt.want {
				t.Fatalf("value = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRunServeLifecyclePaths(t *testing.T) {
	newLifecycleDeps := func() *serveDeps {
		deps := newServeTestDeps()
		deps.loadConfig = func(string) (*config.Config, error) {
			cfg := testServeConfig()
			cfg.Listen.Socket = "/tmp/sockguard-test.sock"
			cfg.Listen.Address = ""
			cfg.Health.Enabled = true
			cfg.Log.AccessLog = true
			return cfg, nil
		}
		deps.newLogger = func(level, format, output string) (*slog.Logger, io.Closer, error) {
			return newDiscardLogger(), nil, nil
		}
		deps.validateRules = func(*config.Config) ([]*filter.CompiledRule, error) {
			return stubCompiledRules(), nil
		}
		deps.dialUpstream = func(network, address string, timeout time.Duration) (net.Conn, error) {
			return &serveTestConn{closeErr: errors.New("close boom")}, nil
		}
		deps.createServeListener = func(*config.Config) (net.Listener, error) {
			return &serveTestListener{closeErr: errors.New("listener close boom")}, nil
		}
		return deps
	}

	t.Run("server error", func(t *testing.T) {
		deps := newLifecycleDeps()
		shutdownCalled := false
		removeCalled := false
		deps.startServing = func(server *http.Server, ln net.Listener, errCh chan<- error) {
			errCh <- errors.New("serve boom")
		}
		deps.notifySignals = func(c chan<- os.Signal, _ ...os.Signal) {}
		deps.shutdownServer = func(server *http.Server, ctx context.Context) error {
			shutdownCalled = true
			return nil
		}
		deps.lstatPath = func(string) (os.FileInfo, error) { return socketFileInfo(1), nil }
		deps.removePath = func(string) error {
			removeCalled = true
			return nil
		}

		err := runServeWithDeps(newServeCommand(), nil, deps)
		if err == nil || !strings.Contains(err.Error(), "server error: serve boom") {
			t.Fatalf("unexpected error: %v", err)
		}
		if !shutdownCalled {
			t.Fatal("expected shutdownServer for whole-group drain on serve error")
		}
		if !removeCalled {
			t.Fatal("expected socket cleanup after whole-group drain on serve error")
		}
	})

	t.Run("server closed", func(t *testing.T) {
		deps := newLifecycleDeps()
		deps.startServing = func(server *http.Server, ln net.Listener, errCh chan<- error) {
			errCh <- http.ErrServerClosed
		}
		deps.notifySignals = func(c chan<- os.Signal, _ ...os.Signal) {}
		deps.shutdownServer = func(server *http.Server, ctx context.Context) error {
			return nil
		}
		deps.removePath = func(string) error { return nil }

		if err := runServeWithDeps(newServeCommand(), nil, deps); err == nil || !strings.Contains(err.Error(), "server error") {
			t.Fatalf("runServe() error = %v, want premature Serve error", err)
		}
	})

	t.Run("signal shutdown with cleanup errors", func(t *testing.T) {
		deps := newLifecycleDeps()
		deps.startServing = func(server *http.Server, ln net.Listener, errCh chan<- error) {}
		deps.notifySignals = func(c chan<- os.Signal, _ ...os.Signal) {
			c <- syscall.SIGINT
		}
		// server.shutdown_grace, not deps.shutdownGracePeriod directly, now
		// drives the shutdownCtx deadline (see effectiveShutdownGracePeriod);
		// a negative value here reproduces the already-expired context this
		// subtest depends on, bypassing the config-load validation that
		// would normally reject it (validateRules is stubbed above).
		deps.loadConfig = func(string) (*config.Config, error) {
			cfg := testServeConfig()
			cfg.Listen.Socket = "/tmp/sockguard-test.sock"
			cfg.Listen.Address = ""
			cfg.Health.Enabled = true
			cfg.Log.AccessLog = true
			cfg.Server.ShutdownGrace = "-1s"
			return cfg, nil
		}
		deps.shutdownServer = func(server *http.Server, ctx context.Context) error {
			if ctx.Err() == nil {
				t.Fatal("expected expired shutdown context")
			}
			return errors.New("shutdown boom")
		}
		deps.removePath = func(string) error { return errors.New("remove boom") }
		deps.now = func() time.Time { return time.Unix(0, 0) }

		if err := runServeWithDeps(newServeCommand(), nil, deps); err != nil {
			t.Fatalf("runServe() error = %v", err)
		}
	})
}

func TestVerifyUpstreamReachable(t *testing.T) {
	t.Run("error mapping", func(t *testing.T) {
		tests := []struct {
			name string
			err  error
			want string
		}{
			{name: "not found", err: os.ErrNotExist, want: "upstream socket not found"},
			{name: "permission", err: os.ErrPermission, want: "permission denied on upstream socket"},
			{name: "unreachable", err: errors.New("boom"), want: "upstream socket unreachable"},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				deps := newServeTestDeps()
				deps.dialUpstream = func(network, address string, timeout time.Duration) (net.Conn, error) {
					return nil, tt.err
				}

				err := deps.verifyUpstreamReachable("/var/run/docker.sock", newDiscardLogger())
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("unexpected error: %v", err)
				}
			})
		}
	})

	t.Run("close failure is debug logged", func(t *testing.T) {
		deps := newServeTestDeps()
		collector := &testhelp.CollectingHandler{}
		logger := collector.Logger()

		deps.dialUpstream = func(network, address string, timeout time.Duration) (net.Conn, error) {
			return &serveTestConn{closeErr: errors.New("close boom")}, nil
		}

		if err := deps.verifyUpstreamReachable("/var/run/docker.sock", logger); err != nil {
			t.Fatalf("verifyUpstreamReachable() error = %v", err)
		}
		if !collector.HasMessage("failed to close upstream check connection") {
			t.Fatalf("expected debug close log, got: %+v", collector.Records())
		}
	})
}

func TestVerifyUpstreamReachableMissingSocket(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	err := newServeDeps().verifyUpstreamReachable(shortSocketPath(t, "missing-upstream"), logger)
	if err == nil || !strings.Contains(err.Error(), "upstream socket not found") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestWithUmaskReturnsCallbackResult(t *testing.T) {
	t.Parallel()

	child := filepath.Join(t.TempDir(), "child")
	ln := &serveTestListener{}
	deps := newServeTestDeps()
	// The real umask would also affect files created by parallel tests.
	deps.umask = func(int) int { return 0o022 }
	got, err := deps.withUmask(0o177, func() (net.Listener, error) {
		if err := os.Mkdir(child, 0o700); err != nil {
			return nil, err
		}
		return ln, nil
	})
	if err != nil {
		t.Fatalf("withUmask() error = %v", err)
	}
	if got != ln {
		t.Fatalf("listener = %v, want %v", got, ln)
	}
	info, err := os.Stat(child)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Fatalf("unrelated directory mode = %04o, want 0700", got)
	}
}

func TestRunServeDoesNotWarnWhenDeferredListenerCloseReturnsNetErrClosed(t *testing.T) {
	deps := newServeTestDeps()
	deps.loadConfig = func(string) (*config.Config, error) {
		cfg := testServeConfig()
		cfg.Listen.Address = "127.0.0.1:2375"
		return cfg, nil
	}

	collector := &testhelp.CollectingHandler{}
	deps.newLogger = func(level, format, output string) (*slog.Logger, io.Closer, error) {
		return collector.Logger(), nil, nil
	}
	deps.validateRules = func(*config.Config) ([]*filter.CompiledRule, error) {
		return stubCompiledRules(), nil
	}
	deps.dialUpstream = func(network, address string, timeout time.Duration) (net.Conn, error) {
		return &serveTestConn{}, nil
	}

	listener := &serveTestSequentialCloseListener{
		closeErrs: []error{nil, net.ErrClosed},
	}
	deps.createServeListener = func(*config.Config) (net.Listener, error) {
		return listener, nil
	}
	deps.startServing = func(server *http.Server, ln net.Listener, errCh chan<- error) {}
	deps.notifySignals = func(c chan<- os.Signal, _ ...os.Signal) {
		c <- syscall.SIGINT
	}
	deps.shutdownServer = func(server *http.Server, ctx context.Context) error {
		return listener.Close()
	}

	if err := runServeWithDeps(newServeCommand(), nil, deps); err != nil {
		t.Fatalf("runServe() error = %v", err)
	}

	if listener.closeCalls != 2 {
		t.Fatalf("listener close calls = %d, want 2", listener.closeCalls)
	}
	if collector.HasMessage("failed to close listener") {
		t.Fatalf("unexpected listener-close warning for net.ErrClosed: %+v", collector.Records())
	}
}

func TestServeHelperDefaults(t *testing.T) {
	deps := newServeDeps()
	errCh := make(chan error, 1)
	server := newHTTPServer(http.NotFoundHandler())
	listener := &serveTestListener{acceptErr: errors.New("accept boom")}

	deps.startServing(server, listener, errCh)

	err := <-errCh
	if err == nil || !strings.Contains(err.Error(), "accept boom") {
		t.Fatalf("unexpected serve error: %v", err)
	}

	if err := deps.shutdownServer(newHTTPServer(http.NotFoundHandler()), context.Background()); err != nil {
		t.Fatalf("shutdownServer() error = %v", err)
	}
}
