package cmd

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/imagetrust"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/policybundle"
	"github.com/codeswhat/sockguard/v3/app/internal/ui"
	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

type serveDeps struct {
	loadConfig func(string) (*config.Config, error)
	// loadConfigData, when set, replaces loadConfig and also returns the YAML
	// bytes it parsed so the unknown-key warning inspects those exact bytes.
	loadConfigData func(string) (*config.Config, []byte, error)
	// loadConfigRequired, when set, is what a hot reload uses: it errors when
	// the file can't be read instead of falling back to defaults.
	loadConfigRequired  func(string) (*config.Config, []byte, error)
	loadConfigBytes     func([]byte) (*config.Config, error)
	readConfigBytes     func(string) ([]byte, error)
	newLogger           func(string, string, string) (*slog.Logger, io.Closer, error)
	newAuditLogger      func(string, string) (*logging.AuditLogger, io.Closer, error)
	validateRules       func(*config.Config) ([]*filter.CompiledRule, error)
	dialUpstream        func(string, string, time.Duration) (net.Conn, error)
	listenNetwork       func(string, string) (net.Listener, error)
	lstatPath           func(string) (os.FileInfo, error)
	statPath            func(string) (os.FileInfo, error)
	isAddrInUse         func(error) bool
	createServeListener func(*config.Config) (net.Listener, error)
	createAdminListener func(*config.Config) (net.Listener, error)
	// createNamedListener binds one explicit listeners[*] entry (#149). Only
	// used when len(cfg.Listeners) > 0 — the legacy single-listener path
	// keeps going through createServeListener above so its existing test
	// doubles keep working unchanged.
	createNamedListener func(*config.Config, config.ListenerConfig) (net.Listener, error)
	// probeUnixSocket returns the result of connecting to a unix socket path
	// found at bind time (EADDRINUSE). Only an error matching ECONNREFUSED is
	// proof that the socket is stale; nil means live and every other error is
	// ambiguous and must preserve the path (#149).
	probeUnixSocket func(string) error
	// probeUpstream classifies the engine behind the upstream from its
	// GET /version response. Seam of the same shape as dialUpstream and
	// probeUnixSocket above: production binds upstreamflavor.Probe (pinned by
	// TestServeDepsBindTheRealUpstreamFlavorProbe), and tests that only care
	// about listener lifecycle stub it rather than standing up a fake daemon.
	// It probes every endpoint, including explicit-flavor configurations.
	probeUpstream func(context.Context, *http.Client) (upstreamflavor.Capabilities, error)
	// probeCgroup reads the daemon's cgroup setup from GET /info. It
	// only runs when a cgroup-v1 opt-in is configured. Nil is treated as
	// "unknown" so a bare serveDeps in a test fails closed.
	probeCgroup         func(context.Context, *http.Client) (upstreamflavor.CgroupInfo, error)
	chown               func(string, int, int) error
	buildBundleVerifier func(config.PolicyBundleConfig) (policybundle.Verifier, error)
	loadBundleEntity    func(string) (verify.SignedEntity, error)
	notifySignals       func(chan<- os.Signal, ...os.Signal)
	startServing        func(*http.Server, net.Listener, chan<- error)
	shutdownServer      func(*http.Server, context.Context) error
	removePath          func(string) error
	now                 func() time.Time
	isTerminal          func(io.Writer) bool
	shutdownGracePeriod time.Duration
	umask               func(int) int
	umaskMu             *sync.Mutex
}

var processUmaskMu sync.Mutex

func newServeDeps() *serveDeps {
	deps := &serveDeps{
		loadConfig:          config.Load,
		loadConfigBytes:     config.LoadBytes,
		readConfigBytes:     config.ReadFile,
		newLogger:           logging.New,
		newAuditLogger:      logging.NewAudit,
		validateRules:       validateAndCompileRules,
		dialUpstream:        net.DialTimeout,
		listenNetwork:       net.Listen,
		lstatPath:           os.Lstat,
		statPath:            os.Stat,
		isAddrInUse:         isAddrInUse,
		probeUnixSocket:     defaultProbeUnixSocket,
		probeUpstream:       upstreamflavor.Probe,
		probeCgroup:         upstreamflavor.ProbeCgroup,
		chown:               os.Chown,
		buildBundleVerifier: defaultBuildBundleVerifier,
		loadBundleEntity:    policybundle.LoadBundle,
		notifySignals:       signal.Notify,
		startServing:        defaultServeStart,
		shutdownServer:      defaultServeShutdown,
		removePath:          os.Remove,
		now:                 time.Now,
		isTerminal:          ui.IsTerminal,
		shutdownGracePeriod: 30 * time.Second,
		umask:               syscall.Umask,
		umaskMu:             &processUmaskMu,
	}
	deps.createServeListener = deps.createListener
	deps.createAdminListener = deps.createAdminListenerImpl
	deps.createNamedListener = deps.createNamedListenerImpl
	return deps
}

// defaultBuildBundleVerifier compiles a policy_bundle config into a
// runtime Verifier. The result is bound at startup and reused across every
// reload because policy_bundle's trust material is reload-immutable.
//
// When pb.Enabled=false the returned Verifier rejects calls — wiring code
// must guard on Enabled before invoking Verify.
var loadBundleTrustedMaterial = imagetrust.LoadLiveTrustedRoot

func defaultBuildBundleVerifier(pb config.PolicyBundleConfig) (policybundle.Verifier, error) {
	return buildBundleVerifier(pb, loadBundleTrustedMaterial)
}

func buildBundleVerifier(
	pb config.PolicyBundleConfig,
	loadTrustedMaterial func() (root.TrustedMaterial, error),
) (policybundle.Verifier, error) {
	raw := policybundle.RawConfig{
		Enabled:               pb.Enabled,
		RequireRekorInclusion: pb.RequireRekorInclusion,
		VerifyTimeoutStr:      pb.VerifyTimeout,
	}
	for _, k := range pb.AllowedSigningKeys {
		raw.AllowedSigningKeys = append(raw.AllowedSigningKeys, policybundle.SigningKeyConfig{PEM: k.PEM})
	}
	for _, kl := range pb.AllowedKeyless {
		raw.AllowedKeyless = append(raw.AllowedKeyless, policybundle.KeylessConfig{
			Issuer:         kl.Issuer,
			SubjectPattern: kl.SubjectPattern,
		})
	}
	cfg, err := policybundle.BuildConfig(raw)
	if err != nil {
		return nil, err
	}
	if len(cfg.AllowedKeyless) > 0 {
		trustedMaterial, loadErr := loadTrustedMaterial()
		if loadErr != nil {
			return nil, fmt.Errorf("policy_bundle: load keyless trust root: %w", loadErr)
		}
		cfg.TrustedMaterial = trustedMaterial
	}
	return policybundle.New(cfg)
}

func defaultServeStart(server *http.Server, ln net.Listener, errCh chan<- error) {
	errCh <- server.Serve(ln)
}

func defaultServeShutdown(server *http.Server, ctx context.Context) error {
	return server.Shutdown(ctx)
}

func (d *serveDeps) verifyUpstreamReachable(upstreamSocket string, logger *slog.Logger) error {
	conn, err := d.dialUpstream("unix", upstreamSocket, 5*time.Second)
	if err != nil {
		switch {
		case errors.Is(err, os.ErrNotExist):
			return &missingUpstreamSocketError{path: upstreamSocket, err: err}
		case errors.Is(err, os.ErrPermission):
			return fmt.Errorf("permission denied on upstream socket (%s): %w", upstreamSocket, err)
		default:
			return fmt.Errorf("upstream socket unreachable (%s): %w", upstreamSocket, err)
		}
	}
	if closeErr := conn.Close(); closeErr != nil {
		logger.Debug("failed to close upstream check connection", "error", closeErr)
	}
	return nil
}

// missingUpstreamSocketError says what to do about an upstream socket that
// isn't there. The dial error repeats the path, so it is wrapped, not printed.
type missingUpstreamSocketError struct {
	path string
	err  error
}

func (e *missingUpstreamSocketError) Error() string {
	return fmt.Sprintf("upstream socket not found (%s). Mount the Docker socket there, or set --upstream-socket (or upstream.socket)", e.path)
}

func (e *missingUpstreamSocketError) Unwrap() error { return e.err }

func (d *serveDeps) createListener(cfg *config.Config) (net.Listener, error) {
	if cfg.Listen.Socket != "" {
		return d.createSocketListener("listen", cfg.Listen.Socket, cfg.Listen.SocketMode, cfg.Listen.SocketUID, cfg.Listen.SocketGID)
	}

	return d.createTCPListener(cfg.Listen.Address, cfg.Listen.TLS)
}

// createAdminListenerImpl builds the dedicated admin listener described by
// cfg.Admin.Listen. It reuses createSocketListener / createTCPListener so the
// hardened socket-mode and mTLS posture stays in lockstep with the main
// listener — the only difference is which config sub-block feeds the inputs.
// Callers must guard with cfg.Admin.Listen.Configured(); calling this with
// an unconfigured Listen returns an error rather than silently binding 0.0.0.0.
func (d *serveDeps) createAdminListenerImpl(cfg *config.Config) (net.Listener, error) {
	listen := cfg.Admin.Listen
	if !listen.Configured() {
		return nil, fmt.Errorf("admin listener not configured")
	}
	if listen.Socket != "" {
		if cfg.Approvals.Enabled {
			return d.createApprovalAdminSocket(listen)
		}
		return d.createSocketListener("admin.listen", listen.Socket, listen.SocketMode, listen.SocketUID, listen.SocketGID)
	}
	return d.createTCPListener(listen.Address, listen.TLS)
}

// createApprovalAdminSocket binds the admin socket an operator approves
// through. Whoever can connect to it can decide a held request, so its access
// control is the file's owner and mode. An abstract socket has neither, and a
// socket that did not come up owned by this process or the configured owner
// with no more access than the configured mode is closed and removed rather
// than served.
func (d *serveDeps) createApprovalAdminSocket(listen config.AdminListenConfig) (net.Listener, error) {
	if strings.HasPrefix(listen.Socket, "@") || strings.ContainsRune(listen.Socket, 0) {
		return nil, fmt.Errorf("admin.listen.socket %q is an abstract unix socket: it has no owner or mode, so with approvals enabled any local process could decide a held request", listen.Socket)
	}
	fileMode, err := socketListenFileMode("admin.listen", listen.SocketMode, listen.SocketGID)
	if err != nil {
		return nil, err
	}
	ln, err := d.createSocketListener("admin.listen", listen.Socket, listen.SocketMode, listen.SocketUID, listen.SocketGID)
	if err != nil {
		return nil, err
	}
	info, statErr := d.lstatPath(listen.Socket)
	if verr := verifyApprovalAdminSocket(listen.Socket, info, statErr, fileMode, listen.SocketUID, listen.SocketGID); verr != nil {
		_ = ln.Close()
		_ = removeSocketIfOwned(d, listen.Socket, socketIdentityFromFileInfo(info))
		return nil, verr
	}
	return ln, nil
}

// verifyApprovalAdminSocket checks the bound admin socket after the fact: it
// must be a socket, owned by the configured uid or else this process, carry no
// permission bit beyond the configured mode, and have no access for others.
func verifyApprovalAdminSocket(path string, info os.FileInfo, statErr error, want os.FileMode, uid, gid *int) error {
	if statErr != nil {
		return fmt.Errorf("admin.listen.socket %q: cannot verify the bound socket: %w", path, statErr)
	}
	if info == nil || info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("admin.listen.socket %q is not a unix socket after bind", path)
	}
	if perm := info.Mode().Perm(); perm&^want != 0 || perm&0o007 != 0 {
		return fmt.Errorf("admin.listen.socket %q has mode %04o after bind, wider than the configured %04o", path, perm, want)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("admin.listen.socket %q: cannot read its owner after bind", path)
	}
	wantUID := os.Geteuid()
	if uid != nil {
		wantUID = *uid
	}
	if int(st.Uid) != wantUID {
		return fmt.Errorf("admin.listen.socket %q is owned by uid %d after bind, want %d", path, st.Uid, wantUID)
	}
	if gid != nil && int(st.Gid) != *gid {
		return fmt.Errorf("admin.listen.socket %q is owned by gid %d after bind, want %d", path, st.Gid, *gid)
	}
	return nil
}

// createNamedListenerImpl binds one explicit listeners[*] entry (#149). It is
// only reached when cfg.Listeners is non-empty — see EffectiveListeners and
// the createNamedListener field doc.
func (d *serveDeps) createNamedListenerImpl(cfg *config.Config, entry config.ListenerConfig) (net.Listener, error) {
	if entry.Socket != "" {
		return d.createSocketListener(fmt.Sprintf("listeners[%s]", entry.Name), entry.Socket, entry.SocketMode, entry.SocketUID, entry.SocketGID)
	}
	return d.createTCPListener(entry.Address, entry.TLS)
}

// createSocketListener binds a unix-socket listener under the hardened
// (0600, the default) or group-readable (0660, requires socket_gid) mode —
// see config.validateSocketOwnership, which is the authoritative validator;
// this is a defense-in-depth check that should never fire against a config
// that already passed config.Validate(). uid/gid, when non-nil, chown the
// freshly bound socket after listen succeeds.
func (d *serveDeps) createSocketListener(prefix, path, modeValue string, uid, gid *int) (net.Listener, error) {
	fileMode, err := socketListenFileMode(prefix, modeValue, gid)
	if err != nil {
		return nil, err
	}

	var ln net.Listener
	if fileMode == config.HardenedListenSocketFileMode {
		// Delegates to the unmodified default-mode path so its existing test
		// doubles (which call listenUnixSocket directly) keep working.
		ln, err = d.listenUnixSocket(path)
	} else {
		ln, err = d.listenUnixSocketWithMode(path, fileMode)
	}
	if err != nil {
		return nil, err
	}
	socketIdentity := statSocketIdentity(d.lstatPath, path)

	if uid == nil && gid == nil {
		return ln, nil
	}
	if err := d.chownSocket(path, uid, gid); err != nil {
		_ = ln.Close()
		_ = removeSocketIfOwned(d, path, socketIdentity)
		return nil, err
	}
	return ln, nil
}

// socketListenFileMode maps a validated socket_mode string to its
// os.FileMode, requiring an explicit gid for the group-readable mode —
// mirrors config.validateSocketOwnership so the runtime check and the
// config-time validator can never disagree about which combinations are
// legal.
func socketListenFileMode(prefix, modeValue string, gid *int) (os.FileMode, error) {
	switch strings.TrimSpace(modeValue) {
	case config.HardenedListenSocketMode:
		return config.HardenedListenSocketFileMode, nil
	case config.GroupReadableListenSocketMode:
		if gid == nil {
			return 0, fmt.Errorf("%s.socket_mode %q requires %s.socket_gid to be set explicitly; omit socket_gid and use %q for the default owner-only mode",
				prefix, config.GroupReadableListenSocketMode, prefix, config.HardenedListenSocketMode)
		}
		return config.GroupReadableListenSocketFileMode, nil
	default:
		return 0, fmt.Errorf("%s.socket_mode must be %q or %q (the latter requires %s.socket_gid), got %q",
			prefix, config.HardenedListenSocketMode, config.GroupReadableListenSocketMode, prefix, modeValue)
	}
}

func (d *serveDeps) chownSocket(path string, uid, gid *int) error {
	resolvedUID, resolvedGID := -1, -1
	if uid != nil {
		resolvedUID = *uid
	}
	if gid != nil {
		resolvedGID = *gid
	}
	if err := d.chown(path, resolvedUID, resolvedGID); err != nil {
		return fmt.Errorf("chown socket %q: %w", path, err)
	}
	return nil
}

func (d *serveDeps) createTCPListener(address string, tlsCfg config.ListenTLSConfig) (net.Listener, error) {
	ln, err := d.listenNetwork("tcp", address)
	if err != nil {
		return nil, err
	}
	if !tlsCfg.Complete() {
		return ln, nil
	}

	return d.wrapListenerWithTLS(ln, tlsCfg)
}

func (d *serveDeps) wrapListenerWithTLS(ln net.Listener, tlsCfg config.ListenTLSConfig) (net.Listener, error) {
	tlsConfig, err := config.BuildMutualTLSServerConfig(tlsCfg)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}

	return tls.NewListener(ln, tlsConfig), nil
}

func (d *serveDeps) listenUnixSocket(path string) (net.Listener, error) {
	return d.listenUnixSocketWithMode(path, config.HardenedListenSocketFileMode)
}

// listenUnixSocketWithMode binds a unix socket at the given file mode,
// replacing a stale socket left behind by a crashed previous instance.
//
// "Stale" is no longer inferred from EADDRINUSE alone (#149). Before
// unlinking anything, probeUnixSocket dials the path. A successful dial proves
// another process is actively serving. Only ECONNREFUSED proves the existing
// socket is dead; timeouts, ENOENT races, permission failures, and every other
// result are ambiguous and fail startup without removal. After the refused
// probe, a second Lstat must still identify the same socket inode/device that
// was inspected before the probe.
func (d *serveDeps) listenUnixSocketWithMode(path string, fileMode os.FileMode) (net.Listener, error) {
	return d.withUmask(socketCreateUmask(fileMode), func() (net.Listener, error) {
		ln, err := d.listenNetwork("unix", path)
		if err == nil {
			disableUnixListenerAutoUnlink(ln)
			return ln, nil
		}
		if !d.isAddrInUse(err) {
			return nil, err
		}

		info, statErr := d.lstatPath(path)
		if statErr != nil {
			return nil, fmt.Errorf("socket path already in use and could not inspect %q: %w", path, statErr)
		}
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("socket path %q exists and is not a socket", path)
		}
		before := socketIdentityFromFileInfo(info)
		probeErr := d.probeUnixSocket(path)
		if probeErr == nil {
			return nil, fmt.Errorf("socket path %q is actively serving another process; refusing to steal a live listener", path)
		}
		if !errors.Is(probeErr, syscall.ECONNREFUSED) {
			return nil, fmt.Errorf("socket path %q probe result is ambiguous; refusing to remove it: %w", path, probeErr)
		}
		afterInfo, afterErr := d.lstatPath(path)
		if afterErr != nil {
			return nil, fmt.Errorf("socket path %q changed during stale-socket probe: %w", path, afterErr)
		}
		if afterInfo.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("socket path %q changed during stale-socket probe and is no longer a socket", path)
		}
		after := socketIdentityFromFileInfo(afterInfo)
		if !before.valid || !after.valid || before != after {
			return nil, fmt.Errorf("socket path %q changed during stale-socket probe; refusing to remove it", path)
		}
		if removeErr := d.removePath(path); removeErr != nil {
			if !os.IsNotExist(removeErr) {
				return nil, fmt.Errorf("remove stale socket: %w", removeErr)
			}
		}

		ln, err = d.listenNetwork("unix", path)
		if err != nil {
			return nil, err
		}
		disableUnixListenerAutoUnlink(ln)
		return ln, nil
	})
}

func disableUnixListenerAutoUnlink(ln net.Listener) {
	if unixListener, ok := ln.(*net.UnixListener); ok {
		unixListener.SetUnlinkOnClose(false)
	}
}

// probeDialTimeout bounds the stale-socket probe's connect attempt. It is a
// package var rather than an inline literal so a test can read it back and a
// future caller can shrink it: net.DialTimeout treats a zero Duration as "no
// timeout at all", so an unbounded probe would hang bind-time startup on a
// socket whose listener never accepts instead of failing over to the
// ambiguous-error path that preserves the file.
var probeDialTimeout = 200 * time.Millisecond

// probeDial is the dialer defaultProbeUnixSocket connects through. Production
// binds net.DialTimeout; a test substitutes a recorder to observe the timeout
// the probe hands it. Same seam shape as the serveDeps.dialUpstream field, one
// level down: the probe itself is already stubbable, this makes the constant
// inside it observable.
var probeDial = net.DialTimeout

// defaultProbeUnixSocket dials path with a short timeout and returns the exact
// connect result so the caller can distinguish a proven ECONNREFUSED stale
// socket from every ambiguous failure.
func defaultProbeUnixSocket(path string) error {
	conn, err := probeDial("unix", path, probeDialTimeout)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

func (d *serveDeps) withUmask(mask int, fn func() (net.Listener, error)) (net.Listener, error) {
	d.umaskMu.Lock()
	defer d.umaskMu.Unlock()

	previous := d.umask(mask)
	ln, err := fn()
	d.umask(previous)

	return ln, err
}
