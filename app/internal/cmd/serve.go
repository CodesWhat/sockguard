package cmd

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/codeswhat/sockguard/v3/app/internal/admin"
	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/banner"
	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproxy"
	"github.com/codeswhat/sockguard/v3/app/internal/clientacl"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/credentialstream"
	"github.com/codeswhat/sockguard/v3/app/internal/dockerclient"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
	"github.com/codeswhat/sockguard/v3/app/internal/health"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/metrics"
	"github.com/codeswhat/sockguard/v3/app/internal/otlp"
	"github.com/codeswhat/sockguard/v3/app/internal/ownership"
	"github.com/codeswhat/sockguard/v3/app/internal/policybundle"
	"github.com/codeswhat/sockguard/v3/app/internal/proxy"
	"github.com/codeswhat/sockguard/v3/app/internal/ratelimit"
	"github.com/codeswhat/sockguard/v3/app/internal/reload"
	"github.com/codeswhat/sockguard/v3/app/internal/responsefilter"
	"github.com/codeswhat/sockguard/v3/app/internal/sdnotify"
	"github.com/codeswhat/sockguard/v3/app/internal/upstream"
	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
	"github.com/codeswhat/sockguard/v3/app/internal/version"
	"github.com/codeswhat/sockguard/v3/app/internal/visibility"
)

const readHeaderTimeout = 5 * time.Second
const idleTimeout = 120 * time.Second
const maxHeaderBytes = 1 << 20

const sharedAdminBodyReadTimeout = 30 * time.Second

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the proxy server",
	Long: `Start the sockguard proxy, listening for Docker API requests and filtering them according to configured rules.

Configuration sources (highest precedence first):
  1. CLI flags
  2. SOCKGUARD_* env vars (e.g. SOCKGUARD_LISTEN_SOCKET, SOCKGUARD_LOG_LEVEL)
  3. Tecnativa-compat env vars (SOCKET_PATH, LOG_LEVEL) are accepted as aliases
     for backward compatibility; lower precedence than the SOCKGUARD_* form
  4. YAML config file (--config)
  5. Built-in defaults

V3 removes upstream.endpoints[].insecure_skip_tls_verify and unverified
DOCKER_TLS. Configure tls.ca_file or set DOCKER_TLS_VERIFY=1.`,
	Args: noStrayArgs,
	RunE: runServe,
}

func init() {
	rootCmd.AddCommand(serveCmd)
	registerServeFlags(serveCmd)
}

// registerServeFlags adds serve's own flags. healthcheck registers them on a
// fresh command to read the running proxy's arguments.
func registerServeFlags(cmd *cobra.Command) {
	cmd.Flags().String("listen-socket", "", "proxy socket path (overrides config)")
	cmd.Flags().String("health-probe-address", "", "listen for HTTP health probes only on this TCP address")
	cmd.Flags().String("upstream-socket", "", "Docker socket path (overrides config)")
	cmd.Flags().String("log-level", "", "log level (overrides config)")
	cmd.Flags().String("log-format", "", "log format (overrides config)")
	cmd.Flags().String("deny-verbosity", "", "deny response verbosity: minimal, code or verbose (overrides the root config value)")
}

func runServe(cmd *cobra.Command, args []string) error {
	deps := newServeDeps()
	deps.loadConfigData = config.LoadWithData
	deps.loadConfigRequired = config.LoadWithDataRequired
	return runServeWithDeps(cmd, args, deps)
}

// loadConfigAndData loads the config through deps, returning the parsed YAML
// bytes when the loader reports them (nil otherwise).
func loadConfigAndData(deps *serveDeps, path string) (*config.Config, []byte, error) {
	if deps.loadConfigData != nil {
		return deps.loadConfigData(path)
	}
	cfg, err := deps.loadConfig(path)
	return cfg, nil, err
}

// newBootstrapLogger writes startup diagnostics to w in the given log format.
// It never opens a configured output.
func newBootstrapLogger(w io.Writer, format string) *slog.Logger {
	if format == "json" {
		return slog.New(slog.NewJSONHandler(w, nil))
	}
	return slog.New(slog.NewTextHandler(w, nil))
}

func runServeWithDeps(cmd *cobra.Command, args []string, deps *serveDeps) error {
	if err := requireExplicitConfigFile(cmd, cfgFile); err != nil {
		return fmt.Errorf("config preflight: %w", err)
	}

	cfg, loadedBytes, err := loadConfigAndData(deps, cfgFile)
	if err != nil {
		return fmt.Errorf("config load: %w", err)
	}
	if err := applyFlagOverrides(cmd, cfg); err != nil {
		return fmt.Errorf("apply flag overrides: %w", err)
	}

	trustPath := policyBundleTrustConfigPath(cmd)
	var bundleVerifier policybundle.Verifier
	var bundleResult *policybundle.VerifyResult
	signedMode := trustPath != ""

	// Startup diagnostics before policy verification and validation always go
	// to stderr. Opening a path requested by an unverified or invalid config
	// would let that config create or truncate arbitrary files before the
	// process rejects it. They take the configured format, except that a
	// signed policy's file isn't trusted until the bundle verifies.
	bootstrapFormat := cfg.Log.Format
	if signedMode {
		bootstrapFormat = "text"
	}
	bootstrapLogger := newBootstrapLogger(cmd.ErrOrStderr(), bootstrapFormat)
	warnUnknownEnvVars(bootstrapLogger, cfgFile, os.Environ())

	if !signedMode {
		// Unsigned: warn on the same bytes that were just loaded.
		warnUnknownConfigKeys(bootstrapLogger, cfgFile, loadedBytes)
	}
	if !signedMode && cfg.PolicyBundle.Enabled {
		return errors.New("policy_bundle.enabled in the candidate config cannot authenticate itself; provide --policy-bundle-trust-config with out-of-band trust material")
	}
	if signedMode {
		if samePolicyConfigFile(deps, cfgFile, trustPath) {
			return errors.New("policy bundle trust config must be a different file from the signed candidate config")
		}
		pinnedTrust, loadErr := loadPolicyBundleTrustConfig(deps, trustPath)
		if loadErr != nil {
			return fmt.Errorf("policy bundle trust config: %w", loadErr)
		}
		pinPolicyBundleTrust(cfg, pinnedTrust)
		bundleVerifier, err = deps.buildBundleVerifier(pinnedTrust)
		if err != nil {
			return fmt.Errorf("policy bundle verifier: %w", err)
		}
		var signedCfg *config.Config
		var verifiedBytes []byte
		bundleResult, signedCfg, verifiedBytes, err = verifyPolicyBundleBytes(cmd.Context(), cfg, cfgFile, deps, bundleVerifier, bootstrapLogger)
		if err != nil {
			return fmt.Errorf("policy bundle: %w", err)
		}
		if err := applyFlagOverrides(cmd, signedCfg); err != nil {
			return fmt.Errorf("apply flag overrides: %w", err)
		}
		bootstrapLogger = newBootstrapLogger(cmd.ErrOrStderr(), signedCfg.Log.Format)
		// Only verified bytes are ever inspected; the unverified candidate
		// file is never re-read for this warning.
		warnUnknownConfigKeys(bootstrapLogger, cfgFile, verifiedBytes)
		cfg = signedCfg
	}

	// Tecnativa compatibility mode expands legacy env vars like CONTAINERS=1
	// into explicit allow/deny rules before normal validation and compilation.
	if signedMode {
		if vars := config.CompatEnvironmentVariables(); len(vars) > 0 {
			return fmt.Errorf("signed policy cannot be combined with rule-generating compatibility environment variables: %s", strings.Join(vars, ", "))
		}
	}
	compatActive := config.ApplyCompat(cfg, bootstrapLogger)

	rules, err := deps.validateRules(cfg)
	if err != nil {
		return wrapOnce("config validation", err)
	}

	var probeAddress string
	if err := applyStringFlagOverride(cmd, "health-probe-address", func(value string) { probeAddress = value }); err != nil {
		return err
	}
	if probeAddress != "" {
		if !cfg.Health.Enabled {
			return errors.New("health-probe-address requires health.enabled")
		}
		for _, entry := range cfg.EffectiveListeners() {
			if entry.Name == healthProbeListenerName {
				return fmt.Errorf("listener name %q conflicts with health-probe-address", entry.Name)
			}
		}
	}

	// cfg is validated by now, so server.shutdown_grace is guaranteed to
	// parse; this overrides newServeDeps' built-in 30s fallback with the
	// operator's configured value for both the main and admin listener
	// shutdowns (see shutdownServers).
	deps.shutdownGracePeriod = effectiveShutdownGracePeriod(cfg)

	logger, logOutputCloser, err := deps.newLogger(cfg.Log.Level, cfg.Log.Format, cfg.Log.Output)
	if err != nil {
		return fmt.Errorf("logger: %w", err)
	}
	defer func() {
		if logOutputCloser == nil {
			return
		}
		if closeErr := logOutputCloser.Close(); closeErr != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "failed to close log output: %v\n", closeErr)
		}
	}()

	var auditLogger *logging.AuditLogger
	var auditLogOutputCloser io.Closer
	if cfg.Log.Audit.Enabled {
		auditLogger, auditLogOutputCloser, err = deps.newAuditLogger(cfg.Log.Audit.Format, cfg.Log.Audit.Output)
		if err != nil {
			return fmt.Errorf("audit logger: %w", err)
		}
		defer func() {
			if auditLogOutputCloser == nil {
				return
			}
			if closeErr := auditLogOutputCloser.Close(); closeErr != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "failed to close audit log output: %v\n", closeErr)
			}
		}()
	}
	if cfg.FileNotFound() {
		logger.Warn("config file "+defaultsNotice, "config", cfgFile)
	}
	warnIfDefaultProfileExcluded(cfg, logger)
	warnIfRulesMatchNoKnownRoute(cfg, logger)
	warnIfRulesAdmitDebugOrBuildkitControlRoutes(cfg, logger)
	warnIfCreateAllowedWithResponseRedaction(cfg, logger)
	warnIfProfileDisablesRedaction(cfg, logger)
	warnIfQueryDenyRules(cfg, logger)
	warnIfPingNotAllowed(cfg, logger)
	warnIfTempStorageUnwritable(cfg, logger)
	warnIfSetContainerFieldsSkipsLibpod(cfg, logger)
	warnIfApprovalsWithoutAudit(cfg, logger)
	warnIfMainListenerPlaintext(cfg, logger)
	warnIfHeaderCredentialsExpiring(cfg, logger, time.Now())
	runtime, err := newServeRuntime(cfg, logger, deps)
	if err != nil {
		return fmt.Errorf("upstream: %w", err)
	}
	publishHeaderCredentialExpiry(cfg, runtime.metrics)
	// Deferred so it runs after shutdownServers has drained the listeners
	// (spans from in-flight requests are already enqueued by then) and on
	// every early error return below.
	defer runtime.closeOTLP(deps.shutdownGracePeriod)
	defer runtime.closeApprovals()
	if err := verifyUpstreamReachableForRuntime(cmd.Context(), deps, runtime, cfg, logger); err != nil {
		return err
	}
	// Resolve which engine the upstream is before the chain is built, so the
	// visibility middleware knows how the daemon will read the label filter
	// it injects into GET /events. Ordered after the reachability check on
	// purpose: an unreachable upstream should report itself as unreachable,
	// not as an ambiguous flavor probe.
	if err := resolveUpstreamFlavorForRuntime(cmd.Context(), deps, runtime, cfg, logger); err != nil {
		return err
	}

	// listenerStatusBoard (#149) tracks every configured listener's
	// lifecycle state for the /health response; wired into both monitors
	// before any listener binds so ListenersFunc is never nil once traffic
	// could possibly reach it.
	board := newListenerStatusBoard()
	if runtime.health != nil {
		runtime.health.ListenersFunc = board.snapshot
	}
	if runtime.readiness != nil {
		runtime.readiness.ListenersFunc = board.snapshot
	}

	// Versioner publishes the initial generation BEFORE the chain is built so
	// the admin policy-version endpoint and the sockguard_policy_version
	// gauge are populated as soon as the server starts taking traffic.
	versioner := admin.NewPolicyVersioner()
	initialVersion := versioner.Update(buildInitialPolicySnapshot(deps, cfg, rules, compatActive, bundleResult))
	if cfg.Log.Audit.Enabled {
		runtime.approvalAudit.bind(auditLogger, versioner)
	} else {
		runtime.approvalAudit.bind(nil, versioner)
	}

	runtime.metrics.SetPolicyVersion(initialVersion)
	handler, chainTeardown, limiterStateActive := buildServeHandlerChainWithRuntime(serveHandlerBuild{
		Cfg:         cfg,
		Logger:      logger,
		AuditLogger: auditLogger,
		Rules:       rules,
		Deps:        deps,
		Runtime:     runtime,
		Versioner:   versioner,
	})
	applyHeaderCredentialStreams(cfg, runtime.credentialStreams)
	swappable := reload.NewSwappableHandler(handler)
	coordinator := newReloadCoordinator(reloadCoordinatorParams{
		RootCtx:                   cmd.Context(),
		Cfg:                       cfg,
		CfgFile:                   cfgFile,
		Swappable:                 swappable,
		InitialTeardown:           chainTeardown,
		InitialLimiterStateActive: limiterStateActive,
		Logger:                    logger,
		AuditLogger:               auditLogger,
		Deps:                      deps,
		Runtime:                   runtime,
		Versioner:                 versioner,
		BundleVerifier:            bundleVerifier,
		// Same overrides startup applied above, replayed on every reload
		// candidate. cmd's flags are parsed before RunE and never mutated
		// afterwards, so the reloader goroutine only reads frozen state.
		ApplyFlagOverrides: func(candidate *config.Config) error {
			return applyFlagOverrides(cmd, candidate)
		},
	})
	defer coordinator.stop()

	// Two-phase bind (#149): every effective main listener is bound here,
	// before anything starts serving. A bind failure on any one of them
	// closes every member already bound (reverse order) and returns —
	// there is never an instant where a strict non-empty subset of the
	// configured main listeners is live.
	members, err := bindMainListeners(cfg, deps, swappable, board)
	if err != nil {
		return err
	}
	mainMembers := members
	if probeAddress != "" {
		probe, bindErr := bindHealthProbeListener(deps, runtime.health, probeAddress, cfg.Health.Path, board)
		if bindErr != nil {
			closeMembersReverse(deps, members)
			return bindErr
		}
		members = append(members, probe)
	}
	adminMember, err := bindAdminServer(cfg, logger, auditLogger, versioner, deps, board, runtime.otlp, withAdminApprovals(runtime.approvals, runtime.approvalAudit))
	if err != nil {
		closeMembersReverse(deps, members)
		return err
	}
	allMembers := append([]*listenerMember(nil), members...)
	if adminMember != nil {
		coordinator.setAdminSwappable(adminMember.adminSwappable)
		allMembers = append(allMembers, adminMember)
	}
	defer func() {
		// http.Server.Shutdown closes each listener as part of its normal
		// teardown, so by the time this defer runs the FD is usually
		// already gone and Close returns net.ErrClosed. That is the
		// healthy shutdown path — don't surface it as a WARN.
		for i := len(allMembers) - 1; i >= 0; i-- {
			member := allMembers[i]
			closeErr := member.listener.Close()
			if closeErr == nil || errors.Is(closeErr, net.ErrClosed) {
				continue
			}
			logger.Warn("failed to close listener", "listener", member.identity.Name, "error", closeErr)
		}
	}()

	// Pre-register every configured listener gauge at zero while the complete
	// group is bound but not yet published. The series is therefore present
	// even if an operator scrapes during the startup transition.
	setListenersUp(runtime.metrics, members, false)
	if adminMember != nil {
		runtime.metrics.SetListenerUp(adminMember.identity.Name, string(adminMember.identity.Role), string(adminMember.identity.Network), false)
	}

	fanIn := make(chan listenerResult, len(allMembers))
	publishMainListeners(deps, members, fanIn, board)
	if adminMember != nil {
		publishListenerMember(deps, adminMember, fanIn, board)
	}
	setListenersUp(runtime.metrics, members, true)
	if adminMember != nil {
		runtime.metrics.SetListenerUp(adminMember.identity.Name, string(adminMember.identity.Role), string(adminMember.identity.Network), true)
		logger.Info("admin listener started",
			"listen", adminListenerAddr(cfg),
			"validate_path", cfg.Admin.Path,
			"policy_version_path", cfg.Admin.PolicyVersionPath,
		)
	}

	upstreamName := upstreamLabel(runtime.resolver)
	stopResolver := runtime.startResolver(cmd.Context())
	defer stopResolver()
	stopCgroupV1 := runtime.startCgroupV1Refresh(cmd.Context())
	defer stopCgroupV1()
	stopWatchdog := runtime.startWatchdog(cmd.Context(), cfg)
	defer stopWatchdog()
	stopReadiness := runtime.startReadiness(cmd.Context(), cfg)
	defer stopReadiness()

	bannerLines := bannerListenerLines(mainMembers, cfg.EffectiveListeners())
	if probeAddress != "" {
		bannerLines = append(bannerLines, healthProbeListenerName+" tcp://"+probeAddress)
	}
	if adminMember != nil {
		bannerLines = append(bannerLines, "admin "+adminListenerAddr(cfg))
	}
	// The banner is for a person. In a pipe it would break up a JSON log, and
	// "sockguard started" below carries what it says.
	if deps.isTerminal(cmd.ErrOrStderr()) {
		banner.Render(cmd.ErrOrStderr(), banner.Info{
			Listeners: bannerLines,
			Upstream:  upstreamDisplay(runtime.resolver),
			Rules:     len(cfg.Rules),
			LogFormat: cfg.Log.Format,
			LogLevel:  cfg.Log.Level,
			AccessLog: cfg.Log.AccessLog,
		})
	}
	logger.Info("sockguard started",
		"version", version.Version,
		"commit", version.Commit,
		"listeners", bannerLines,
		"upstream", upstreamName,
		"rules", len(cfg.Rules),
		"log_level", cfg.Log.Level,
		"log_format", cfg.Log.Format,
		"access_log", cfg.Log.AccessLog,
		"upstream_request_timeout", upstreamRequestTimeoutLogValue(cfg),
	)

	stopReload := startConfigReload(cmd.Context(), cfg, cfgFile, coordinator, logger)
	defer stopReload()

	notifier := sdnotify.New(os.Getenv)
	stopNotify := startSystemdNotify(cmd.Context(), notifier, runtime, logger)
	defer stopNotify()

	sigCh := make(chan os.Signal, 1)
	deps.notifySignals(sigCh, syscall.SIGTERM, syscall.SIGINT)

	var serveFailure error
	select {
	case cause := <-runtime.watchdogExit:
		logger.Error("upstream watchdog exit threshold reached, shutting down", "error", cause)
		serveFailure = fmt.Errorf("watchdog: %w", cause)
	case sig := <-sigCh:
		logger.Info("shutdown signal received", "signal", sig.String())
	case result := <-fanIn:
		// Any Serve return before an intentional drain is fatal, including nil
		// and http.ErrServerClosed: neither can occur while the listener group
		// is healthy. Record the failure, then drain the complete group before
		// returning a non-nil process error.
		board.setState(result.name, health.ListenerStateFailed)
		cause := result.err
		if cause == nil {
			cause = errors.New("serve returned nil before group shutdown")
		} else if errors.Is(cause, http.ErrServerClosed) {
			cause = fmt.Errorf("serve exited before group shutdown: %w", cause)
		}
		if result.role == inbound.RoleAdmin {
			serveFailure = fmt.Errorf("admin server error: %w", cause)
		} else {
			serveFailure = fmt.Errorf("listener %q server error: %w", result.name, cause)
		}
	}
	stopWatchdog()
	if err := notifier.Stopping(); err != nil {
		logger.Warn("systemd STOPPING notification failed", "error", err)
	}

	// Wake every request blocked in an approval wait first, so graceful
	// shutdown does not sit out the wait window on them.
	runtime.closeApprovals()
	shutdownServers(cmd.Context(), deps, cfg, members, adminMember, runtime.metrics, board, logger)
	logger.Info("sockguard stopped")
	return serveFailure
}

// bindAdminServer prepares the dedicated admin listener as the final member
// of the all-or-none bind transaction. It deliberately does not call Serve;
// the caller publishes it only after every main and admin bind succeeded.
func bindAdminServer(
	cfg *config.Config,
	logger *slog.Logger,
	auditLogger *logging.AuditLogger,
	versioner *admin.PolicyVersioner,
	deps *serveDeps,
	board *listenerStatusBoard,
	exporter *otlp.Exporter,
	adminOpts ...adminChainOption,
) (*listenerMember, error) {
	if !cfg.Admin.Enabled || !cfg.Admin.Listen.Configured() {
		return nil, nil
	}
	ln, err := deps.createAdminListener(cfg)
	if err != nil {
		return nil, fmt.Errorf("admin listener: %w", err)
	}
	warnIfAdminListenerWideOpen(cfg, logger)
	identity := inbound.Identity{Name: config.AdminListenerName, Role: inbound.RoleAdmin, Network: networkFor(cfg.Admin.Listen.ListenConfig)}
	adminSwappable := reload.NewSwappableHandler(buildAdminHandlerChain(cfg, logger, auditLogger, versioner, exporter, adminOpts...))
	server := newAdminHTTPServer(adminSwappable)
	server.ConnContext = inbound.ConnContext(identity, server.ConnContext)
	member := &listenerMember{
		identity:   identity,
		listener:   ln,
		server:     server,
		socketPath: cfg.Admin.Listen.Socket,

		adminSwappable: adminSwappable,
	}
	if member.socketPath != "" {
		member.socketIdentity = statSocketIdentity(deps.lstatPath, member.socketPath)
	}
	board.register(identity, health.ListenerStateBound)
	return member, nil
}

// shutdownServers gracefully stops every main listener and the admin
// http.Server, concurrently, within the configured grace period, and
// removes any unix sockets sockguard owns. Errors from each step are
// logged but do not block subsequent steps — shutdown must always make
// progress so a partial failure can't leave a stale listener behind.
func shutdownServers(ctx context.Context, deps *serveDeps, cfg *config.Config, members []*listenerMember, adminMember *listenerMember, registry *metrics.Registry, board *listenerStatusBoard, logger *slog.Logger) {
	// The command context has normally already been canceled by SIGTERM. A
	// fresh background-derived deadline gives every server the promised grace
	// period instead of entering Shutdown with an already-canceled context.
	_ = ctx
	shutdownCtx, cancel := context.WithTimeout(context.Background(), deps.shutdownGracePeriod)
	defer cancel()

	// Mark every listener down as soon as draining begins, before the actual
	// Shutdown calls below: the gauge means "safe to route new traffic here",
	// not "still finishing in-flight requests" — see Registry.SetListenerUp.
	setListenersUp(registry, members, false)
	if adminMember != nil {
		registry.SetListenerUp("admin", string(inbound.RoleAdmin), string(networkFor(cfg.Admin.Listen.ListenConfig)), false)
		board.setState("admin", health.ListenerStateDraining)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		shutdownMainListeners(shutdownCtx, deps, members, board, logger)
	}()

	if adminMember != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := deps.shutdownServer(adminMember.server, shutdownCtx); err != nil {
				logger.Error("admin shutdown error", "error", err)
				if shutdownCtx.Err() != nil {
					_ = adminMember.server.Close()
					_ = adminMember.listener.Close()
				}
			}
		}()
	}
	wg.Wait()

	if adminMember != nil {
		board.setState("admin", health.ListenerStateStopped)
	}

	if adminMember != nil && adminMember.socketPath != "" {
		if err := removeSocketIfOwned(deps, adminMember.socketPath, adminMember.socketIdentity); err != nil && !os.IsNotExist(err) {
			logger.Error("remove admin socket error", "socket", cfg.Admin.Listen.Socket, "error", err)
		}
	}
}

// buildInitialPolicySnapshot captures the per-startup metadata that the
// admin policy-version endpoint and the policy-version gauge surface to
// operators. Bundle fields stay zero unless verification succeeded.
func buildInitialPolicySnapshot(deps *serveDeps, cfg *config.Config, rules []*filter.CompiledRule, compatActive bool, bundleResult *policybundle.VerifyResult) admin.PolicySnapshot {
	snap := admin.PolicySnapshot{
		Config:       cfg,
		LoadedAt:     deps.now(),
		Rules:        len(rules),
		Profiles:     len(cfg.Clients.Profiles),
		CompatActive: compatActive,
		Source:       admin.PolicySourceStartup,
		ConfigSHA256: policyConfigHash(cfg),
	}
	if bundleResult != nil {
		snap.BundleSource = filepath.Base(cfg.PolicyBundle.SignaturePath)
		snap.BundleSigner = bundleResult.Signer
		snap.BundleDigest = bundleResult.DigestHex
	}
	return snap
}

// startConfigReload wires up the SIGHUP / fsnotify reload loop. Returns a
// stop closure the caller must defer; the closure is a no-op when reload is
// disabled or the watcher fails to start (logged at Error so an operator can
// see the degradation without taking the proxy down).
func startConfigReload(ctx context.Context, cfg *config.Config, cfgFile string, coordinator *reloadCoordinator, logger *slog.Logger) func() {
	if !cfg.Reload.Enabled || cfgFile == "" {
		return func() {}
	}
	debounce := reloadDuration(logger, "reload.debounce", cfg.Reload.Debounce, reload.DefaultDebounce)
	pollInterval := reloadDuration(logger, "reload.poll_interval", cfg.Reload.PollInterval, 0)
	stop, err := startReloader(ctx, cfgFile, debounce, pollInterval, coordinator, logger)
	if err != nil {
		logger.Error("config hot-reload disabled: failed to start watcher",
			"error", err,
			"path", cfgFile,
		)
		return func() {}
	}
	return stop
}

// reloadDuration resolves one reload duration setting, falling back to
// fallback when it is unset or unparseable. Config validation rejects a
// malformed value before startup, so the fallback is only reachable when
// something bypassed validation — silently running on a default the operator
// never asked for hides that, so a malformed value is named in a warning
// alongside the default it fell back to.
func reloadDuration(logger *slog.Logger, key, value string, fallback time.Duration) time.Duration {
	if value == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		logger.Warn("invalid reload duration; falling back to the default",
			"key", key,
			"value", value,
			"default", fallback.String(),
			"error", err,
		)
		return fallback
	}
	return parsed
}

// serveHandlerBuild bundles the inputs the buildServeHandler* family needs.
// The chain pulls together config, rules, every per-process singleton, and
// the optional admin versioner; grouping them avoids 6-8 positional params
// at every call site.
type serveHandlerBuild struct {
	Cfg         *config.Config
	Logger      *slog.Logger
	AuditLogger *logging.AuditLogger
	Rules       []*filter.CompiledRule
	Deps        *serveDeps
	Runtime     *serveRuntime
	Versioner   *admin.PolicyVersioner
	resolver    *upstream.Resolver
	// volumeExecutor is the terminal handler's volume executor, set by
	// buildServeHandlerChainWithRuntime. Nil leaves the ownership layer
	// creating implicit volumes inline.
	volumeExecutor *ownership.VolumeCreateExecutor
	ClientProfiles map[string]filter.Policy
	// ApprovalEpoch is the approval policy epoch the chain is built for. Zero
	// means the registry's active epoch (startup, tests); a reload passes the
	// epoch it reserved and activates it after the swap.
	ApprovalEpoch uint64
	// PolicyVersion is the policy generation the chain is built for. Zero
	// means the versioner's current generation, which is the one startup has
	// already published. A reload passes the generation it is about to
	// publish, because it builds before it publishes.
	PolicyVersion int64
	// KeepHeaderCredentialAdmission keeps the credential gate after a reload
	// removes the last assignment from an optional listener.
	KeepHeaderCredentialAdmission bool
}

// approvalPolicyVersion is the generation an approval ask made by this chain is
// stamped with.
func (b serveHandlerBuild) approvalPolicyVersion() int64 {
	if b.PolicyVersion != 0 {
		return b.PolicyVersion
	}
	if b.Versioner != nil {
		if snap := b.Versioner.Snapshot(); snap != nil {
			return snap.Version
		}
	}
	return 0
}

// buildServeHandlerChainWithRuntime is the production / reload entry point:
// it returns both the composed http.Handler and a teardown closure that stops
// every chain-scoped goroutine (the rate-limit sampler and per-profile
// Limiter eviction loops). Callers must invoke the returned teardown when
// the handler is replaced (hot reload) or when the server shuts down,
// otherwise the rate-limit goroutines tied to the previous chain leak.
//
// The versioner is process-scoped (its pointer is captured into the admin
// policy-version handler), so reloads pass the SAME versioner used at
// startup — the snapshot it returns is whatever the reload coordinator
// last published. Tests that don't care about the policy-version endpoint
// pass nil; in that case the layer is skipped.
//
// Tests that don't care about teardown should continue calling
// buildServeHandler which discards it — the goroutines die with the test
// process anyway.
//
// The third return value reports whether the built chain holds discardable
// limiter state (a token bucket or a concurrency tracker), not merely whether
// the rate-limit middleware is installed; see
// buildServeHandlerLayersWithRuntime.
func buildServeHandlerChainWithRuntime(b serveHandlerBuild) (http.Handler, func(), bool) {
	// response.max_buffered_body is a process-wide limit read by every buffering
	// layer. Setting it as part of the chain build applies it at startup and on
	// every hot reload, the same moment the other response settings take effect.
	filter.SetResponseBodyLimit(b.Cfg.Response.MaxBufferedBodyBytes())
	b.resolver = runtimeResolver(b.Runtime, b.Cfg)
	clientProfiles, err := buildServeClientProfiles(b.Cfg, b.resolver)
	if err != nil {
		b.Logger.Error("invalid client profile config", "error", err)
		return invalidClientProfileHandler(), func() {}, false
	}

	// The executor is the terminal handler: it makes the volumes the ownership
	// layer deferred (see ownership.Options.VolumeExecutor) after every guard
	// has admitted the request, and takes the volume delete and prune locks
	// for every request. It shares the process-wide name locks the ownership
	// middlewares hold, which survive reloads. The same executor goes to the
	// ownership layer through b.volumeExecutor, so the layer only defers when
	// this chain installs it.
	if b.Runtime.ownerNameLocks == nil {
		b.Runtime.ownerNameLocks = ownership.NewKeyedLocks(0, 0)
	}
	b.volumeExecutor = ownership.NewVolumeCreateExecutor(b.Runtime.ownerNameLocks)
	//
	// The upstream request deadline wraps the executor and the proxy together,
	// so the volume create, the inspect that follows a failed create and the
	// wait for a volume lock all run under the same bound as the forwarded
	// request. Requests exempt from the deadline (attach, exec, streams) are
	// not volume writes.
	handler := withUpstreamRequestTimeout(b.Cfg, b.Runtime,
		b.volumeExecutor.Wrap(newServeUpstreamHandler(b.Cfg, b.resolver, b.Logger, b.Runtime)))
	b.ClientProfiles = clientProfiles
	layers, teardown, limiterStateActive := buildServeHandlerLayersWithRuntime(b)
	for _, layer := range layers {
		handler = layer.with(handler)
	}
	return handler, teardown, limiterStateActive
}

// serveRuntime holds process-scoped objects whose lifetime spans the whole
// run: the metrics registry and the upstream-health monitor. Both survive
// hot reloads — they are tied to immutable config fields, so a reload that
// would change them is rejected by the immutable-field gate before any
// rebuild happens. Chain-scoped goroutines (rate-limit sampler, per-profile
// Limiter eviction) are tracked separately by reloadCoordinator.
type serveRuntime struct {
	ownerNameLocks *ownership.KeyedLocks
	metrics        *metrics.Registry
	health         *health.Monitor
	readiness      *health.Monitor
	// watchdogExit receives one error when health.watchdog.exit_after trips.
	// serve selects on it alongside the signal and listener-failure cases.
	watchdogExit chan error
	// resolver is the shared upstream dial seam (endpoint selection, pooling,
	// TLS, failover). All request paths and side channels route through it so
	// failover is coherent across the proxy, hijack, and inspect calls.
	resolver *upstream.Resolver
	// legacyUpstreamSocket records that the upstream is the single local socket
	// (no endpoints, no DOCKER_HOST), so startup keeps the original fail-fast
	// reachability check.
	legacyUpstreamSocket bool
	// upstreamFlavor is the engine behind the upstream, resolved once at
	// startup by resolveUpstreamFlavorForRuntime. It is process-scoped for
	// the same reason the resolver is: upstream.socket, upstream.endpoints
	// and upstream.flavor are all reload-immutable, so no reload can point
	// sockguard at a different daemon or restate which engine this one is.
	upstreamFlavor upstreamflavor.Flavor
	// upstreamProbedDocker is set only when every endpoint's GET /version
	// positively identified dockerd. See upstreamflavor.Capabilities.
	upstreamProbedDocker bool
	// upstreamMixedEngines is set when upstream.flavor forces Podman over a set
	// where some endpoint did not probe as Podman. See
	// upstreamflavor.Capabilities.
	upstreamMixedEngines                   bool
	upstreamPodmanConjunctiveVolumeFilters bool
	// cgroupV1 holds the live cgroup version probe result, re-probed
	// periodically and on upstream health changes. Process-scoped like the
	// flavor.
	cgroupV1 *cgroupV1Tracker
	// otlp is the opt-in trace exporter (nil unless otlp.enabled). Process-
	// scoped like the metrics registry: otlp.* is reload-immutable, so every
	// reloaded chain shares the one exporter.
	otlp *otlp.Exporter
	// execSessions is the opt-in registry of exec sessions this process
	// admitted (nil unless exec_sessions.enabled). Process-scoped like the
	// exporter: exec_sessions.* is reload-immutable, and the registry has to
	// outlive the chain rebuilds a hot reload does, or every reload would
	// orphan the sessions clients still hold.
	execSessions *filter.ExecSessionRegistry
	// approvals is the opt-in registry of requests held for operator approval
	// (nil unless approvals.enabled). Process-scoped like execSessions:
	// approvals.* is reload-immutable and a reload moves the registry to a new
	// epoch rather than replacing it.
	approvals *approvals.Registry
	// approvalHook posts a signed notification for each new ask (nil unless
	// approvals.webhook is set). Closed with the registry.
	approvalHook *approvals.Webhook
	// approvalAudit carries the audit sink and policy versioner to the
	// approval observer and the admin endpoints. It exists whenever the
	// runtime does and stays empty until serve binds the sink.
	approvalAudit *approvalAuditor
	// credentialLimiter is the failed-attempt budget for client header
	// credentials. Process-scoped like the registries above: the chain is
	// rebuilt on reload, and a limiter that lived in it would hand a guessing
	// client a fresh budget every time the config changed.
	credentialLimiter *clientacl.CredentialFailureLimiter
	// credentialStreams is the live state of the header credentials that can
	// open a stream. Process-scoped so a reload can end the streams an earlier
	// chain admitted.
	credentialStreams *credentialstream.Store
}

func newServeRuntime(cfg *config.Config, logger *slog.Logger, deps *serveDeps) (*serveRuntime, error) {
	runtime := &serveRuntime{ownerNameLocks: ownership.NewKeyedLocks(0, 0), watchdogExit: make(chan error, 1)}
	if cfg.Metrics.Enabled {
		runtime.metrics = metrics.NewRegistry()
	}
	runtime.execSessions = newExecSessionRegistry(cfg)
	runtime.credentialLimiter = clientacl.NewCredentialFailureLimiter(nil)
	runtime.credentialStreams = credentialstream.NewStore()
	if cfg.OTLP.Enabled {
		exporter, err := newOTLPExporter(cfg.OTLP)
		if err != nil {
			return nil, fmt.Errorf("otlp: %w", err)
		}
		runtime.otlp = exporter
		runtime.metrics.SetOTLPStats(func() metrics.OTLPStats { return metrics.OTLPStats(exporter.Stats()) })
	}

	resolver, legacy, err := buildUpstreamResolver(cfg, logger, os.LookupEnv)
	if err != nil {
		runtime.closeOTLP(0)
		return nil, err
	}
	runtime.resolver = resolver
	runtime.legacyUpstreamSocket = legacy
	label := upstreamLabel(resolver)
	runtime.cgroupV1 = newCgroupV1Tracker(deps, resolver, logger)
	resolver.SetOnChange(func(upstream.Endpoint, bool) { runtime.cgroupV1.kick() })

	if cfg.Health.Enabled || cfg.Health.Watchdog.Enabled {
		runtime.health = health.NewMonitorWithDialer(label, resolver, deps.now(), logger)
	}
	if cfg.Health.Readiness.Enabled {
		timeout, _ := time.ParseDuration(cfg.Health.Readiness.Timeout)
		runtime.readiness = health.NewReadinessMonitorWithRoundTripper(label, resolver, deps.now(), logger, timeout)
	}
	// Built last: it starts a janitor goroutine, which every earlier error
	// return would otherwise have to stop.
	runtime.approvalAudit = &approvalAuditor{}
	runtime.approvals, runtime.approvalHook, err = newApprovalRegistry(cfg, logger, runtime.metrics, runtime.approvalAudit)
	if err != nil {
		runtime.closeOTLP(0)
		return nil, fmt.Errorf("approvals: %w", err)
	}
	return runtime, nil
}

// newExecSessionRegistry builds the exec session registry from
// exec_sessions.*, or returns nil when the feature is off. The TTL was
// validated at config load; a value that no longer parses falls back to the
// package default rather than disabling the control.
func newExecSessionRegistry(cfg *config.Config) *filter.ExecSessionRegistry {
	if !cfg.ExecSessions.Enabled {
		return nil
	}
	ttl, _ := time.ParseDuration(cfg.ExecSessions.TTL)
	return filter.NewExecSessionRegistry(filter.ExecSessionRegistryOptions{
		TTL:            ttl,
		MaxEntries:     cfg.ExecSessions.MaxEntries,
		ResolveProfile: clientacl.RequestProfile,
	})
}

// startResolver launches the resolver's background health/failover probe loop.
// It returns a stop func; the loop also exits when ctx is canceled.
func (r *serveRuntime) startResolver(ctx context.Context) func() {
	if r == nil || r.resolver == nil {
		return func() {}
	}
	resolverCtx, cancel := context.WithCancel(ctx)
	r.resolver.Start(resolverCtx)
	return cancel
}

func (r *serveRuntime) startWatchdog(ctx context.Context, cfg *config.Config) func() {
	if r == nil || r.health == nil || !cfg.Health.Watchdog.Enabled {
		return func() {}
	}
	interval, err := time.ParseDuration(cfg.Health.Watchdog.Interval)
	if err != nil || interval <= 0 {
		return func() {}
	}

	var tracker *health.DownTracker
	if exitAfter, err := time.ParseDuration(cfg.Health.Watchdog.ExitAfter); err == nil && exitAfter > 0 {
		tracker = health.NewDownTracker(exitAfter)
	}

	watchdogCtx, cancel := context.WithCancel(ctx)
	r.health.StartWatchdog(watchdogCtx, interval, func(state health.WatchdogState) {
		if down, tripped := tracker.Observe(state); tripped && r.watchdogExit != nil {
			select {
			case r.watchdogExit <- fmt.Errorf("upstream unreachable for %s (health.watchdog.exit_after=%s)", down.Round(time.Millisecond), cfg.Health.Watchdog.ExitAfter):
			default:
			}
		}
		if r.metrics == nil {
			return
		}
		r.metrics.ObserveUpstreamWatchdog(state.Up)
		r.metrics.SetUpstreamSocketState(state.Up)
	})
	return cancel
}

// startSystemdNotify sends READY=1 and, when the unit sets WatchdogSec=, starts
// WATCHDOG=1 pings at half WATCHDOG_USEC. Pings stop while the active upstream
// watchdog reports the upstream down, so systemd times the service out and
// restarts it. It is a no-op without NOTIFY_SOCKET.
func startSystemdNotify(ctx context.Context, n *sdnotify.Notifier, r *serveRuntime, logger *slog.Logger) func() {
	if n == nil {
		return func() {}
	}
	if err := n.Ready(); err != nil {
		logger.Warn("systemd READY notification failed", "error", err)
	}
	interval, ok := sdnotify.WatchdogInterval(os.LookupEnv, os.Getpid())
	if !ok {
		return func() {}
	}
	pingCtx, cancel := context.WithCancel(ctx)
	healthy := func() bool {
		if r == nil || r.health == nil {
			return true
		}
		state, known := r.health.State()
		return !known || state.Up
	}
	go n.KeepAlive(pingCtx, interval, healthy, func(err error) {
		logger.Warn("systemd WATCHDOG notification failed", "error", err)
	})
	return cancel
}

func (r *serveRuntime) startReadiness(ctx context.Context, cfg *config.Config) func() {
	if r == nil || r.readiness == nil || !cfg.Health.Readiness.Enabled {
		return func() {}
	}
	interval, err := time.ParseDuration(cfg.Health.Readiness.Interval)
	if err != nil || interval <= 0 {
		return func() {}
	}

	readinessCtx, cancel := context.WithCancel(ctx)
	r.readiness.StartWatchdog(readinessCtx, interval, func(state health.WatchdogState) {
		if r.metrics == nil {
			return
		}
		r.metrics.ObserveUpstreamReadiness(state.Up)
		r.metrics.SetUpstreamAPIState(state.Up)
	})
	return cancel
}

type serveHandlerLayer struct {
	name string
	with func(http.Handler) http.Handler
}

func invalidClientProfileHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logging.SetDeniedWithCode(w, r, "client_profile_config_invalid", "client profile config invalid", filter.NormalizePath)
		_ = httpjson.Write(w, http.StatusInternalServerError, httpjson.ErrorResponse{Message: "client profile config invalid", ReasonCode: logging.ReasonCodeForRequest(w, r)})
	})
}

func buildServeClientProfiles(cfg *config.Config, res *upstream.Resolver) (map[string]filter.Policy, error) {
	clientProfiles, err := compileClientProfiles(cfg)
	if err != nil {
		return nil, err
	}
	for name, profile := range clientProfiles {
		profile.PolicyConfig = attachRuntimeInspectors(upstreamResolverFor(res, cfg), profile.PolicyConfig)
		clientProfiles[name] = profile
	}
	return clientProfiles, nil
}

// attachRuntimeInspectors wires runtime-only policy inputs onto a PolicyConfig
// shaped by config translation. Identity lookups use the request's pinned
// endpoint through the shared upstream resolver.
func attachRuntimeInspectors(res *upstream.Resolver, policy filter.PolicyConfig) filter.PolicyConfig {
	policy.Exec.InspectTarget = filter.NewExecTargetInspectorWithRoundTripper(res)
	policy.Exec.InspectStart = filter.NewDockerExecInspectorWithRoundTripper(res)
	// libpod's POST /libpod/exec/{id}/start re-check queries a different
	// upstream URL family (GET /libpod/exec/{id}/json) than the Docker-compat
	// path above, even though both are checked against the SAME execPolicy
	// (#148 design doc decision C3) — see ExecOptions.InspectStartLibpod.
	policy.Exec.InspectStartLibpod = filter.NewLibpodExecInspectorWithRoundTripper(res)
	// A node update replaces the whole label map, so the node policy reads
	// the labels the node holds before judging the map that replaces them.
	policy.Node.InspectNode = filter.NewDockerNodeInspectorWithRoundTripper(res)
	return policy
}

func newServeUpstreamHandler(cfg *config.Config, res *upstream.Resolver, logger *slog.Logger, runtime *serveRuntime) http.Handler {
	hook := serveResponseHook{filter: serveResponseFilter(cfg), sessions: runtime.execSessions}
	rp := proxy.NewWithTransport(upstreamResolverFor(res, cfg), logger, proxy.Options{
		ModifyResponse: hook.ModifyResponse,
	})
	// The caller bounds finite upstream requests with a total deadline when
	// configured (withUpstreamRequestTimeout), around this handler and the
	// volume executor together. That keeps the deadline off the hijack path:
	// HijackHandler short-circuits before this handler runs.
	//
	// WithFullDuplex sits innermost, directly around the proxy, so it only
	// runs for requests every earlier layer admitted. Docker Engine 29.5+ writes
	// build progress while it is still reading a streamed context.
	//
	// RequireVolumePlansExecuted is outermost here, so every request that
	// reaches the proxy passes it whatever the layers in front look like: one
	// whose implicit volume plan never ran, or failed, gets a 500 instead of
	// being forwarded for the daemon to create the volume unowned.
	return ownership.RequireVolumePlansExecuted(proxy.WithFullDuplex(rp))
}

// serveResponseHook is the proxy's response hook: the exec session recorder
// ahead of the response filter. The recorder runs first so it reads the
// daemon's exec-create body before any redaction. A nil sessions registry (the
// default) makes the recorder a no-op, and it never fails a response.
type serveResponseHook struct {
	filter   *responsefilter.Filter
	sessions *filter.ExecSessionRegistry
}

func (h serveResponseHook) ModifyResponse(resp *http.Response) error {
	// The recorder never fails a response, so its error is dropped.
	_ = h.sessions.ModifyResponse(resp)
	return h.filter.ModifyResponse(resp)
}

func withUpstreamRequestTimeout(cfg *config.Config, runtime *serveRuntime, next http.Handler) http.Handler {
	return proxy.WithUpstreamDeadlinesForSet(
		next,
		effectiveUpstreamRequestTimeout(cfg),
		runtimeUpstreamFlavor(runtime) == upstreamflavor.Podman,
		runtime != nil && runtime.upstreamMixedEngines,
	)
}

// effectiveUpstreamRequestTimeout resolves cfg.Upstream.RequestTimeout to the
// time.Duration proxy.WithRequestTimeout consumes. RequestTimeoutDisabled is
// the single source of truth for the "off"/legacy-empty disabled spelling,
// shared with config.validateUpstream so the two call sites can't drift.
// request_timeout is validated at config load, so a parse failure here
// degrades to "disabled" (0) rather than aborting the chain rebuild.
func effectiveUpstreamRequestTimeout(cfg *config.Config) time.Duration {
	if cfg.Upstream.RequestTimeoutDisabled() {
		return 0
	}
	d, err := time.ParseDuration(cfg.Upstream.RequestTimeout)
	if err != nil || d <= 0 {
		return 0
	}
	return d
}

// upstreamRequestTimeoutLogValue renders the effective upstream.request_timeout
// for the "sockguard started" log line: "off" when the deadline is disabled
// (including a degraded invalid value, which is validated away at load time
// in normal operation), otherwise the configured duration string verbatim.
func upstreamRequestTimeoutLogValue(cfg *config.Config) string {
	if effectiveUpstreamRequestTimeout(cfg) <= 0 {
		return "off"
	}
	return cfg.Upstream.RequestTimeout
}

// The third return value reports whether this chain holds discardable
// limiter state — at least one token bucket or one concurrency tracker,
// per-profile or global. It is NOT "the rate-limit middleware is
// installed": a profile carrying only limits.priority installs the
// middleware but compiles no bucket and no tracker, so there is nothing
// for a chain swap to throw away. Callers that swap chains on hot reload
// use this to decide whether a discard is worth telling the operator
// about.
func buildServeHandlerLayersWithRuntime(b serveHandlerBuild) ([]serveHandlerLayer, func(), bool) {
	cfg, logger, auditLogger := b.Cfg, b.Logger, b.AuditLogger
	runtime, versioner := b.Runtime, b.Versioner
	rules, clientProfiles := b.Rules, b.ClientProfiles
	resolver := b.resolver
	if resolver == nil {
		resolver = runtimeResolver(runtime, cfg)
	}
	layers := []serveHandlerLayer{
		// withBuildkitMediator sits even closer to the final proxy handler
		// than withHijack: append order builds the chain inside-out (later
		// appends wrap/execute before earlier ones — see the #152 comment
		// below), so this is the innermost layer, running only for requests
		// hijack's own attach/exec matcher ignores. The two middlewares'
		// path sets are disjoint (attach/exec vs. session/grpc), so their
		// relative order doesn't affect correctness, only which one a
		// reader sees "closer to the wire" in this slice.
		namedServeHandlerLayer("withBuildkitMediator", withBuildkitMediator(cfg, resolver, logger, runtimeUpstreamFlavor(runtime))),
		namedServeHandlerLayer("withHijack", withHijack(cfg, resolver, logger, runtimeUpstreamCapabilities(runtime).ProbedDocker)),
		// #152: inserted between hijack and ownership in APPEND order. Later
		// appends wrap (execute before) earlier ones, so this yields runtime
		// order ...filter -> visibility -> ownership -> resource-limit guard
		// -> hijack -> proxy — ownership decides before any resource-state
		// lookup, and the guard still runs before hijack/proxy for every
		// request ownership allowed.
		namedServeHandlerLayer("withResourceLimitGuard", withResourceLimitGuard(cfg, resolver, logger, clientProfiles, runtimeUpstreamFlavor(runtime) == upstreamflavor.Podman)),
		namedServeHandlerLayer("withOwnership", withOwnership(cfg, resolver, logger, runtimeUpstreamCapabilities(runtime), runtime.ownerNameLocks, b.volumeExecutor)),
		namedServeHandlerLayer("withVisibility", withVisibility(cfg, resolver, logger, runtimeUpstreamCapabilities(runtime))),
		namedServeHandlerLayer("withFilter", withFilterRuntime(cfg, resolver, logger, rules, clientProfiles, runtimeUpstreamFlavor(runtime), runtimeCgroupV1Func(runtime), runtimeUpstreamCapabilities(runtime).ProbedDocker, runtime.execSessions, approvalFilterOptions(cfg, runtime, runtimeUpstreamFlavor(runtime), b.ApprovalEpoch, b.approvalPolicyVersion()))),
		// withFormBodyGuard is appended right AFTER withFilter so it executes
		// immediately BEFORE it. Every layer above reads request parameters
		// from the URL query, and both engines also read them from a form
		// body, so a request carrying one must not reach any of them. The
		// admin, health and metrics endpoints and the rate limiter are
		// appended later and so run first: they answer without the daemon,
		// and the documented `curl --data-binary` call to the admin validate
		// endpoint labels its YAML as a form body.
		namedServeHandlerLayer("withFormBodyGuard", withFormBodyGuard()),
	}

	// Admin endpoints sit inside filter (so the filter never sees admin paths)
	// but outside rate-limit and clientacl (so CIDR allowlists and per-profile
	// limits still apply to /admin/* callers — they are not exempt from abuse
	// controls). Layers earlier in this slice are wrapped by layers added
	// later, so an admin layer appended here runs AFTER ratelimit / clientacl
	// in the request flow but BEFORE filter.
	//
	// The policy-version endpoint is appended before the validate endpoint so
	// a GET to /admin/policy/version is matched first; method-mismatched
	// requests still fall through to the next admin interceptor (which sees
	// a different path), and ultimately to filter where unrelated traffic
	// continues normally.
	//
	// When admin.listen is configured the admin endpoints move to a dedicated
	// http.Server (see bindAdminServer); the main chain must NOT also mount
	// them, otherwise the same path resolves on both listeners and operators
	// lose the isolation they explicitly opted in to.
	if cfg.Admin.Enabled && !cfg.Admin.Listen.Configured() {
		layers = append(layers, namedServeHandlerLayer("withPolicyDiffEndpoint", mountOnGate(cfg, withPolicyDiffEndpoint(cfg, logger, versioner, sharedAdminBodyReadTimeout))))
		if versioner != nil {
			layers = append(layers, namedServeHandlerLayer("withPolicyVersionEndpoint", mountOnGate(cfg, withPolicyVersionEndpoint(cfg, logger, versioner))))
		}
		layers = append(layers, namedServeHandlerLayer("withAdminEndpoint", mountOnGate(cfg, withAdminEndpoint(cfg, logger, sharedAdminBodyReadTimeout))))
	}

	// Rate limiting and concurrency caps sit after client identity is resolved
	// (clientacl) but before rule evaluation (filter), so a request denied by
	// the filter still consumes its rate-limit quota — rule-probing cannot
	// happen at line rate. The teardown closure halts the sampler + Limiter
	// eviction goroutines bound to this chain — callers must invoke it when
	// the chain is replaced (hot reload) or torn down at shutdown.
	//
	// Container-label ACL resolution is the one client-ACL step that reaches
	// the Docker daemon (an IP-to-container lookup, then a live revalidation).
	// It is appended here, ahead of withRateLimit, so it executes after it: a
	// client that has spent its quota or its concurrency cap is refused before
	// it can cause another daemon call. The cheap, process-local half of client
	// ACL (CIDR admission and profile selection) still runs first, below, so
	// the limiter keys on the resolved profile.
	if cfg.Clients.ContainerLabels.Enabled {
		layers = append(layers, namedServeHandlerLayer("withClientLabelACL", withClientACLStage(cfg, resolver, logger, clientacl.StageLabels)))
	}
	teardown := func() {}
	limiterStateActive := false
	if rlMiddleware, stop, hasLimiterState := buildRateLimitMiddleware(cfg, logger, runtime); rlMiddleware != nil {
		teardown = stop
		limiterStateActive = hasLimiterState
		layers = append(layers, namedServeHandlerLayer("withRateLimit", rlMiddleware))
	}

	if cfg.Health.Enabled {
		layers = append(layers, namedServeHandlerLayer("withHealth", withHealth(cfg, runtime)))
	}
	if runtime.readiness != nil {
		layers = append(layers, namedServeHandlerLayer("withReadiness", withReadiness(cfg, runtime)))
	}
	if runtime.metrics != nil {
		layers = append(layers, namedServeHandlerLayer("withMetricsEndpoint", withMetricsEndpoint(cfg, runtime.metrics)))
	}
	// The local endpoints above are answered before the label layer that now
	// sits behind the rate limiter, so a label allowlist would stop applying to
	// them. Re-apply the label stage in front of exactly those paths, keeping
	// the base behavior (no rate limiting on them, label ACL still enforced).
	if cfg.Clients.ContainerLabels.Enabled {
		var localPaths []string
		if cfg.Health.Enabled {
			localPaths = append(localPaths, cfg.Health.Path)
		}
		if runtime.readiness != nil {
			localPaths = append(localPaths, cfg.Health.Readiness.Path)
		}
		if runtime.metrics != nil {
			localPaths = append(localPaths, cfg.Metrics.Path)
		}
		if len(localPaths) > 0 {
			layers = append(layers, namedServeHandlerLayer("withLocalEndpointLabelACL", onlyForGETPaths(localPaths, withClientACLStage(cfg, resolver, logger, clientacl.StageLabels))))
		}
	}
	// withListenerAdmission is appended BEFORE withClientACL so it executes
	// AFTER it: append order is reversed at composition time (see
	// buildServeHandlerChainWithRuntime), and admission needs
	// clientacl.RequestProfile to already be resolved.
	layers = append(layers, namedServeHandlerLayer("withListenerAdmission", withListenerAdmission(cfg)))
	layers = append(layers,
		namedServeHandlerLayer("withClientACL", withClientACLIdentity(cfg, resolver, logger, runtime, b.KeepHeaderCredentialAdmission)),
		namedServeHandlerLayer("withUpstreamAffinity", withUpstreamAffinity(resolver)),
	)
	// withRequestTargetGuard executes before endpoint selection and client ACL
	// (append order is reversed at composition time). Every layer
	// from clientacl inward matches policy against r.URL.Path, and a
	// container-label grant of "/**" compiles to the same match-all matcher a
	// configured rule does, so the unrooted shapes this rejects must not reach
	// any of them. It stays inside metrics, request-ID/trace correlation, and
	// the access/audit loggers, which are appended after it, so the 400 is
	// recorded like any other denial.
	layers = append(layers, namedServeHandlerLayer("withRequestTargetGuard", withRequestTargetGuard()))
	if runtime.metrics != nil {
		layers = append(layers, namedServeHandlerLayer("withMetrics", withMetrics(runtime.metrics)))
	}
	// withOTLP sits inside withTraceContext and withRequestID (it reads their
	// IDs) and outside withMetrics, so it sees the final decision and status.
	// The dedicated admin chain has its own otlp.AdminMiddleware layer.
	if runtime.otlp != nil {
		layers = append(layers, namedServeHandlerLayer("withOTLP", otlp.Middleware(runtime.otlp)))
	}
	traceContext := withTraceContext()
	if runtime.otlp != nil {
		traceContext = logging.TraceContextMiddlewareWithRootSampler(otlp.RootSampler(cfg.OTLP.SampleRatio))
	}
	layers = append(layers,
		namedServeHandlerLayer("withTraceContext", traceContext),
		namedServeHandlerLayer("withRequestID", withRequestID()),
	)
	if cfg.Log.Audit.Enabled && auditLogger != nil {
		layers = append(layers, namedServeHandlerLayer("withAuditLog", withAuditLog(auditLogger, cfg)))
	}
	if cfg.Log.AccessLog {
		layers = append(layers, namedServeHandlerLayer("withAccessLog", withAccessLog(logger)))
	}
	// The carrier layer is appended last, so it is the outermost layer and
	// runs before the access log, audit log, OTLP and every layer that can
	// deny. It strips the client credential header unconditionally.
	layers = append(layers, namedServeHandlerLayer("withDenyBodyVerbosity", withDenyBodyVerbosity(cfg)))
	layers = append(layers, namedServeHandlerLayer("withCredentialCarrier", headercredential.Middleware()))
	return layers, teardown, limiterStateActive
}

// buildRateLimitMiddleware constructs the per-profile rate-limit+concurrency
// middleware and its audit sampler. Returns (nil, nil, false) when no profile
// has limits and no global concurrency cap is configured. The second return
// value is a stop function that halts the sampler eviction goroutine and every
// per-profile Limiter eviction goroutine; callers must call it on shutdown.
//
// The third return value reports whether the middleware actually owns
// discardable counters: a token bucket (limits.rate), a per-profile inflight
// tracker (limits.concurrency), or the global inflight tracker
// (clients.global_concurrency). A profile carrying only limits.priority puts
// the middleware in the chain — ratelimit.compileProfile keeps it so the
// profile's tier is known to the global gate — but compiles neither a bucket
// nor a tracker, so a chain swap that replaces it throws nothing away. Keep
// this derived from the same predicates compileProfile uses; middleware
// presence alone is not the same question.
func buildRateLimitMiddleware(cfg *config.Config, logger *slog.Logger, runtime *serveRuntime) (func(http.Handler) http.Handler, func(), bool) {
	limiterState := false
	profiles := make(map[string]ratelimit.ProfileOptions)
	for _, profile := range cfg.Clients.Profiles {
		opts := configLimitsToRateLimitOptions(profile.Name, profile.Limits, logger)
		if opts.Rate != nil || opts.Concurrency != nil || opts.Priority != ratelimit.PriorityNormal {
			profiles[profile.Name] = opts
		}
		if opts.Rate != nil || opts.Concurrency != nil {
			limiterState = true
		}
	}

	var globalConc *ratelimit.GlobalConcurrencyOptions
	if cfg.Clients.GlobalConcurrency != nil && cfg.Clients.GlobalConcurrency.MaxInflight > 0 {
		globalConc = &ratelimit.GlobalConcurrencyOptions{
			MaxInflight: cfg.Clients.GlobalConcurrency.MaxInflight,
		}
		limiterState = true
	}

	if len(profiles) == 0 && globalConc == nil {
		return nil, nil, false
	}

	warnAssignedProfilesWithoutLimits(cfg, profiles, logger)

	podmanUpstream := runtimeUpstreamFlavor(runtime) == upstreamflavor.Podman
	sampler, stopSampler := ratelimit.NewAuditSampler()
	mw, stopLimiters := ratelimit.Middleware(logger, runtime.metrics, sampler, ratelimit.MiddlewareOptions{
		Profiles:          profiles,
		ResolveProfile:    clientacl.RequestProfile,
		GlobalConcurrency: globalConc,
		IsStreaming: func(w http.ResponseWriter, r *http.Request) bool {
			return proxy.IsStreamingRequestForFlavor(w, r, podmanUpstream)
		},
	})
	stop := func() {
		stopLimiters()
		stopSampler()
	}
	return mw, stop, limiterState
}

func namedServeHandlerLayer(name string, with func(http.Handler) http.Handler) serveHandlerLayer {
	return serveHandlerLayer{name: name, with: with}
}

// withUpstreamAffinity binds dispatch and every daemon-side policy lookup to
// the same configured endpoint. It must run before client ACL resolution.
func withUpstreamAffinity(resolver *upstream.Resolver) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(resolver.PinRequest(r.Context())))
		})
	}
}

func withHijack(cfg *config.Config, res *upstream.Resolver, logger *slog.Logger, probedDocker bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		// Hijack handler: intercepts attach/exec endpoints for native bidirectional
		// streaming with optimized buffers and TCP half-close signaling. Dials the
		// same pinned upstream endpoint as the rest of the request.
		//
		// Only a positively probed Docker upstream gets the client's upgrade
		// choice passed through (200 raw stream without Upgrade, 101 with it);
		// anything else, Podman included, is always asked to upgrade.
		h := proxy.HijackHandlerWithDialer(res, effectiveHijackInactivityTimeout(cfg), logger, next)
		if probedDocker {
			h = proxy.PassClientUpgrade(h)
		}
		return h
	}
}

// effectiveHijackInactivityTimeout resolves cfg.Upstream.HijackInactivityTimeout
// to the time.Duration proxy.HijackHandlerWithDialer consumes, mirroring
// effectiveUpstreamRequestTimeout. Unlike request_timeout there is no "off"
// spelling here — hijack_inactivity_timeout is validated at config load to
// always be a positive duration, so a parse failure degrades to the package
// default (10m) rather than disabling the deadline outright.
func effectiveHijackInactivityTimeout(cfg *config.Config) time.Duration {
	d, err := time.ParseDuration(cfg.Upstream.HijackInactivityTimeout)
	if err != nil || d <= 0 {
		return 10 * time.Minute
	}
	return d
}

// effectiveShutdownGracePeriod resolves cfg.Server.ShutdownGrace to the
// time.Duration shutdownServers waits for in-flight requests before force-
// closing every listener. Unlike hijack_inactivity_timeout, 0 is a valid,
// meaningful value (close immediately) rather than a rejected one, so only
// a parse failure falls back to the package default (30s) —
// server.shutdown_grace is validated at config load to always be a
// non-negative duration, so the fallback should never actually trigger
// outside of tests that bypass validation on purpose.
func effectiveShutdownGracePeriod(cfg *config.Config) time.Duration {
	d, err := time.ParseDuration(cfg.Server.ShutdownGrace)
	if err != nil {
		return 30 * time.Second
	}
	return d
}

// reasonCodeBuildkitTunnelUnmediated marks a POST /session or POST /grpc that
// reached the tunnel dispatch point with neither request_body.buildkit
// mediation for its policy nor the global opaque-tunnel acknowledgment.
const (
	reasonCodeBuildkitTunnelUnmediated = "buildkit_tunnel_unmediated"
	buildkitTunnelUnmediatedReason     = "BuildKit session/gRPC tunnels need request_body.buildkit mediation or insecure_accept_opaque_buildkit_tunnels"
	// buildkitTunnelInternalReason is the refusal for an opaque tunnel while
	// require_internal_networks is set: the acknowledgment admits the tunnel
	// with no inspection, so nothing would hold the build to no network.
	buildkitTunnelInternalReason = "BuildKit session/gRPC tunnels need request_body.buildkit mediation while require_internal_networks is set"
)

// withBuildkitMediator intercepts POST /session and POST /grpc once
// request_body.buildkit is configured for the request's effective policy
// (global, or the client profile clientacl resolved), handing them to
// internal/buildkitproxy.Mediator instead of letting them reach the plain
// ReverseProxy. filter.buildkitPolicy.inspect (see internal/filter/buildkit.go)
// already admitted these two paths at rule-evaluation time whenever
// TunnelConfigured was true; this layer is the actual h2c termination point,
// downstream of that admission — mirroring how withHijack is the real
// bidirectional-copy point for attach/exec, downstream of filter's own
// admission of those paths.
//
// When the resolved policy is NOT configured, only the legacy
// insecure_accept_opaque_buildkit_tunnels acknowledgment lets the request
// through to next unchanged, exactly like Phase 1. Without it the request is
// refused here. Startup validation only counts statically allowed tunnel
// routes, and a warn or audit profile forwards a request its rules denied, so
// a tunnel can reach this layer with neither a mediation policy nor the
// global opt-in; the gate has to hold at the dispatch point in every rollout
// mode.
func withBuildkitMediator(cfg *config.Config, res *upstream.Resolver, logger *slog.Logger, flavor upstreamflavor.Flavor) func(http.Handler) http.Handler {
	warnIfOpaqueBuildkitTunnelDeprecated(cfg, logger)
	defaultPolicy := cfg.RequestBody.Buildkit.ToPolicy(cfg.RequestBody.Build)
	defaultPolicy.Control.Solve.RequireInternalNetworks = cfg.RequestBody.RequiresInternalNetworks()
	scopes := newOwnerScopes(cfg)
	ownerPolicyFor := func(key ownerScopeKey) buildkitproxy.ImageOwnershipPolicy {
		return buildkitproxy.ImageOwnershipPolicy{
			Owner: key.owner, LabelKey: cfg.Ownership.LabelKey,
			Authorize: ownership.NewBuildkitImageAuthorizer(upstreamResolverFor(res, cfg), ownership.Options{
				Owner: key.owner, LabelKey: cfg.Ownership.LabelKey,
				AllowUnownedImages: key.allowUnownedImages, AllOwners: key.allOwners, UpstreamFlavor: flavor,
			}),
		}
	}
	defaultPolicy.ImageOwnership = ownerPolicyFor(scopes.root)
	profilePolicies := make(map[string]buildkitproxy.Policy, len(cfg.Clients.Profiles))
	for _, profile := range cfg.Clients.Profiles {
		policy := profile.RequestBody.Buildkit.ToPolicy(profile.RequestBody.Build)
		policy.Control.Solve.RequireInternalNetworks = profile.RequestBody.RequiresInternalNetworks()
		policy.ImageOwnership = ownerPolicyFor(scopes.keyFor(profile.Name, true))
		profilePolicies[profile.Name] = policy
	}
	mediator := buildkitproxy.NewMediator(res, logger)
	//nolint:staticcheck // SA1019: this is the deprecated acknowledgment's own enforcement point
	opaqueTunnelsAcknowledged := cfg.InsecureAcceptOpaqueBuildkitTunnels

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			normPath := filter.NormalizePath(r.URL.Path)
			if r.Method != http.MethodPost || !filter.IsBuildkitTunnelPath(normPath) {
				next.ServeHTTP(w, r)
				return
			}

			profileName, hasProfile := clientacl.RequestProfile(r)
			policy := defaultPolicy
			if hasProfile {
				if p, ok := profilePolicies[profileName]; ok {
					policy = p
				}
			}
			if !policy.Configured() {
				if policy.Control.Solve.RequireInternalNetworks {
					logging.SetDeniedWithCode(w, r, reasonCodeBuildkitTunnelUnmediated, buildkitTunnelInternalReason, filter.NormalizePath)
					_ = httpjson.Write(w, http.StatusForbidden, httpjson.ErrorResponse{Message: "request denied by sockguard policy", ReasonCode: logging.ReasonCodeForRequest(w, r)})
					return
				}
				if !opaqueTunnelsAcknowledged {
					logging.SetDeniedWithCode(w, r, reasonCodeBuildkitTunnelUnmediated, buildkitTunnelUnmediatedReason, filter.NormalizePath)
					_ = httpjson.Write(w, http.StatusForbidden, httpjson.ErrorResponse{Message: "request denied by sockguard policy", ReasonCode: logging.ReasonCodeForRequest(w, r)})
					return
				}
				next.ServeHTTP(w, r)
				return
			}

			principal, err := clientacl.RequestPrincipal(r)
			if err != nil {
				logger.ErrorContext(r.Context(), "BuildKit client identity lookup failed", "error", err)
				logging.SetDeniedWithCode(w, r, "client_identity_lookup_failed", "client identity lookup failed", filter.NormalizePath)
				_ = httpjson.Write(w, http.StatusBadGateway, httpjson.ErrorResponse{Message: "client identity lookup failed", ReasonCode: logging.ReasonCodeForRequest(w, r)})
				return
			}

			key := buildkitproxy.SessionKey{
				ClientIdentity: principal,
				Profile:        profileName,
				UpstreamIndex:  upstream.PinnedEndpoint(r.Context()).Index(),
			}
			switch normPath {
			case "/grpc":
				mediator.ServeGRPC(w, r, policy, key)
			case "/session":
				mediator.ServeSession(w, r, policy, key)
			}
		})
	}
}

// opaqueBuildkitTunnelWarnOnce gates warnIfOpaqueBuildkitTunnelDeprecated to a
// single emission per process, like bodyBlindWritesWarnOnce — withBuildkitMediator
// is a chain-build site rebuilt on every config hot-reload (the flag is not
// in reload.ImmutableFields), so an unguarded warning here would repeat on
// each reload.
var opaqueBuildkitTunnelWarnOnce sync.Once

// warnIfOpaqueBuildkitTunnelDeprecated surfaces the deprecation of
// insecure_accept_opaque_buildkit_tunnels now that request_body.buildkit
// (issue #185) provides full per-message mediation of the same POST
// /session and POST /grpc endpoints the flag wholesale-admits with zero
// inspection. validateBuildkitAckMutualExclusion (config/validate.go)
// already rejects the flag combined with a configured request_body.buildkit
// block, and validateAndCompileRules runs before the handler chain is ever
// built, so by the time this fires request_body.buildkit is guaranteed
// unconfigured everywhere — this warning and that validation error never
// fire for the same config.
func warnIfOpaqueBuildkitTunnelDeprecated(cfg *config.Config, logger *slog.Logger) {
	warnOpaqueBuildkitTunnelDeprecatedOnce(cfg, logger, &opaqueBuildkitTunnelWarnOnce)
}

// warnOpaqueBuildkitTunnelDeprecatedOnce is the testable core of
// warnIfOpaqueBuildkitTunnelDeprecated: the Once is injected so tests can
// verify both the enable-check and the once-per-process gating without
// racing other tests for the package-level guard.
func warnOpaqueBuildkitTunnelDeprecatedOnce(cfg *config.Config, logger *slog.Logger, once *sync.Once) {
	//nolint:staticcheck // SA1019: this is the deprecation warning's own enable-check
	if !cfg.InsecureAcceptOpaqueBuildkitTunnels {
		return
	}
	once.Do(func() {
		logger.Warn("insecure_accept_opaque_buildkit_tunnels is deprecated: it admits POST /session and POST /grpc with zero inspection now that request_body.buildkit provides full per-message BuildKit mediation (issue #185); migrate to request_body.buildkit. This flag will be removed in a future major release")
	})
}

func withVisibility(cfg *config.Config, res *upstream.Resolver, logger *slog.Logger, capabilities upstreamflavor.Capabilities) func(http.Handler) http.Handler {
	return visibility.MiddlewareWithRoundTripper(res, logger, visibility.Options{
		VisibleResourceLabels:          cfg.Response.VisibleResourceLabels,
		NamePatterns:                   cfg.Response.NamePatterns,
		ImagePatterns:                  cfg.Response.ImagePatterns,
		Networks:                       cfg.Response.VisibleNetworks,
		Profiles:                       clientVisibilityProfiles(cfg.Clients.Profiles),
		ResolveProfile:                 clientacl.RequestProfile,
		UpstreamFlavor:                 capabilities.Flavor,
		PodmanConjunctiveVolumeFilters: capabilities.PodmanConjunctiveVolumeFilters,
	})
}

func withFilter(cfg *config.Config, res *upstream.Resolver, logger *slog.Logger, rules []*filter.CompiledRule, clientProfiles map[string]filter.Policy, flavor upstreamflavor.Flavor, upstreamCgroupV1 func() bool, probedDocker bool) func(http.Handler) http.Handler {
	return withFilterExecSessions(cfg, res, logger, rules, clientProfiles, flavor, upstreamCgroupV1, probedDocker, nil)
}

// withFilterExecSessions is withFilter plus the process-scoped exec session
// registry (nil leaves exec start and resize as they were).
func withFilterExecSessions(cfg *config.Config, res *upstream.Resolver, logger *slog.Logger, rules []*filter.CompiledRule, clientProfiles map[string]filter.Policy, flavor upstreamflavor.Flavor, upstreamCgroupV1 func() bool, probedDocker bool, execSessions *filter.ExecSessionRegistry) func(http.Handler) http.Handler {
	return withFilterRuntime(cfg, res, logger, rules, clientProfiles, flavor, upstreamCgroupV1, probedDocker, execSessions, nil)
}

// withFilterRuntime is withFilterExecSessions plus the chain's operator
// approval options (nil leaves hold rules as the plain denies they compile
// to).
func withFilterRuntime(cfg *config.Config, res *upstream.Resolver, logger *slog.Logger, rules []*filter.CompiledRule, clientProfiles map[string]filter.Policy, flavor upstreamflavor.Flavor, upstreamCgroupV1 func() bool, probedDocker bool, execSessions *filter.ExecSessionRegistry, approvalOpts *filter.ApprovalOptions) func(http.Handler) http.Handler {
	warnIfBodyBlindWritesEnabled(cfg, logger)
	warnIfReadExfiltrationEnabled(cfg, rules, clientProfiles, logger)
	warnIfLibpodHealthcheckReachable(cfg, rules, clientProfiles, logger)
	opts := serveFilterOptions(cfg, res, clientProfiles)
	opts.ExecSessions = execSessions
	opts.Approvals = approvalOpts
	daemonRoot := daemonRootDirFunc(upstreamResolverFor(res, cfg))
	opts.Build.PodmanUpstream = flavor == upstreamflavor.Podman
	opts.ImagePull.PodmanUpstream = flavor == upstreamflavor.Podman
	opts.ImagePush.PodmanUpstream = flavor == upstreamflavor.Podman
	opts.ContainerCreate.UpstreamCgroupV1Func = upstreamCgroupV1
	opts.ContainerCreate.DaemonRootDir = daemonRoot
	opts.Service.DaemonRootDir = daemonRoot
	opts.ContainerCreate.PodmanUpstream = flavor == upstreamflavor.Podman
	opts.ContainerCreate.DockerUpstream = probedDocker
	profiles := make(map[string]filter.Policy, len(opts.Profiles))
	for name, profile := range opts.Profiles {
		profile.Build.PodmanUpstream = flavor == upstreamflavor.Podman
		profile.ImagePull.PodmanUpstream = flavor == upstreamflavor.Podman
		profile.ImagePush.PodmanUpstream = flavor == upstreamflavor.Podman
		profile.ContainerCreate.UpstreamCgroupV1Func = upstreamCgroupV1
		profile.ContainerCreate.DaemonRootDir = daemonRoot
		profile.Service.DaemonRootDir = daemonRoot
		profile.ContainerCreate.PodmanUpstream = flavor == upstreamflavor.Podman
		profile.ContainerCreate.DockerUpstream = probedDocker
		profiles[name] = profile
	}
	opts.Profiles = profiles
	return filter.MiddlewareWithOptions(rules, logger, opts)
}

// daemonRootDirFunc reads DockerRootDir from GET /info for
// allowed_bind_propagation. It goes through rt, the transport a create is
// forwarded on, so under failover it asks the endpoint that will run the
// container. The filter calls it only when a bind's verdict depends on the
// root, and refuses the request when it fails.
func daemonRootDirFunc(rt http.RoundTripper) filter.DaemonRootDirFunc {
	client := dockerclient.NewWithRoundTripper(rt)
	return func(ctx context.Context) (string, error) {
		probeCtx, cancel := context.WithTimeout(ctx, upstreamflavor.DetectTimeout)
		defer cancel()
		return upstreamflavor.ProbeDockerRootDir(probeCtx, client)
	}
}

// bodyBlindWritesWarnOnce gates warnIfBodyBlindWritesEnabled to a single
// emission per process, like labelACLWarnOnce — the handler chain is rebuilt
// on every config hot-reload, so an unguarded warning at the chain-build site
// would repeat on each reload.
var bodyBlindWritesWarnOnce sync.Once

// warnIfBodyBlindWritesEnabled surfaces the runtime consequence of
// insecure_allow_body_blind_writes: true at chain-build time (startup or
// hot-reload). The startup validator (validateBodyBlindWriteRulesForPolicy in
// rules.go) already refuses to start without this acknowledgment when a
// body-blind endpoint is reachable; this is the loud runtime echo of that same
// acknowledgment, visible in the running process's logs rather than only at
// validate time.
func warnIfBodyBlindWritesEnabled(cfg *config.Config, logger *slog.Logger) {
	warnBodyBlindWritesOnce(cfg, logger, &bodyBlindWritesWarnOnce)
}

// warnUnknownEnvVars emits one warning per SOCKGUARD_* environment variable
// in environ that no configuration key binds. Viper's AutomaticEnv only
// consults a variable for a key it already knows, so a typo like
// SOCKGUARD_LISTEN_SOCKT is not an error anywhere — it is read by nothing and
// the setting it was meant to carry stays at its config-file or default
// value. On a default-deny proxy that silence is the dangerous direction: the
// operator believes they tightened something and nothing says otherwise.
//
// It runs off the bootstrap logger, before policy verification and config
// validation, so a typo that goes on to break startup is named ahead of the
// failure it causes rather than after the process has already exited.
//
// Tecnativa compatibility variables (CONTAINERS, POST, ALLOW_START, ...) are
// never candidates: they carry no SOCKGUARD_ prefix, and compat.go warns
// about its own unparseable values separately.
func warnUnknownEnvVars(logger *slog.Logger, configPath string, environ []string) {
	if logger == nil {
		return
	}
	for _, unknown := range config.UnknownEnvVars(configPath, environ) {
		attrs := []any{"var", unknown.Name}
		if unknown.Suggestion != "" {
			attrs = append(attrs, "did_you_mean", unknown.Suggestion)
		}
		logger.Warn("ignoring unrecognized SOCKGUARD_* environment variable: it maps to no configuration key, so the setting it looks like it carries is still at its config-file or default value", attrs...)
	}
}

// maxUnknownKeyWarnings caps how many unrecognized keys are listed
// individually; the rest collapse into one summary line.
const maxUnknownKeyWarnings = 50

// warnUnknownConfigKeys emits one warning per YAML key that no configuration
// field binds, named by dotted path with the file it came from. Load tolerates
// such keys (only mutations is strict) so a typo'd or dead key is otherwise
// silent; this is advisory and never changes what loads. It inspects only the
// given bytes (the ones that were loaded, or the signature-verified ones), so a
// nil or empty body warns nothing. Paths are shown lowercased: the YAML
// decoder folds key case, so the original spelling is not recoverable here.
func warnUnknownConfigKeys(logger *slog.Logger, path string, data []byte) {
	if logger == nil || len(data) == 0 {
		return
	}
	keys, err := config.UnknownKeysBytes(data)
	if err != nil {
		warnUnknownKeysUnchecked(logger, path, err)
		return
	}
	logUnknownKeys(logger, path, keys)
}

// warnUnknownKeysUnchecked says that the unknown-key check didn't run, so that
// no warnings isn't read as no unknown keys.
func warnUnknownKeysUnchecked(logger *slog.Logger, path string, err error) {
	logger.Warn("could not check for unrecognized configuration keys", "file", path, "error", err)
}

// logUnknownKeys logs at most maxUnknownKeyWarnings keys, then one summary.
func logUnknownKeys(logger *slog.Logger, path string, keys []string) {
	for i, key := range keys {
		if i == maxUnknownKeyWarnings {
			logger.Warn(fmt.Sprintf("and %d more unrecognized keys", len(keys)-maxUnknownKeyWarnings), "file", path)
			break
		}
		logger.Warn("ignoring unrecognized configuration key: it maps to no setting, so it has no effect", "key", key, "file", path)
	}
}

func warnIfDefaultProfileExcluded(cfg *config.Config, logger *slog.Logger) {
	if cfg == nil || logger == nil || cfg.Clients.DefaultProfile == "" || len(cfg.Listeners) == 0 {
		return
	}
	for _, listener := range cfg.Listeners {
		if listener.Wildcard() || allowedProfileContains(listener.AllowedProfiles, cfg.Clients.DefaultProfile) {
			continue
		}
		logger.Warn("default profile is not allowed on listener; unmatched clients will be denied",
			"listener", listener.Name,
			"default_profile", cfg.Clients.DefaultProfile,
		)
	}
}

// warnIfMainListenerPlaintext emits a startup warning for every effective
// main listener (#149) that carries the Docker API over non-loopback
// plaintext TCP. That listener proxies exec streams, secrets and container
// data in the clear, and without mutual TLS any host that can route to the
// port is admitted as a client. Config validation already refuses the shape
// unless insecure_allow_plain_tcp and insecure_allow_unauthenticated_clients
// both acknowledge it, so by the time this fires the operator has opted in —
// like warnIfAdminListenerWideOpen it keeps the exposure visible in the logs
// rather than gating startup. The admin listener has warned about its own
// version of the shape since #21; the main listener, which carries far more
// traffic, started silently. A clients.allowed_cidrs allowlist deliberately
// does not silence this one: it bounds who may connect, but the traffic is
// still in the clear either way.
func warnIfMainListenerPlaintext(cfg *config.Config, logger *slog.Logger) {
	if cfg == nil || logger == nil {
		return
	}
	for _, listener := range cfg.EffectiveListeners() {
		listen := listener.ListenConfig
		if listen.Socket != "" || listen.Address == "" || listen.TLS.Complete() {
			continue
		}
		if config.IsLoopbackTCPAddress(listen.Address) {
			continue
		}
		logger.Warn("main listener is non-loopback plaintext TCP: Docker API traffic is unencrypted on the wire and any host that can reach the port is admitted as a client. Configure mutual TLS on the listener, or bind it to loopback or a unix socket",
			"listener", listener.Name,
			"address", listen.Address,
		)
	}
}

// warnBodyBlindWritesOnce is the testable core of warnIfBodyBlindWritesEnabled:
// the Once is injected so tests can verify both the enable-check and the
// once-per-process gating without racing other tests for the package-level
// guard.
func warnBodyBlindWritesOnce(cfg *config.Config, logger *slog.Logger, once *sync.Once) {
	if !cfg.InsecureAllowBodyBlindWrites {
		return
	}
	once.Do(func() {
		logger.Warn("insecure_allow_body_blind_writes is enabled: body-sensitive write endpoints with no request-body allowlist configured (e.g. exec with an empty allowed_commands) are reachable without that allowlist check. Other configured gates (allow_privileged, allow_root_user, allowed_env_vars/denied_env_vars, allowed_join_remote_addrs, allowed_set_env_prefixes) still apply in full")
	})
}

// readExfiltrationWarnOnce gates warnIfReadExfiltrationEnabled to a single
// emission per process, like bodyBlindWritesWarnOnce — the handler chain is
// rebuilt on every config hot-reload, so an unguarded warning at the
// chain-build site would repeat on each reload.
var readExfiltrationWarnOnce sync.Once

// warnIfReadExfiltrationEnabled surfaces the runtime consequence of
// insecure_allow_read_exfiltration: true at chain-build time (startup or
// hot-reload), the read-side counterpart of warnIfBodyBlindWritesEnabled. The
// startup validator (validateReadExfiltrationRulesForPolicy in rules.go)
// already refuses to start without this acknowledgment when a cataloged
// endpoint is reachable, exact-name and ordered deny/allow shapes included,
// because the audit runs over the catalog's whole route language rather than
// one literal probe. The process-list hard gate is narrower: it keeps a
// warn/audit profile from passing a process-list denial through. This is the
// loud runtime echo of that acknowledgment, visible in the running process's
// logs rather than only at validate time. It matters more here than for the
// write-side flag,
// because the README quick start and the Tecnativa migration path both ship
// the acknowledgment set, so the documented happy path had no ongoing signal
// at all.
func warnIfReadExfiltrationEnabled(cfg *config.Config, rules []*filter.CompiledRule, clientProfiles map[string]filter.Policy, logger *slog.Logger) {
	warnReadExfiltrationOnce(cfg, rules, clientProfiles, logger, &readExfiltrationWarnOnce)
}

// warnReadExfiltrationOnce is the testable core of
// warnIfReadExfiltrationEnabled: the Once is injected so tests can verify both
// the enable-check and the once-per-process gating without racing other tests
// for the package-level guard.
//
// Both endpoint lists come from allowedSensitiveExfilEndpoints, the same audit
// the startup validator uses to build its refusal message. It searches the
// catalog's route language against the authored rule literals, so an
// exact-name path or one left reachable below an ordered deny is reported as
// the concrete path rather than the catalog spelling. It stops at the first
// reachable path per cataloged endpoint, which is what the warning text means
// by not naming every path the rules admit. A concrete path in either field
// was confirmed through the request evaluator; where allowedCatalogPaths could
// not confirm one it falls back to the endpoint's catalog spelling, so an
// entry still carrying the catalog's placeholder identifier is a conservative
// report rather than a confirmed route. The warning text says so, because this is the
// one caller that reports exposure instead of refusing it, where an
// over-report is telemetry rather than a fail-closed refusal. Named client
// profiles are reported separately because their
// rules are evaluated in place of the top-level set: the acknowledgment is
// global, so a profile can be the only reason it has to be set, and the
// per-profile refusal that would otherwise name it never fires once it is.
// Both fields are stable across runs (see allowedSensitiveExfilEndpointsByProfile
// for the sort that makes the profile half so).
//
// Two empty lists are still worth logging: no cataloged endpoint is reachable
// under the current rules, so the acknowledgment is a standing permission the
// operator can remove.
func warnReadExfiltrationOnce(cfg *config.Config, rules []*filter.CompiledRule, clientProfiles map[string]filter.Policy, logger *slog.Logger, once *sync.Once) {
	if !cfg.InsecureAllowReadExfiltration {
		return
	}
	exposed := allowedSensitiveExfilEndpoints(cfg.Rules, rules)
	profileExposed := allowedSensitiveExfilEndpointsByProfile(cfg.Clients.Profiles, clientProfiles)
	once.Do(func() {
		logger.Warn("insecure_allow_read_exfiltration is enabled: rules matching raw archive/export, log/attach streaming, checkpoint export, container rootfs mount, daemon debug/profiling, or registry push endpoints are admitted instead of refused at startup, and process-list reads allowed by policy are admitted instead of denied at request time. The exposed endpoint fields name one reachable path per cataloged endpoint, not every path the rules admit. An entry spelled as a concrete path was confirmed allowed by the request evaluator; an entry still carrying the catalog's placeholder identifier is either that exact path being allowed or a conservative stand-in for an endpoint whose concrete path could not be confirmed. A caller allowed those paths can read container files, container memory, images, plugins, process arguments, environment variables, secrets, daemon command line and runtime profiles, and daemon-host filesystem paths, or push local artifacts to a registry it chooses",
			"exposed_endpoints", exposed,
			"exposed_profile_endpoints", profileExposed,
		)
	})
}

// withHealth wires the /health endpoint onto the runtime monitor.
//
// Precondition: cfg.Health.Enabled is true, so newServeRuntime has already
// allocated runtime.health. The caller must guarantee this — a nil monitor
// here is a programming error and will panic on Handler() rather than be
// papered over with a silently-allocated fallback.
func withHealth(cfg *config.Config, runtime *serveRuntime) func(http.Handler) http.Handler {
	healthHandler := runtime.health.Handler()
	return func(next http.Handler) http.Handler {
		return pathInterceptor(cfg.Health.Path, healthHandler, next)
	}
}

// withReadiness wires the readiness endpoint onto the runtime's readiness
// monitor. Precondition: runtime.readiness is non-nil (cfg.Health.Readiness
// .Enabled), guaranteed by the caller as with withHealth.
func withReadiness(cfg *config.Config, runtime *serveRuntime) func(http.Handler) http.Handler {
	readinessHandler := runtime.readiness.Handler()
	return func(next http.Handler) http.Handler {
		return pathInterceptor(cfg.Health.Readiness.Path, readinessHandler, next)
	}
}

func withMetricsEndpoint(cfg *config.Config, registry *metrics.Registry) func(http.Handler) http.Handler {
	metricsHandler := registry.Handler()
	return func(next http.Handler) http.Handler {
		return pathInterceptor(cfg.Metrics.Path, metricsHandler, next)
	}
}

func withMetrics(registry *metrics.Registry) func(http.Handler) http.Handler {
	return registry.Middleware()
}

func withClientACL(cfg *config.Config, res *upstream.Resolver, logger *slog.Logger) func(http.Handler) http.Handler {
	return withClientACLStage(cfg, res, logger, clientacl.StageAll)
}

// withClientACLStage builds the client ACL middleware for one stage. The serve
// chain splits it into an identity layer (CIDR admission, profile selection)
// and a label layer placed behind the rate limiter; StageAll keeps the
// single-layer behavior for callers that compose their own chain.
func withClientACLStage(cfg *config.Config, res *upstream.Resolver, logger *slog.Logger, stage clientacl.Stage) func(http.Handler) http.Handler {
	if stage != clientacl.StageIdentity {
		warnIfLabelACLEnabled(cfg, logger)
	}
	opts := serveClientACLOptions(cfg)
	opts.Stage = stage
	return clientacl.MiddlewareWithRoundTripper(upstreamResolverFor(res, cfg), logger, opts)
}

// withClientACLIdentity is the identity half of client ACL for the serve chain.
// It differs from withClientACLStage(StageIdentity) only in taking the
// process-scoped pieces from the runtime: the header credential failure limiter,
// so its budget outlives a reload, and the metrics registry that counts
// authentications.
func withClientACLIdentity(cfg *config.Config, res *upstream.Resolver, logger *slog.Logger, runtime *serveRuntime, keepHeaderCredentialAdmission bool) func(http.Handler) http.Handler {
	opts := serveClientACLOptions(cfg)
	opts.Stage = clientacl.StageIdentity
	opts.HeaderCredentials.RejectWhenEmpty = keepHeaderCredentialAdmission
	if runtime != nil {
		opts.HeaderCredentials.Limiter = runtime.credentialLimiter
		opts.HeaderCredentials.Streams = runtime.credentialStreams
		if registry := runtime.metrics; registry != nil {
			opts.HeaderCredentials.OnAuthenticated = registry.ObserveClientCredentialAuthentication
			opts.HeaderCredentials.OnStreamEnded = func(profile, credentialID string, cause credentialstream.Cause) {
				registry.ObserveClientCredentialStreamEnded(profile, credentialID, string(cause))
			}
		}
	}
	return clientacl.MiddlewareWithRoundTripper(upstreamResolverFor(res, cfg), logger, opts)
}

// A version-prefixed rule pattern (e.g. "/v1.45/...") used to only draw a
// startup warning here — see warnIfRulesHaveVersionPrefix, removed. It is now
// a hard config.Validate error (config/validate.go's versionPrefixRuleError),
// and validateAndCompileRules always runs before this chain is ever built
// (startup and every hot reload alike — see warnIfOpaqueBuildkitTunnelDeprecated's
// doc comment for the same guarantee applied to another chain-build-time
// check), so a version-prefixed pattern can no longer reach this point at all.
//
// labelACLWarnOnce gates warnIfLabelACLEnabled to a single emission per
// process. The handler chain is rebuilt on every config hot-reload, so an
// unguarded warning at the chain-build site would repeat on each reload.
var labelACLWarnOnce sync.Once

// warnIfLabelACLEnabled reminds operators that container-label ACLs are only
// trustworthy when sockguard is the exclusive path to the Docker socket: a
// workload that can reach the raw socket can create a container carrying
// arbitrary <label_prefix>* permission labels and self-grant access the
// policy never approved. Sockguard cannot detect other socket consumers, so
// the invariant is stated rather than enforced — once per process, on the
// first chain build (startup or hot-reload) that has the feature enabled.
func warnIfLabelACLEnabled(cfg *config.Config, logger *slog.Logger) {
	warnLabelACLOnce(cfg, logger, &labelACLWarnOnce)
}

// warnLabelACLOnce is the testable core of warnIfLabelACLEnabled: the Once is
// injected so tests can verify both the enable-check and the once-per-process
// gating without racing other tests for the package-level guard.
func warnLabelACLOnce(cfg *config.Config, logger *slog.Logger, once *sync.Once) {
	if !cfg.Clients.ContainerLabels.Enabled {
		return
	}
	once.Do(func() {
		logger.Warn("container-label ACLs are enabled: label grants are only trustworthy if sockguard is the ONLY consumer of the Docker socket. Any workload with raw socket access can self-grant permissions via labels",
			"label_prefix", cfg.Clients.ContainerLabels.LabelPrefix,
		)
	})
}

// withAdminClientACL applies ONLY the client CIDR allowlist to the dedicated
// admin listener. The dedicated admin chain intentionally omits the full
// clientacl middleware — container-label ACLs and per-profile selection are
// Docker-API concepts with no meaning for admin endpoints — but a TCP admin
// listener must still enforce the same clients.allowed_cidrs gate the main
// listener applies (#21). Passing only AllowedCIDRs yields a CIDR-only
// middleware; when no CIDRs are configured clientacl.Middleware compiles to a
// pass-through, so this is a no-op until an operator sets clients.allowed_cidrs.
//
// Because container-label ACLs are never enabled here, the middleware never
// resolves a client by source IP and so never dials the upstream — the socket
// argument is inert (it is not the shared resolver, by design, and is never
// used to reach Docker). It stays on the single-socket constructor deliberately
// so the admin trust boundary carries no dependency on the upstream resolver.
func withAdminClientACL(cfg *config.Config, logger *slog.Logger) func(http.Handler) http.Handler {
	return clientacl.Middleware(cfg.Upstream.Socket, logger, clientacl.Options{
		AllowedCIDRs: cfg.Clients.AllowedCIDRs,
	})
}

// mountOnGate restricts an in-band admin middleware (#149) to fire only on
// the listener named by cfg.Admin.MountOn. Every main listener shares ONE
// handler chain (reload.SwappableHandler), so without this gate an in-band
// admin endpoint mounted anywhere would be reachable from every main
// listener regardless of MountOn — silently widening the admin attack
// surface in proportion to listener count.
//
// The restriction is active exactly when config.validateAdminMountOn
// requires (and therefore guarantees, once Validate has passed) a non-empty,
// listener-matching MountOn: admin rides a main listener (no dedicated
// admin.listen) and there are 2+ effective main listeners. With <=1
// effective listener — every configuration that predates #149 — mw is
// returned unwrapped, preserving today's zero-config "admin rides the sole
// main listener" behavior byte-for-byte, including not requiring inbound
// identity to be present in request context.
func mountOnGate(cfg *config.Config, mw func(http.Handler) http.Handler) func(http.Handler) http.Handler {
	if cfg.Admin.Listen.Configured() {
		return func(next http.Handler) http.Handler { return next }
	}
	if len(cfg.EffectiveListeners()) <= 1 {
		return mw
	}
	mountOn := cfg.Admin.MountOn
	return func(next http.Handler) http.Handler {
		gated := mw(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			identity, ok := inbound.FromContext(r.Context())
			if ok && identity.Name == mountOn {
				gated.ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func withAdminEndpoint(cfg *config.Config, logger *slog.Logger, bodyReadTimeout time.Duration) func(http.Handler) http.Handler {
	return admin.NewValidateInterceptor(admin.Options{
		Path:            cfg.Admin.Path,
		MaxRequestBytes: cfg.Admin.MaxRequestBytes,
		BodyReadTimeout: bodyReadTimeout,
		Validate:        buildAdminValidator(logger),
		Logger:          logger,
	})
}

// withPolicyVersionEndpoint mounts the read-only GET admin.policy_version_path
// handler. The versioner pointer is captured by reference so updates the
// reload coordinator publishes after a successful swap are observable to the
// next caller without re-wrapping the chain.
func withPolicyVersionEndpoint(cfg *config.Config, logger *slog.Logger, versioner *admin.PolicyVersioner) func(http.Handler) http.Handler {
	return admin.NewPolicyVersionInterceptor(admin.PolicyVersionOptions{
		Path:   cfg.Admin.PolicyVersionPath,
		Source: versioner.Snapshot,
		Logger: logger,
	})
}

// verifyPolicyBundleAtStartup verifies the signed policy bundle and, on success,
// returns the authoritative *config.Config parsed from the exact bytes that were
// verified. cfg carries trust pinned by the out-of-band trust config; only the
// signature path is read from the candidate YAML. The signed YAML is read once:
// the same byte slice is both checked and parsed without an environment overlay.
// The supplied context also cancels an in-flight verifier during shutdown.
func verifyPolicyBundleAtStartup(
	parent context.Context,
	cfg *config.Config,
	cfgFile string,
	deps *serveDeps,
	verifier policybundle.Verifier,
	logger *slog.Logger,
) (*policybundle.VerifyResult, *config.Config, error) {
	result, signedCfg, _, err := verifyPolicyBundleBytes(parent, cfg, cfgFile, deps, verifier, logger)
	return result, signedCfg, err
}

// verifyPolicyBundleBytes is verifyPolicyBundleAtStartup that also returns the
// YAML bytes that passed verification.
func verifyPolicyBundleBytes(
	parent context.Context,
	cfg *config.Config,
	cfgFile string,
	deps *serveDeps,
	verifier policybundle.Verifier,
	logger *slog.Logger,
) (*policybundle.VerifyResult, *config.Config, []byte, error) {
	if !cfg.PolicyBundle.Enabled {
		return nil, nil, nil, nil
	}
	if cfgFile == "" {
		return nil, nil, nil, errors.New("policy_bundle.enabled=true but no --config file was supplied; sockguard cannot verify an in-memory default")
	}

	yamlBytes, err := deps.readConfigBytes(cfgFile)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read config YAML for verification: %w", err)
	}
	signedCfg, err := deps.loadConfigBytes(yamlBytes)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse verified config: %w", err)
	}
	pinPolicyBundleTrust(signedCfg, cfg.PolicyBundle)
	if signedCfg.PolicyBundle.SignaturePath == "" {
		return nil, nil, nil, errors.New("policy_bundle.signature_path is required when signed policy is enabled")
	}
	entity, err := deps.loadBundleEntity(signedCfg.PolicyBundle.SignaturePath)
	if err != nil {
		return nil, nil, nil, err
	}

	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, bundleVerifyDeadline(cfg.PolicyBundle))
	defer cancel()
	result, err := verifier.Verify(ctx, yamlBytes, entity)
	if err != nil {
		return nil, nil, nil, err
	}

	logger.Info("policy bundle verified",
		"signature_path", signedCfg.PolicyBundle.SignaturePath,
		"signer", result.Signer,
		"digest", result.DigestHex,
		"elapsed_ms", result.ElapsedMS,
	)
	return &result, signedCfg, yamlBytes, nil
}

func policyBundleTrustConfigPath(cmd *cobra.Command) string {
	flag := cmd.Flag("policy-bundle-trust-config")
	if flag == nil {
		return ""
	}
	return strings.TrimSpace(flag.Value.String())
}

func loadPolicyBundleTrustConfig(deps *serveDeps, path string) (config.PolicyBundleConfig, error) {
	data, err := deps.readConfigBytes(path)
	if err != nil {
		return config.PolicyBundleConfig{}, err
	}
	cfg, err := deps.loadConfigBytes(data)
	if err != nil {
		return config.PolicyBundleConfig{}, err
	}
	if !cfg.PolicyBundle.Enabled {
		return config.PolicyBundleConfig{}, errors.New("policy_bundle.enabled must be true in the out-of-band trust config")
	}
	trust := cfg.PolicyBundle
	trust.SignaturePath = ""
	return trust, nil
}

func samePolicyConfigFile(deps *serveDeps, candidatePath, trustPath string) bool {
	candidateAbs, candidateErr := filepath.Abs(candidatePath)
	trustAbs, trustErr := filepath.Abs(trustPath)
	if candidateErr == nil && trustErr == nil && candidateAbs == trustAbs {
		return true
	}
	if deps.statPath == nil {
		return false
	}
	candidateInfo, candidateErr := deps.statPath(candidatePath)
	trustInfo, trustErr := deps.statPath(trustPath)
	return candidateErr == nil && trustErr == nil && os.SameFile(candidateInfo, trustInfo)
}

func pinPolicyBundleTrust(cfg *config.Config, trust config.PolicyBundleConfig) {
	signaturePath := cfg.PolicyBundle.SignaturePath
	cfg.PolicyBundle = trust
	cfg.PolicyBundle.SignaturePath = signaturePath
}

// bundleVerifyDeadline returns the wall-clock budget for one verification
// attempt. The policybundle.BuildConfig parser is the authoritative source
// for the timeout but this helper avoids a second parse at the call site
// and degrades to the package default if the value is unset.
func bundleVerifyDeadline(pb config.PolicyBundleConfig) time.Duration {
	if pb.VerifyTimeout == "" {
		return policybundle.VerifyTimeout
	}
	d, err := time.ParseDuration(pb.VerifyTimeout)
	if err != nil || d <= 0 {
		return policybundle.VerifyTimeout
	}
	return d
}

// policyConfigHash returns a hex SHA-256 of the JSON encoding of the
// effective config. JSON marshaling of our config structs is deterministic
// because field order is fixed and no map[string]any leaks into the shape;
// that makes the hash a stable fingerprint operators can compare across
// scrapes to confirm two snapshots really represent the same config. An
// encoding failure is non-fatal — we return the empty string so the rest
// of the snapshot still publishes.
func policyConfigHash(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	// The digest is published through the admin version endpoint, so it is
	// taken over the admin projection: with a secret value in the hash, anyone
	// who could read it could check a guess for that value offline.
	raw, err := json.Marshal(config.AdminProjection(cfg))
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// buildAdminValidator returns the parse+validate+compile callback wired into
// the admin /admin/validate endpoint: config.LoadBytes → ApplyCompat →
// validateAndCompileRulesStructural, which runs the rule compile, the three
// insecure-acknowledgment audits and the client-profile compile.
//
// It is the STRUCTURAL variant, not the one `sockguard validate` runs offline,
// so the two do not always reach the same verdict. Every check that does not
// touch the filesystem is shared; the ones that open the cert, key and client
// CA that listen.tls names run only offline. A candidate naming TLS material
// that is missing, unreadable, or not PEM therefore passes here and fails
// there, on purpose: the reason is in the body comment below and in
// config.ValidateStructural.
//
// ApplyCompat uses a discard logger here because compat-expansion log noise
// belongs to the proxy's own startup, not to a candidate-config validation
// request. The returned response still carries CompatActive so callers see
// whether legacy env aliases would have fired.
func buildAdminValidator(parentLogger *slog.Logger) admin.Validator {
	return func(yamlBody []byte) admin.ValidateResponse {
		cfg, err := config.LoadBytes(yamlBody)
		if err != nil {
			return admin.ValidateResponse{OK: false, Errors: []string{"parse: " + err.Error()}}
		}

		compatActive := config.ApplyCompat(cfg, discardLogger)

		// Structural, not full, validation: this candidate arrived over the
		// network. The full validator opens the cert, key, and client CA that
		// listen.tls names and returns the os.PathError verbatim, which would
		// let a caller point a candidate at any absolute path and read back
		// whether it exists, is readable, and parses as PEM. See
		// config.ValidateStructural.
		compiled, compileErr := validateAndCompileRulesStructural(cfg)
		if compileErr != nil {
			return admin.ValidateResponse{
				OK:           false,
				Errors:       splitValidationError(compileErr),
				CompatActive: compatActive,
			}
		}

		return admin.ValidateResponse{
			OK:           true,
			Rules:        len(compiled),
			Profiles:     len(cfg.Clients.Profiles),
			CompatActive: compatActive,
		}
	}
}

// splitValidationError unwraps a *config.ValidationError into its
// per-issue lines so the admin endpoint can return a structured list
// instead of one wrapped string. Non-validation errors (e.g. rule-compile
// failures from filter.CompileRule) fall through as a single-element slice.
func splitValidationError(err error) []string {
	var vErr *config.ValidationError
	if errors.As(err, &vErr) {
		out := make([]string, 0, len(vErr.Errors))
		out = append(out, vErr.Errors...)
		return out
	}
	return []string{err.Error()}
}

// newOTLPExporter converts the validated otlp.* block into exporter options.
func newOTLPExporter(c config.OTLPConfig) (*otlp.Exporter, error) {
	timeout, err := time.ParseDuration(c.Timeout)
	if err != nil {
		return nil, errors.New("invalid otlp.timeout")
	}
	flush, err := time.ParseDuration(c.FlushInterval)
	if err != nil {
		return nil, errors.New("invalid otlp.flush_interval")
	}
	return otlp.New(otlp.Options{
		Endpoint:           c.Endpoint,
		Headers:            c.Headers,
		Timeout:            timeout,
		FlushInterval:      flush,
		QueueSize:          int(c.QueueSize),
		BatchSize:          int(c.BatchSize),
		ServiceName:        c.ServiceName,
		ServiceVersion:     version.Version,
		CAFile:             c.TLS.CAFile,
		InsecureSkipVerify: c.TLS.InsecureSkipVerify,
	})
}

// closeOTLP flushes and stops the exporter, bounded by min(5s, grace). A
// non-positive grace gives the exporter no time to flush, which is what the
// startup-failure path wants.
func (r *serveRuntime) closeOTLP(grace time.Duration) {
	if r == nil || r.otlp == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), min(5*time.Second, max(grace, 0)))
	defer cancel()
	_ = r.otlp.Close(ctx)
}

func withRequestID() func(http.Handler) http.Handler {
	return logging.RequestIDMiddleware()
}

// withDenyBodyVerbosity stamps the resolved response.deny_verbosity once so
// every denial body writer drops reason_code under minimal. It sits just inside
// the credential carrier, ahead of every layer that can deny. A client
// profile's own value takes over when clientacl selects the profile.
func withDenyBodyVerbosity(cfg *config.Config) func(http.Handler) http.Handler {
	omits := func(value string) bool {
		return filter.ParseDenyResponseVerbosity(value) == filter.DenyResponseVerbosityMinimal
	}
	root := omits(cfg.Response.DenyVerbosity)
	profiles := make(map[string]bool)
	for _, profile := range cfg.Clients.Profiles {
		if omit := omits(denyVerbosityFor(cfg, profile)); omit != root {
			profiles[profile.Name] = omit
		}
	}
	return logging.MinimalDenyBodiesMiddleware(root, profiles)
}

// denyVerbosityFor is the deny verbosity for requests a client profile serves:
// its own value, or the root's when it sets none.
func denyVerbosityFor(cfg *config.Config, profile config.ClientProfileConfig) string {
	return cmp.Or(profile.Response.DenyVerbosity, cfg.Response.DenyVerbosity)
}

func withTraceContext() func(http.Handler) http.Handler {
	return logging.TraceContextMiddleware()
}

func withAccessLog(logger *slog.Logger) func(http.Handler) http.Handler {
	return logging.AccessLogMiddleware(logger)
}

func withAuditLog(auditLogger *logging.AuditLogger, cfg *config.Config) func(http.Handler) http.Handler {
	return logging.AuditLogMiddleware(auditLogger, logging.AuditOptions{
		Listener:          auditListener(cfg),
		OwnershipOwner:    cfg.Ownership.Owner,
		OwnershipLabelKey: cfg.Ownership.LabelKey,
		ProfileOwnership:  auditOwnershipFor(cfg),
	})
}

func auditListener(cfg *config.Config) string {
	if cfg != nil && cfg.Listen.Socket != "" {
		return "unix"
	}
	return "tcp"
}

func serveResponseFilterOptions(cfg *config.Config) responsefilter.Options {
	return responseFilterOptions(cfg, cfg.Response.RedactionSettings())
}

func responseFilterOptions(cfg *config.Config, redaction config.RedactionSettings) responsefilter.Options {
	return responsefilter.Options{
		RedactContainerEnv:         redaction.ContainerEnv,
		RedactMountPaths:           redaction.MountPaths,
		RedactNetworkTopology:      redaction.NetworkTopology,
		RedactSensitiveData:        redaction.SensitiveData,
		RedactHostTopology:         redaction.HostTopology,
		AllowAttestationStatements: cfg.Response.AllowAttestationStatements,
	}
}

// serveResponseFilter builds the response filter with each client profile's
// effective redaction (root merged with the profile's overrides) precomputed,
// resolved per request through the same clientacl profile selection the
// visibility layer uses. Profiles without overrides are skipped: they equal
// root, which is also what an unmatched request gets.
func serveResponseFilter(cfg *config.Config) *responsefilter.Filter {
	root := cfg.Response.RedactionSettings()
	profiles := make(map[string]responsefilter.Options)
	for _, profile := range cfg.Clients.Profiles {
		if effective := profile.Response.ApplyRedaction(root); effective != root {
			profiles[profile.Name] = responseFilterOptions(cfg, effective)
		}
	}
	return responsefilter.NewWithProfiles(serveResponseFilterOptions(cfg), profiles, clientacl.RequestProfile)
}

func serveFilterOptions(cfg *config.Config, res *upstream.Resolver, clientProfiles map[string]filter.Policy) filter.Options {
	return filter.Options{
		PolicyConfig:          servePolicyConfig(cfg, res),
		AllowReadExfiltration: cfg.InsecureAllowReadExfiltration,
		Profiles:              clientProfiles,
		ResolveProfile:        clientacl.RequestProfile,
		Mutation:              cfg.Mutations.ToFilterOptions(),
	}
}

func servePolicyConfig(cfg *config.Config, res *upstream.Resolver) filter.PolicyConfig {
	policy := compileRequestBodyPolicy(cfg, cfg.RequestBody)
	policy.DenyResponseVerbosity = filter.ParseDenyResponseVerbosity(cfg.Response.DenyVerbosity)
	return attachRuntimeInspectors(upstreamResolverFor(res, cfg), policy)
}

// withResourceLimitGuard returns the #152 post-ownership resource-limit guard
// layer (internal/filter/resource_limit_guard.go). It reuses the same
// PolicyConfig/profile map/ResolveProfile wiring servePolicyConfig and
// clientProfiles already provide to withFilter, plus two runtime inspectors
// (container/service state GETs) issued through the shared upstream resolver.
func withResourceLimitGuard(cfg *config.Config, res *upstream.Resolver, logger *slog.Logger, clientProfiles map[string]filter.Policy, podman bool) func(http.Handler) http.Handler {
	warnIfResourceLimitRequireWithoutAllowResourceUpdates(cfg, logger)
	rt := upstreamResolverFor(res, cfg)
	return filter.ResourceLimitGuardWithOptions(logger, filter.ResourceLimitGuardOptions{
		PodmanUpstream:           podman,
		PolicyConfig:             servePolicyConfig(cfg, res),
		Profiles:                 clientProfiles,
		ResolveProfile:           clientacl.RequestProfile,
		InspectContainer:         filter.NewDockerContainerUpdateInspectorWithRoundTripper(rt),
		InspectLibpodCgroupConf:  filter.NewLibpodCgroupConfInspectorWithRoundTripper(rt),
		InspectService:           filter.NewDockerServiceInspectorWithRoundTripper(rt),
		CheckStoredServiceMounts: true,
		InspectNetwork:           filter.NewDockerNetworkInspectorWithRoundTripper(rt),
	})
}

// resourceLimitRequireWarnOnce gates warnIfResourceLimitRequireWithoutAllowResourceUpdates
// to a single emission per process, like labelACLWarnOnce — the handler chain
// is rebuilt on every config hot-reload, so an unguarded warning at the
// chain-build site would repeat on each reload.
var resourceLimitRequireWarnOnce sync.Once

// warnIfResourceLimitRequireWithoutAllowResourceUpdates surfaces the likely-
// confusion case from ContainerUpdateRequestBodyConfig's doc comment: a
// require_* resource-limit flag enabled while allow_resource_updates is
// false is not a config error (the existing blanket deny already provides
// the guarantee those flags would otherwise add), but an operator who set
// require_memory_limit: true expecting it to do something almost certainly
// also meant to set allow_resource_updates: true.
func warnIfResourceLimitRequireWithoutAllowResourceUpdates(cfg *config.Config, logger *slog.Logger) {
	warnResourceLimitRequireOnce(cfg, logger, &resourceLimitRequireWarnOnce)
}

// warnResourceLimitRequireOnce is the testable core of
// warnIfResourceLimitRequireWithoutAllowResourceUpdates: the Once is injected
// so tests can verify both the enable-check and the once-per-process gating
// without racing other tests for the package-level guard.
func warnResourceLimitRequireOnce(cfg *config.Config, logger *slog.Logger, once *sync.Once) {
	misconfigured := resourceLimitRequireWithoutGate(cfg.RequestBody.ContainerUpdate)
	for _, profile := range cfg.Clients.Profiles {
		if resourceLimitRequireWithoutGate(profile.RequestBody.ContainerUpdate) {
			misconfigured = true
			break
		}
	}
	if !misconfigured {
		return
	}
	once.Do(func() {
		logger.Warn("request_body.container_update has resource requirements or ceilings while allow_resource_updates is false in the default policy or a client profile. Resource updates are already denied there.")
	})
}

func resourceLimitRequireWithoutGate(cu config.ContainerUpdateRequestBodyConfig) bool {
	if cu.AllowResourceUpdates {
		return false
	}
	return cu.RequireMemoryLimit || cu.RequireMemorySwapLimit || cu.RequireCPULimit || cu.RequireCPULimitHard || cu.RequirePidsLimit ||
		cu.MaxMemoryBytes > 0 || cu.MaxMemorySwapBytes > 0 || cu.MaxNanoCPUs > 0 || cu.MaxPids > 0
}

func serveClientACLOptions(cfg *config.Config) clientacl.Options {
	return clientacl.Options{
		AllowedCIDRs: cfg.Clients.AllowedCIDRs,
		ContainerLabels: clientacl.ContainerLabelOptions{
			Enabled:     cfg.Clients.ContainerLabels.Enabled,
			LabelPrefix: cfg.Clients.ContainerLabels.LabelPrefix,
		},
		Profiles: clientacl.ProfileOptions{
			DefaultProfile: cfg.Clients.DefaultProfile,
			SourceIPs:      clientSourceIPProfiles(cfg.Clients.SourceIPProfiles),
			ClientCertificates: clientCertificateProfiles(
				cfg.Clients.ClientCertificateProfiles,
			),
			UnixPeers: clientUnixPeerProfiles(cfg.Clients.UnixPeerProfiles),
		},
		ProfileModes:      clientProfileModes(cfg.Clients.Profiles),
		HeaderCredentials: clientHeaderCredentialOptions(cfg),
	}
}

// clientProfileModes flattens cfg.Clients.Profiles into the
// (profileName -> rolloutMode) map clientacl uses to stamp meta.RolloutMode
// when a profile is selected. Modes that fail to parse fall back to enforce;
// the config validator already rejects unknown values at startup, so the
// fallback is a defense-in-depth no-op under normal operation.
func clientProfileModes(profiles []config.ClientProfileConfig) map[string]string {
	if len(profiles) == 0 {
		return nil
	}
	modes := make(map[string]string, len(profiles))
	for _, p := range profiles {
		mode, _ := config.ParseRolloutMode(p.Mode)
		modes[p.Name] = mode.String()
	}
	return modes
}

func clientSourceIPProfiles(values []config.ClientSourceIPProfileAssignmentConfig) []clientacl.SourceIPProfileAssignment {
	assignments := make([]clientacl.SourceIPProfileAssignment, 0, len(values))
	for _, value := range values {
		assignments = append(assignments, clientacl.SourceIPProfileAssignment{
			Profile: value.Profile,
			CIDRs:   value.CIDRs,
		})
	}
	return assignments
}

func clientCertificateProfiles(values []config.ClientCertificateProfileAssignmentConfig) []clientacl.ClientCertificateProfileAssignment {
	assignments := make([]clientacl.ClientCertificateProfileAssignment, 0, len(values))
	for _, value := range values {
		assignments = append(assignments, clientacl.ClientCertificateProfileAssignment{
			Profile:             value.Profile,
			CommonNames:         value.CommonNames,
			DNSNames:            value.DNSNames,
			IPAddresses:         value.IPAddresses,
			URISANs:             value.URISANs,
			SPIFFEIDs:           value.SPIFFEIDs,
			PublicKeySHA256Pins: value.PublicKeySHA256Pins,
		})
	}
	return assignments
}

func clientUnixPeerProfiles(values []config.ClientUnixPeerProfileAssignmentConfig) []clientacl.UnixPeerProfileAssignment {
	assignments := make([]clientacl.UnixPeerProfileAssignment, 0, len(values))
	for _, value := range values {
		assignments = append(assignments, clientacl.UnixPeerProfileAssignment{
			Profile: value.Profile,
			UIDs:    value.UIDs,
			GIDs:    value.GIDs,
			PIDs:    value.PIDs,
		})
	}
	return assignments
}

func clientVisibilityProfiles(values []config.ClientProfileConfig) map[string]visibility.Policy {
	profiles := make(map[string]visibility.Policy, len(values))
	for _, value := range values {
		profiles[value.Name] = visibility.Policy{
			VisibleResourceLabels: value.Response.VisibleResourceLabels,
			NamePatterns:          value.Response.NamePatterns,
			ImagePatterns:         value.Response.ImagePatterns,
			Networks:              value.Response.VisibleNetworks,
		}
	}
	return profiles
}

// buildAdminHandlerChain composes the http.Handler used by the dedicated
// admin listener (admin.listen configured). It mounts the validate and
// policy-version interceptors over a 404 terminator and wraps the result in
// the observability layers (request-id, trace context, optional audit log,
// optional access log) so the admin surface still emits the same kind of
// telemetry as the main listener.
//
// Note: rate-limit, client ACL, ownership, visibility, hijack, and the
// Docker-API filter are intentionally NOT applied — the admin listener is a
// distinct trust boundary whose access control is the bind target plus
// admin.listen.tls, not the per-profile policy that gates Docker-API
// traffic on the main listener.
func buildAdminHandlerChain(cfg *config.Config, logger *slog.Logger, auditLogger *logging.AuditLogger, versioner *admin.PolicyVersioner, exporter *otlp.Exporter, adminOpts ...adminChainOption) http.Handler {
	var extras adminChainExtras
	for _, opt := range adminOpts {
		opt(&extras)
	}
	terminal := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Any request on the dedicated admin listener that did not match an
		// admin path lands here. We surface it as a 404 with the same
		// SetDeniedWithCode call used elsewhere so the access/audit logs
		// carry a consistent reason_code.
		logging.SetDeniedWithCode(w, r, "admin_unknown_path", "unknown admin path", nil)
		_ = httpjson.Write(w, http.StatusNotFound, httpjson.ErrorResponse{Message: "not found", ReasonCode: logging.ReasonCodeForRequest(w, r)})
	})

	var h http.Handler = terminal
	h = withPolicyDiffEndpoint(cfg, logger, versioner, 0)(h)
	h = withAdminEndpoint(cfg, logger, 0)(h)
	if extras.approvals != nil {
		// Only the dedicated admin chain mounts these routes. The registry is
		// process-scoped, so a rebuilt chain keeps the same asks.
		version := extras.policyVersion
		if version == 0 && versioner != nil {
			if snap := versioner.Snapshot(); snap != nil {
				version = snap.Version
			}
		}
		h = admin.NewApprovalsInterceptor(admin.ApprovalsOptions{
			Registry: extras.approvals,
			Audit:    extras.approvalAudit,
			Suggest:  approvalRuleSuggester(cfg, version),
			Logger:   logger,
		})(h)
	}
	if versioner != nil {
		h = withPolicyVersionEndpoint(cfg, logger, versioner)(h)
	}
	// CIDR backstop (#21): a dedicated TCP admin listener must still honor the
	// listen-wide client CIDR allowlist the main listener enforces, otherwise
	// relocating admin to its own port silently drops the IP gate the struct
	// docs promise admin "inherits". Wrapped inside the audit/request-id/access
	// layers so a denial is still logged with full metadata, but outside the
	// admin endpoints so a disallowed IP never reaches the YAML validator.
	// Unix-socket admin listeners are owner-only and carry no meaningful client
	// IP, so the guard is TCP-only.
	if cfg.Admin.Listen.Address != "" {
		h = withAdminClientACL(cfg, logger)(h)
	}
	if cfg.Log.Audit.Enabled && auditLogger != nil {
		h = withAuditLog(auditLogger, cfg)(h)
	}
	// The OTLP layer sits inside request-ID/trace context (it reads their IDs)
	// and outside the CIDR guard, so a denied admin request is exported with
	// its final decision. The exporter is the process-scoped one the main
	// chain uses; nil when otlp.enabled is false.
	h = otlp.AdminMiddleware(exporter, adminRouteClassifier(cfg))(h)
	h = withRequestID()(h)
	h = withDenyBodyVerbosity(cfg)(h)
	if exporter != nil {
		h = logging.TraceContextMiddlewareWithRootSampler(otlp.RootSampler(cfg.OTLP.SampleRatio))(h)
	} else {
		h = withTraceContext()(h)
	}
	if cfg.Log.AccessLog {
		h = withAccessLog(logger)(h)
	}
	// Outermost: strip the client credential header before the access log or
	// any other layer on the admin chain can see it.
	h = headercredential.Middleware()(h)
	return h
}

// adminRouteClassifier maps a request on the admin listener to the configured
// admin path it addresses, or "unknown". Matching mirrors the interceptors
// (path.Clean on both sides), and the returned value is always operator
// configuration, never client input, so span names stay low-cardinality.
func adminRouteClassifier(cfg *config.Config) func(*http.Request) string {
	routes := make([]string, 0, 3)
	for _, p := range []string{cfg.Admin.Path, cfg.Admin.PolicyVersionPath, cfg.Admin.PolicyDiffPath} {
		if p != "" {
			routes = append(routes, path.Clean(p))
		}
	}
	approvalsOn := cfg.Approvals.Enabled
	if approvalsOn {
		routes = append(routes, config.ApprovalsAdminRoot)
	}
	return func(r *http.Request) string {
		cleaned := path.Clean(r.URL.Path)
		// The approval id route is one label, so span names and metrics stay
		// low-cardinality however many asks exist.
		if approvalsOn && strings.HasPrefix(cleaned, config.ApprovalsAdminRoot+"/") {
			return config.ApprovalsAdminRoot + "/{id}"
		}
		for _, route := range routes {
			if cleaned == route {
				return route
			}
		}
		return "unknown"
	}
}

// newAdminHTTPServer returns the http.Server for the dedicated admin
// listener. Unlike the main server it sets explicit Read/Write timeouts:
// admin endpoints never stream and never hijack, so a runaway client cannot
// be allowed to hold a goroutine open forever. The timeout has to be generous
// enough that the validator (which compiles regex/glob inputs and parses TLS
// material) still finishes on a contented box — 30s is comfortably above
// observed validation latencies.
func newAdminHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ConnContext:       clientacl.ConnContext,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
}

// warnIfAdminListenerWideOpen emits a startup warning when the dedicated admin
// listener is a non-loopback plaintext (non-mTLS) TCP listener with no client
// CIDR allowlist. In that configuration the admin endpoints — which accept YAML
// for parsing and expose policy metadata — are reachable by any host that can
// route to the port, with neither authentication nor an IP backstop (#21). The
// CIDR guard in buildAdminHandlerChain closes the gap when clients.allowed_cidrs
// is set. Config validation now rejects this shape outright unless
// admin.listen.insecure_allow_wide_open acknowledges it, so by the time this
// warning fires the operator has explicitly opted in — it keeps the exposure
// visible in the logs rather than gating startup.
func warnIfAdminListenerWideOpen(cfg *config.Config, logger *slog.Logger) {
	listen := cfg.Admin.Listen
	if listen.Address == "" || listen.TLS.Complete() {
		return
	}
	if config.IsLoopbackTCPAddress(listen.Address) {
		return
	}
	if len(cfg.Clients.AllowedCIDRs) > 0 {
		return
	}
	logger.Warn("admin listener is non-loopback plaintext TCP with no client CIDR allowlist: admin endpoints are reachable without authentication from any source IP. Configure admin.listen.tls (mutual TLS) or clients.allowed_cidrs",
		"address", listen.Address,
	)
}

// adminListenerAddr returns a human-readable address for the dedicated admin
// listener so logging can show operators where the admin endpoints are
// bound. Mirrors listenerAddr.
func adminListenerAddr(cfg *config.Config) string {
	if cfg.Admin.Listen.Socket != "" {
		return "unix://" + cfg.Admin.Listen.Socket
	}
	return "tcp://" + cfg.Admin.Listen.Address
}

func newHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:     handler,
		ConnContext: clientacl.ConnContext,
		// Docker attach/logs/events can hold request/response bodies open for long periods.
		// A non-zero ReadTimeout breaks those streaming APIs, so we intentionally leave it disabled.
		// WriteTimeout stays disabled for the same reason: long-lived streamed responses and hijacked
		// upgrade sessions must not be cut off by a generic response-write deadline.
		// ReadHeaderTimeout still bounds header parsing time, which partially mitigates slowloris
		// attacks on TCP listeners without affecting long-lived upgraded/streaming requests.
		// IdleTimeout reaps keep-alive connections that go quiescent after a response completes;
		// it does not terminate active response bodies or hijacked upgrade streams.
		// MaxHeaderBytes is pinned to 1 MiB explicitly so the stdlib default does not become
		// a silent, unreviewed part of Sockguard's network hardening posture.
		ReadTimeout:       0,
		WriteTimeout:      0,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
}

// applyFlagOverrides applies CLI flags that were explicitly set.
func applyFlagOverrides(cmd *cobra.Command, cfg *config.Config) error {
	return applyStringFlagOverrides(cmd, []stringFlagOverride{
		{
			name: "listen-socket",
			set: func(v string) {
				cfg.Listen.Socket = v
			},
		},
		{
			name: "upstream-socket",
			set: func(v string) {
				cfg.Upstream.Socket = v
			},
		},
		{
			name: "log-level",
			set: func(v string) {
				cfg.Log.Level = v
			},
		},
		{
			name: "log-format",
			set: func(v string) {
				cfg.Log.Format = v
			},
		},
		{
			name: "deny-verbosity",
			set: func(v string) {
				cfg.Response.DenyVerbosity = v
			},
		},
	})
}

type stringFlagOverride struct {
	name string
	set  func(string)
}

func applyStringFlagOverrides(cmd *cobra.Command, overrides []stringFlagOverride) error {
	for _, override := range overrides {
		if err := applyStringFlagOverride(cmd, override.name, override.set); err != nil {
			return err
		}
	}
	return nil
}

func applyStringFlagOverride(cmd *cobra.Command, name string, set func(string)) error {
	if !cmd.Flags().Changed(name) {
		return nil
	}

	v, err := cmd.Flags().GetString(name)
	if err != nil {
		return fmt.Errorf("get %s flag: %w", name, err)
	}
	set(v)
	return nil
}

// createListener creates a Unix socket or TCP listener based on config.
func socketCreateUmask(mode os.FileMode) int {
	return int(0o777 &^ mode.Perm())
}

func isAddrInUse(err error) bool {
	if errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr) && errors.Is(opErr.Err, syscall.EADDRINUSE)
}

// pathInterceptor short-circuits GET requests matching path to target,
// passing all other requests to next.
//
// Used for health and metrics endpoints, which both sit ahead of Docker-API
// filtering in the middleware chain and share identical dispatch logic.
func pathInterceptor(path string, target, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == path {
			target.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// onlyForGETPaths applies mw to GET requests whose path is in paths and passes
// every other request straight through, matching how pathInterceptor selects
// the local endpoints it answers.
func onlyForGETPaths(paths []string, mw func(http.Handler) http.Handler) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		guarded := mw(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && slices.Contains(paths, r.URL.Path) {
				guarded.ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// listenerAddr returns a human-readable address for logging.
func listenerAddr(cfg *config.Config) string {
	if cfg.Listen.Socket != "" {
		return "unix://" + cfg.Listen.Socket
	}
	return "tcp://" + cfg.Listen.Address
}
