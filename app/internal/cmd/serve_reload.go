package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/admin"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/policybundle"
	"github.com/codeswhat/sockguard/v3/app/internal/reload"
)

// discardLogger is a package-level slog.Logger that writes to io.Discard.
// Used in hot-reload paths (e.g. ApplyCompat) where compat-expansion noise
// must be suppressed without allocating a new handler per reload call.
var discardLogger = slog.New(slog.NewTextHandler(io.Discard, nil))

// reloadCoordinator owns the hot-reload state for a running sockguard
// process: the current chain teardown, the active config snapshot, and
// the swappable handler the http.Server routes through. It serializes
// reloads with a mutex — at most one OnReload is in flight at any time —
// and updates the metrics registry with the outcome.
type reloadCoordinator struct {
	mu sync.Mutex

	// chainTeardown halts goroutines belonging to the CURRENT chain
	// (rate-limit sampler, per-profile Limiter eviction). The reload
	// path replaces it with the new chain's teardown and invokes the
	// old one. The shutdown path invokes whatever is current.
	chainTeardown func()
	activeCfg     *config.Config
	// Retain credential admission for the life of this process once an
	// accepted configuration has enabled it.
	headerCredentialsPreviouslyEnabled bool

	// limiterStateActive tracks whether the CURRENT chain owns counters a
	// swap would throw away: a token bucket (limits.rate), a per-profile
	// inflight tracker (limits.concurrency), or the global inflight
	// tracker (clients.global_concurrency). It is deliberately narrower
	// than "the rate-limit middleware is installed" — a profile carrying
	// only limits.priority installs the middleware but compiles no bucket
	// and no tracker, so a reload discards nothing and must stay quiet.
	// reload() checks this flag to decide whether the discard actually
	// threw anything away, so it can tell the operator instead of
	// resetting silently.
	limiterStateActive bool

	// rootCtx is the cobra command context; bundle re-verification on
	// reload must derive its timeout from this so SIGTERM cancels an
	// in-flight verifier rather than blocking on the per-bundle deadline.
	// Nil is tolerated for test fixtures that don't exercise verifyBundle.
	rootCtx context.Context

	// Bindings that live for the whole process lifetime. None of these
	// change across reloads — the immutable-field gate rejects any
	// reload whose YAML would mutate these inputs.
	swappable *reload.SwappableHandler
	// adminSwappable fronts the dedicated admin listener's chain. Nil when no
	// dedicated admin listener is bound. Guarded by mu; set once by
	// setAdminSwappable before reload watching starts.
	adminSwappable *reload.SwappableHandler
	cfgFile        string
	logger         *slog.Logger
	auditLogger    *logging.AuditLogger
	deps           *serveDeps
	runtime        *serveRuntime
	// versioner is shared with the admin policy-version handler. Updating it
	// after a successful swap is what makes the new generation visible to
	// GET /admin/policy/version and to sockguard_policy_version. Nil-safe so
	// tests can construct a coordinator without one.
	versioner *admin.PolicyVersioner
	// bundleVerifier is the reload-immutable signed-bundle verifier. Nil
	// means policy_bundle.enabled=false; the reload path skips verification
	// in that case. When non-nil and policy_bundle.enabled=true, every
	// reload must clear the verifier before any other work — otherwise the
	// trust gate would be bypassable by anyone with write access to the
	// YAML file.
	bundleVerifier policybundle.Verifier
	bundleTrust    config.PolicyBundleConfig
	// applyFlagOverrides re-applies the process's explicitly-set CLI flags
	// to a freshly-loaded reload candidate, closing over the already-parsed
	// *cobra.Command. Documented precedence is flags > env > file > defaults
	// (docs/content/docs/configuration.mdx), and there is no viper.BindPFlag
	// anywhere: the override exists ONLY as the one-time struct mutation
	// startup performs. Without re-applying it, every reload silently drops
	// the operator's flags. Never nil after newReloadCoordinator — it
	// defaults to a no-op for fixtures that pass no command.
	applyFlagOverrides func(*config.Config) error
}

// reloadCoordinatorParams bundles the inputs newReloadCoordinator needs.
// The set is large because the coordinator pulls together every piece of
// reload-time state — the running config, the swappable handler, every
// per-process singleton — and grouping them here keeps call sites compact.
type reloadCoordinatorParams struct {
	RootCtx                   context.Context
	Cfg                       *config.Config
	CfgFile                   string
	Swappable                 *reload.SwappableHandler
	InitialTeardown           func()
	InitialLimiterStateActive bool
	Logger                    *slog.Logger
	AuditLogger               *logging.AuditLogger
	Deps                      *serveDeps
	Runtime                   *serveRuntime
	Versioner                 *admin.PolicyVersioner
	BundleVerifier            policybundle.Verifier
	// ApplyFlagOverrides must be the same override function startup applied
	// (see runServeWithDeps). Leaving it nil is only correct for fixtures
	// that model a process started with no CLI flags at all.
	ApplyFlagOverrides func(*config.Config) error
}

// newReloadCoordinator returns a coordinator wired up with the initial
// chain teardown and current config snapshot. The caller must arrange for
// stop to be invoked once at process shutdown.
func newReloadCoordinator(p reloadCoordinatorParams) *reloadCoordinator {
	if p.InitialTeardown == nil {
		p.InitialTeardown = func() {}
	}
	if p.ApplyFlagOverrides == nil {
		p.ApplyFlagOverrides = func(*config.Config) error { return nil }
	}
	coordinator := &reloadCoordinator{
		chainTeardown:      p.InitialTeardown,
		activeCfg:          p.Cfg,
		limiterStateActive: p.InitialLimiterStateActive,
		rootCtx:            p.RootCtx,
		swappable:          p.Swappable,
		cfgFile:            p.CfgFile,
		logger:             p.Logger,
		auditLogger:        p.AuditLogger,
		deps:               p.Deps,
		runtime:            p.Runtime,
		versioner:          p.Versioner,
		bundleVerifier:     p.BundleVerifier,
		applyFlagOverrides: p.ApplyFlagOverrides,
	}
	if p.BundleVerifier != nil && p.Cfg != nil {
		coordinator.bundleTrust = p.Cfg.PolicyBundle
		coordinator.bundleTrust.SignaturePath = ""
	}
	return coordinator
}

// setAdminSwappable registers the dedicated admin listener's swappable handler
// so successful reloads republish the admin chain (clients.allowed_cidrs is
// reloadable and the admin chain compiles it).
func (c *reloadCoordinator) setAdminSwappable(h *reload.SwappableHandler) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.adminSwappable = h
}

// stop halts the current chain's goroutines. Idempotent so it is safe
// to call from a defer at shutdown.
func (c *reloadCoordinator) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.chainTeardown == nil {
		return
	}
	c.chainTeardown()
	c.chainTeardown = nil
}

// reload runs one full reload pass: load → ApplyCompat → validate →
// immutable-diff → swap. Outcomes are surfaced via the metrics registry
// and the slog logger; the running config is never replaced on failure.
//
// Called from the reload.Reloader goroutine. The mutex serializes against
// shutdown and against future reload triggers that race during a long
// validation.
func (c *reloadCoordinator) reload() {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.chainTeardown == nil {
		// stop() already ran — process is shutting down; ignore.
		return
	}

	// Bundle verification runs FIRST so an unsigned or tampered YAML can
	// never reach the config parser. The verifier was bound at startup
	// from reload-immutable trust material; an enabled gate at startup is
	// an enabled gate forever.
	bundleResult, verifiedBytes, err := c.verifyBundle()
	if err != nil {
		c.logger.Warn("config reload rejected: signature verification failed",
			"result", "reject_signature",
			"path", c.cfgFile,
			"signature_path", c.activeCfg.PolicyBundle.SignaturePath,
			"error", err.Error(),
		)
		c.runtime.metrics.ObserveConfigReload("reject_signature")
		return
	}
	// When a bundle is enabled, parse the EXACT bytes that were just verified
	// (no env overlay) so the applied config matches the signature and cannot be
	// diverted by a concurrent file swap (#8) or SOCKGUARD_* env vars (#16).
	// Without a bundle, fall back to the normal file+env load.
	var newCfg *config.Config
	warnBytes := verifiedBytes
	if verifiedBytes != nil {
		newCfg, err = c.deps.loadConfigBytes(verifiedBytes)
	} else {
		if c.deps.loadConfigRequired != nil {
			// One read, parsed as read: a vanished file is an error here, never
			// the default policy.
			newCfg, warnBytes, err = c.deps.loadConfigRequired(c.cfgFile)
		} else {
			newCfg, warnBytes, err = loadConfigAndData(c.deps, c.cfgFile)
		}
		// The loader treats a missing file as "use defaults", which is right
		// for an optional startup file but would silently swap in the default
		// policy here when a non-atomic replace has the file briefly absent.
		// Nil bytes with a nil error means the loader saw no file.
		if err == nil && warnBytes == nil && c.deps.loadConfigRequired == nil {
			if c.deps.loadConfigData != nil {
				// The byte loader returns bytes for every file it reads, so
				// nil means it saw none and the candidate is the defaults.
				err = fmt.Errorf("reload requires a configuration file: %s", c.cfgFile)
			} else if _, statErr := os.Stat(c.cfgFile); statErr != nil {
				err = statErr
			}
		}
	}
	if err != nil {
		c.logger.Warn("config reload rejected: load failed",
			"result", "reject_load",
			"path", c.cfgFile,
			"error", err.Error(),
		)
		c.runtime.metrics.ObserveConfigReload("reject_load")
		return
	}
	warnUnknownConfigKeys(c.logger, c.cfgFile, warnBytes)
	if c.bundleVerifier != nil {
		pinPolicyBundleTrust(newCfg, c.bundleTrust)
	}

	// Re-apply the CLI flag overrides to the candidate, mirroring startup:
	// runServeWithDeps calls applyFlagOverrides right after loadConfig on the
	// unsigned path, and AGAIN on signedCfg right after bundle verification.
	// Position is load → pin trust → flags → compat-env gate → immutable diff
	// → ApplyCompat → validateRules, which is startup's order exactly.
	//
	// It must land before ImmutableDiff. c.activeCfg is the startup config
	// WITH the overrides applied, so comparing it against a candidate without
	// them reports a phantom change on every reload for listen, upstream.socket
	// and log — the operator is told "restart required to apply" for a config
	// that never changed, for the entire process lifetime. It must also land
	// before validateRules and the chain rebuild, or a mutable override like
	// --deny-verbosity minimal is silently dropped on the first reload and the
	// YAML's value quietly widens deny-response detail.
	//
	// Signed bundles: yes, this runs on the signed path too, and it does not
	// weaken the "parse the EXACT verified bytes" guarantee above. That
	// guarantee defends against two RUNTIME-mutable channels — a file swapped
	// between verify and load (#8), and SOCKGUARD_* env vars re-read by the
	// loader on every reload (#16). CLI flags are neither: they are fixed in
	// os.Args at exec, parsed once by cobra before RunE, and immutable for the
	// process lifetime, so re-applying them at reload N replays byte-identical
	// values to the ones startup applied at serve.go's applyFlagOverrides(cmd,
	// signedCfg). Startup is the precedent and a reload must not be more
	// permissive than startup: replaying the same frozen set is by construction
	// not more permissive, whereas SKIPPING it makes the signed deployment's
	// effective config depend on how many times the file has been touched.
	// Layering out-of-band operator input over signed bytes is already the
	// design here — pinPolicyBundleTrust directly above overwrites the signed
	// config's trust block with material from --policy-bundle-trust-config,
	// another CLI-supplied input. The bundle authenticates the policy content,
	// not the absence of operator flags.
	if err := c.applyFlagOverrides(newCfg); err != nil {
		// Only reachable if a flag is redeclared as a non-string type, which
		// startup would already have failed on. Labeled reject_load rather
		// than a new metric value: this is a failure to construct the
		// candidate config, which is what reject_load already means.
		c.logger.Warn("config reload rejected: applying CLI flag overrides failed",
			"result", "reject_load",
			"path", c.cfgFile,
			"error", err.Error(),
		)
		c.runtime.metrics.ObserveConfigReload("reject_load")
		return
	}

	// Deliberately a second c.bundleVerifier block rather than folded into the
	// one above: startup runs this gate AFTER applying flags to signedCfg, and
	// merging the two would silently reorder it. The check reads only the
	// process environment, so the order is not load-bearing today — keeping it
	// aligned with startup is what makes that verifiable at a glance.
	if c.bundleVerifier != nil {
		if vars := config.CompatEnvironmentVariables(); len(vars) > 0 {
			c.logger.Warn("config reload rejected: signed policy cannot use compatibility environment variables",
				"result", "reject_compat",
				"path", c.cfgFile,
				"variables", strings.Join(vars, ","),
			)
			c.runtime.metrics.ObserveConfigReload("reject_compat")
			return
		}
	}

	if changed := reload.ImmutableDiff(c.activeCfg, newCfg); len(changed) > 0 {
		// Stamp result= and changed_fields= as discrete keys so a SIEM grep
		// on result=reject_immutable lines up with the metric label exactly.
		// Pre-v0.8.1 this rejection emitted the metric but the operator-visible
		// log lacked the result key, making the rejection easy to miss in the
		// NAS soak where an admin.path edit looked applied to the operator.
		c.logger.Warn("config reload rejected: immutable fields changed; restart required to apply",
			"result", "reject_immutable",
			"path", c.cfgFile,
			"changed_fields", strings.Join(changed, ","),
		)
		c.runtime.metrics.ObserveConfigReload("reject_immutable")
		return
	}

	// ApplyCompat expands Tecnativa env aliases on the new cfg. Use a
	// discard logger here so reload-time compat noise doesn't drown out
	// the operator's real reload signal; the compat-active state is
	// reflected in the candidate's rules, which validation will judge.
	compatActive := config.ApplyCompat(newCfg, discardLogger)

	newRules, err := c.deps.validateRules(newCfg)
	if err != nil {
		c.logger.Warn("config reload rejected: validation failed",
			"result", "reject_validation",
			"path", c.cfgFile,
			"error", err.Error(),
		)
		c.runtime.metrics.ObserveConfigReload("reject_validation")
		return
	}

	// A reload that switches allow_host_cgroupns_on_cgroup_v1 on has no probe
	// result yet: setWanted closes the gate, and the probe runs before the new
	// chain goes live so the option works from the first request after the swap.
	if c.runtime.cgroupV1.setWanted(cgroupV1OptInConfigured(newCfg)) {
		c.logger.Info("config reload enabled allow_host_cgroupns_on_cgroup_v1; probing upstream cgroup version",
			"path", c.cfgFile,
		)
		if c.runtime.cgroupV1.refresh(c.rootCtx) {
			// The probe errored; have the run loop retry on its backoff.
			c.runtime.cgroupV1.kick()
		}
	}

	// Reserve the approval epoch before the build and activate it after the
	// swap: the new chain asks under the new epoch, and activating it cancels
	// every ask and approval the old chain made.
	approvalEpoch := approvalReloadEpoch(c.runtime)
	// The new chain is built before its generation is published, and reloads
	// are serialized, so the generation it will get is the next one.
	var nextPolicyVersion int64
	if c.versioner != nil {
		nextPolicyVersion = 1
		if snap := c.versioner.Snapshot(); snap != nil {
			nextPolicyVersion = snap.Version + 1
		}
	}
	previouslyEnabled := c.headerCredentialsPreviouslyEnabled || len(c.activeCfg.Clients.HeaderCredentialProfiles) != 0
	newHandler, newTeardown, newLimiterStateActive := buildServeHandlerChainWithRuntime(serveHandlerBuild{
		Cfg:                           newCfg,
		Logger:                        c.logger,
		AuditLogger:                   c.auditLogger,
		Rules:                         newRules,
		Deps:                          c.deps,
		Runtime:                       c.runtime,
		Versioner:                     c.versioner,
		ApprovalEpoch:                 approvalEpoch,
		PolicyVersion:                 nextPolicyVersion,
		KeepHeaderCredentialAdmission: previouslyEnabled,
	})

	// Build the dedicated admin chain from the same validated candidate before
	// anything is published, so a reload can never leave the admin listener
	// enforcing a stale clients.allowed_cidrs.
	var newAdminHandler http.Handler
	if c.adminSwappable != nil {
		newAdminHandler = buildAdminHandlerChain(newCfg, c.logger, c.auditLogger, c.versioner, c.runtime.otlp, withAdminApprovals(c.runtime.approvals, c.runtime.approvalAudit), withAdminPolicyVersion(nextPolicyVersion))
	}

	warnIfCreateAllowedWithResponseRedaction(newCfg, c.logger)
	warnIfProfileDisablesRedaction(newCfg, c.logger)
	warnIfQueryDenyRules(newCfg, c.logger)
	warnIfTempStorageUnwritable(newCfg, c.logger)
	warnIfSetContainerFieldsSkipsLibpod(newCfg, c.logger)
	warnIfHeaderCredentialsExpiring(newCfg, c.logger, time.Now())

	// buildRateLimitMiddleware constructs a brand-new sampler and Limiter
	// set on every call — there is no carry-over of consumed quota or
	// in-flight concurrency counts across a reload (see its doc comment).
	// If the chain being replaced had one of those, its state is about to
	// be thrown away; say so instead of resetting silently. A chain whose
	// only limits config is limits.priority owns no bucket and no tracker,
	// so it discards nothing and gets no warning.
	if c.limiterStateActive {
		c.logger.Warn("config reload discarded rate limit and concurrency counters",
			"path", c.cfgFile,
			"note", "quota consumption and in-flight concurrency counts do not carry across a reload; every client starts with fresh limits",
		)
	}

	// Capture the old concurrency-capped profile set before activeCfg
	// advances. Only profiles with a concurrency cap can have contributed
	// in-flight gauge series (SetInflight is called only after a successful
	// Acquire, which only happens when cp.tracker != nil, which only exists
	// when opts.Concurrency != nil && MaxInflight > 0).
	var oldInflightProfiles map[string]struct{}
	if c.runtime.metrics != nil {
		oldInflightProfiles = profileNamesWithConcurrency(c.activeCfg)
	}

	oldTeardown := c.chainTeardown
	c.chainTeardown = newTeardown
	c.limiterStateActive = newLimiterStateActive
	c.headerCredentialsPreviouslyEnabled = previouslyEnabled
	c.activeCfg = newCfg

	// Swap the handler pointer BEFORE tearing down the old chain's
	// goroutines: new requests immediately route through the new chain;
	// requests already past the swappable's pointer load complete on
	// the old chain. The old sampler/eviction goroutines are still alive
	// during that window — tearing them down after the swap is safe
	// because they perform no per-request work for in-flight calls.
	//
	// The approval epoch moves first. Activating it cancels every ask and
	// unused approval the old chain made, so no approval granted under the old
	// policy can be consumed once the new chain is the one clients reach.
	//
	// Credential streams move before the swap too: a request the old chain
	// verified just now finds its removed credential marked, and the new chain
	// never reads an expiry the old config set.
	applyHeaderCredentialStreams(newCfg, c.runtime.credentialStreams)
	swapAfterApprovalEpoch(c.runtime, approvalEpoch, c.logger, func() { c.swappable.Swap(newHandler) })
	if newAdminHandler != nil {
		c.adminSwappable.Swap(newAdminHandler)
	}
	publishHeaderCredentialExpiry(newCfg, c.runtime.metrics)

	// Delete gauge series for profiles removed from the new config. This
	// runs after Swap so new requests are already dispatched to the new
	// chain; the removed profile cannot receive new SetInflight calls from
	// the new chain. Completing requests from the old chain that call
	// SetInflight(profile, n) after deletion re-create the entry at n
	// (always >= 0, clamped by InflightTracker.Release); the series is
	// reaped on the next reload cycle.
	if c.runtime.metrics != nil {
		newInflightProfiles := profileNamesWithConcurrency(newCfg)
		for _, name := range removedProfiles(oldInflightProfiles, newInflightProfiles) {
			c.runtime.metrics.DeleteInflightProfile(name)
		}
	}

	oldTeardown()

	// Publish the new generation AFTER the swap so an admin GET to
	// /admin/policy/version that races with a reload either sees the
	// pre-reload version (handler still pointing at the old chain) or
	// the post-reload version (handler is the new chain) — never a half
	// state where the version ticked but the active handler is stale.
	var newVersion int64
	if c.versioner != nil {
		snap := admin.PolicySnapshot{
			Config:       newCfg,
			LoadedAt:     c.deps.now(),
			Rules:        len(newRules),
			Profiles:     len(newCfg.Clients.Profiles),
			CompatActive: compatActive,
			Source:       admin.PolicySourceReload,
			ConfigSHA256: policyConfigHash(newCfg),
		}
		if bundleResult != nil {
			snap.BundleSource = filepath.Base(newCfg.PolicyBundle.SignaturePath)
			snap.BundleSigner = bundleResult.Signer
			snap.BundleDigest = bundleResult.DigestHex
		}
		newVersion = c.versioner.Update(snap)
		c.runtime.metrics.SetPolicyVersion(newVersion)
	}

	c.logger.Info("config reload applied",
		"result", "ok",
		"path", c.cfgFile,
		"rules", len(newRules),
		"profiles", len(newCfg.Clients.Profiles),
		"policy_version", newVersion,
	)
	c.runtime.metrics.ObserveConfigReload("ok")
}

// verifyBundle returns (nil, nil, nil) when bundle verification is disabled,
// (*VerifyResult, verifiedBytes, nil) on a clean accept, or (nil, nil, err) on
// any failure (missing file, malformed bundle, signature mismatch). The bound
// verifier is the same instance produced at startup and reused across every
// reload because policy_bundle's trust material is reload-immutable.
//
// The verified bytes are returned so the caller parses the EXACT bytes that
// were signed rather than re-reading the file: that closes the verify-then-load
// TOCTOU (#8) and keeps environment variables from overriding signed policy on
// reload (#16).
func (c *reloadCoordinator) verifyBundle() (*policybundle.VerifyResult, []byte, error) {
	if c.bundleVerifier == nil || !c.bundleTrust.Enabled {
		return nil, nil, nil
	}
	yamlBytes, err := c.deps.readConfigBytes(c.cfgFile)
	if err != nil {
		return nil, nil, err
	}
	// Resolve the bundle path from the CANDIDATE config, not c.activeCfg.
	// signature_path is intentionally reload-mutable (reload/diff.go) so an
	// operator can rotate the bundle file; reading it from the last-applied
	// config would load the wrong (old) bundle for the new YAML, fail the
	// digest check, and — because activeCfg only advances on success — leave
	// every subsequent reload permanently stuck on the stale path until a
	// restart. The trust root that actually authenticates the bundle is
	// reload-immutable, so taking the path from the unverified candidate adds
	// no trust: a forged path still needs a bundle signed by the pinned key.
	candidate, err := c.deps.loadConfigBytes(yamlBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse candidate config for signature_path: %w", err)
	}
	signaturePath := candidate.PolicyBundle.SignaturePath
	if signaturePath == "" {
		return nil, nil, errors.New("policy_bundle.signature_path is empty")
	}
	entity, err := c.deps.loadBundleEntity(signaturePath)
	if err != nil {
		return nil, nil, err
	}
	parent := c.rootCtx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, bundleVerifyDeadline(c.activeCfg.PolicyBundle))
	defer cancel()
	res, err := c.bundleVerifier.Verify(ctx, yamlBytes, entity)
	if err != nil {
		return nil, nil, err
	}
	return &res, yamlBytes, nil
}

// profileNamesWithConcurrency returns the set of profile names in cfg that
// have a concurrency cap configured (Limits.Concurrency != nil with
// MaxInflight > 0). Only these profiles contribute in-flight gauge series
// because SetInflight is only called from checkProfileConcurrency after a
// successful Acquire, which only occurs when opts.Concurrency != nil.
func profileNamesWithConcurrency(cfg *config.Config) map[string]struct{} {
	if cfg == nil {
		return nil
	}
	out := make(map[string]struct{}, len(cfg.Clients.Profiles))
	for _, p := range cfg.Clients.Profiles {
		if p.Limits.Concurrency != nil && p.Limits.Concurrency.MaxInflight > 0 {
			out[p.Name] = struct{}{}
		}
	}
	return out
}

// removedProfiles returns the profile names present in oldSet but absent from
// newSet. These are profiles whose in-flight gauge series are orphaned and
// should be cleared.
func removedProfiles(oldSet, newSet map[string]struct{}) []string {
	if len(oldSet) == 0 {
		return nil
	}
	var removed []string
	for name := range oldSet {
		if _, stillPresent := newSet[name]; !stillPresent {
			removed = append(removed, name)
		}
	}
	return removed
}

// startReloader wires the coordinator into a reload.Reloader and runs it
// in a goroutine. Returns a stop function that cancels the watcher loop
// and returns once it has exited. Callers must invoke stop before
// invoking coordinator.stop() so a reload-in-progress can't race the
// teardown.
func startReloader(ctx context.Context, cfgFile string, debounce, pollInterval time.Duration, coordinator *reloadCoordinator, logger *slog.Logger) (func(), error) {
	if cfgFile == "" {
		return nil, errors.New("reload: cfgFile is required")
	}
	rl, err := reload.New(reload.Options{
		Path:         cfgFile,
		Debounce:     debounce,
		PollInterval: pollInterval,
		OnReload:     coordinator.reload,
		Logger:       logger,
	})
	if err != nil {
		return nil, err
	}

	loopCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if runErr := rl.Run(loopCtx); runErr != nil && !errors.Is(runErr, context.Canceled) {
			logger.Warn("config reloader stopped with error", "error", runErr)
		}
	}()

	stop := func() {
		cancel()
		<-done
	}
	return stop, nil
}
