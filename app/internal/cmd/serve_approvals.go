package cmd

import (
	"context"
	"log/slog"
	"net/http"
	"sync/atomic"

	"github.com/codeswhat/sockguard/v3/app/internal/admin"
	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/clientacl"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/metrics"
	"github.com/codeswhat/sockguard/v3/app/internal/proxy"
	"github.com/codeswhat/sockguard/v3/app/internal/upstream"
	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

// newApprovalRegistry builds the process-scoped approval registry from
// approvals.*, or returns nil when the feature is off. The durations and
// bounds were validated at config load, so a parse failure here is ignored the
// way the exec session registry ignores it: the registry falls back to its own
// defaults rather than the feature quietly turning off.
//
// The registry outlives chain rebuilds. approvals.* is reload-immutable, and a
// reload moves the registry to a new epoch (see approvalReloadEpoch) instead
// of replacing it, so an ask or approval can never cross a policy change.
func newApprovalRegistry(cfg *config.Config, logger *slog.Logger, reg *metrics.Registry, auditor *approvalAuditor) (*approvals.Registry, *approvals.Webhook, error) {
	if !cfg.Approvals.Enabled {
		return nil, nil, nil
	}
	var hook *approvals.Webhook
	if cfg.Approvals.Webhook.URL != "" {
		var err error
		hook, err = approvals.NewWebhook(approvals.WebhookConfig{
			URL:        cfg.Approvals.Webhook.URL,
			SecretFile: cfg.Approvals.Webhook.SecretFile,
			Observe:    reg.ObserveApprovalWebhook,
			Logger:     logger,
		})
		if err != nil {
			return nil, nil, err
		}
	}
	observe := approvalObserver(logger, reg, auditor)
	askTTL, _ := cfg.Approvals.ParsedAskTTL()
	grantTTL, _ := cfg.Approvals.ParsedGrantTTL()
	registry, err := approvals.New(approvals.Config{
		AskTTL:               askTTL,
		GrantTTL:             grantTTL,
		MaxPendingPerProfile: cfg.Approvals.MaxPending,
		MaxNewPerHour:        cfg.Approvals.MaxNewPerHour,
		Observer: func(ev approvals.Event) {
			observe(ev)
			hook.Notify(ev)
		},
	})
	if err != nil {
		hook.Close()
		return nil, nil, err
	}
	reg.SetApprovalStats(func() metrics.ApprovalStats {
		st := registry.Stats()
		return metrics.ApprovalStats{PendingByProfile: st.PendingByProfile, GrantsUnused: st.GrantsUnused, Waiters: st.Waiters}
	})
	return registry, hook, nil
}

// approvalObserver logs each approval lifecycle step, feeds the metrics and
// writes the audit record of the steps no operator request causes. It carries
// ids and profile names only: never a request, a rendering or a principal in
// the application log.
//
// The admin endpoint writes decision records because it knows the approver's
// identity. It waits for acknowledgment of the attempt before committing an
// approval and records the result after the registry returns.
func approvalObserver(logger *slog.Logger, reg *metrics.Registry, auditor *approvalAuditor) func(approvals.Event) {
	return func(ev approvals.Event) {
		logger.Info("approval event",
			"event", string(ev.Type),
			"approval_id", ev.Entry.ID,
			"profile", ev.Profile,
			"epoch", ev.Entry.Epoch,
		)
		reg.ObserveApproval(ev.Profile, string(ev.Type))
		if (ev.Type == approvals.EventApproved || ev.Type == approvals.EventDenied) && !ev.Entry.Decided.IsZero() {
			reg.ObserveApprovalDecision(ev.Entry.Decided.Sub(ev.Entry.Created).Seconds())
		}
		var step, reason string
		switch ev.Type {
		case approvals.EventRequested:
			step = logging.ApprovalStepRequested
		case approvals.EventExpired:
			step = logging.ApprovalStepExpired
		case approvals.EventCancelled:
			step = logging.ApprovalStepCanceled
		case approvals.EventConsumed:
			step = logging.ApprovalStepConsumed
		case approvals.EventStale:
			// A grant whose forwarded bytes no longer match what was approved
			// is revoked. The record says why, so the trail shows the
			// approval did not get used.
			step, reason = logging.ApprovalStepCanceled, logging.ApprovalReasonStaleDigest
		default:
			return
		}
		if auditor != nil && ev.Entry.ID != "" {
			rec := admin.ApprovalAuditRecord(step, ev.Entry)
			rec.Reason = reason
			auditor.Record(rec)
		}
	}
}

// approvalAuditor delivers approval audit records to the audit sink. The sink
// and the policy versioner exist after the runtime does, so they are bound
// later; until then nothing is accepted.
type approvalAuditor struct {
	audit     atomic.Pointer[logging.AuditLogger]
	versioner atomic.Pointer[admin.PolicyVersioner]
}

func (a *approvalAuditor) bind(l *logging.AuditLogger, v *admin.PolicyVersioner) {
	if a == nil {
		return
	}
	a.audit.Store(l)
	a.versioner.Store(v)
}

// Enabled reports whether an audit sink is configured.
func (a *approvalAuditor) Enabled() bool {
	return a != nil && a.audit.Load() != nil
}

// Record queues one record, stamped with the active policy version. It never
// blocks, and reports whether the audit writer accepted it.
func (a *approvalAuditor) Record(rec logging.ApprovalAudit) bool {
	l := a.stamped(&rec)
	if l == nil {
		return false
	}
	return l.RecordApproval(rec)
}

// stamped returns the audit logger, or nil when there is none, and fills in
// the active policy version on a record whose ask did not carry one.
func (a *approvalAuditor) stamped(rec *logging.ApprovalAudit) *logging.AuditLogger {
	if a == nil {
		return nil
	}
	l := a.audit.Load()
	if l == nil {
		return nil
	}
	if rec.PolicyVersion == 0 {
		if v := a.versioner.Load(); v != nil {
			if snap := v.Snapshot(); snap != nil {
				rec.PolicyVersion = snap.Version
			}
		}
	}
	return l
}

// RecordAcked is Record that waits for the audit writer's acknowledgement.
func (a *approvalAuditor) RecordAcked(ctx context.Context, rec logging.ApprovalAudit) error {
	l := a.stamped(&rec)
	if l == nil {
		return logging.ErrApprovalAuditNotWritten
	}
	return l.RecordApprovalAcked(ctx, rec)
}

// adminChainExtras carries the process-scoped pieces the admin chain needs
// beyond the config.
type adminChainExtras struct {
	approvals     *approvals.Registry
	approvalAudit *approvalAuditor
	// policyVersion is the generation the chain's config is published under.
	// Zero means the versioner's current generation.
	policyVersion int64
}

type adminChainOption func(*adminChainExtras)

// withAdminApprovals mounts the operator approval endpoints on the admin
// chain. A nil registry (approvals off) mounts nothing.
func withAdminApprovals(registry *approvals.Registry, auditor *approvalAuditor) adminChainOption {
	return func(e *adminChainExtras) {
		e.approvals = registry
		e.approvalAudit = auditor
	}
}

// withAdminPolicyVersion names the generation the admin chain's config will be
// published under. A reload builds before it publishes, so it passes the next
// generation. Without it the chain uses the versioner's current generation.
func withAdminPolicyVersion(v int64) adminChainOption {
	return func(e *adminChainExtras) { e.policyVersion = v }
}

// approvalFilterOptions builds the hold-flow options for one chain, or nil
// when approvals are off. epoch is the policy epoch the chain is built for: 0
// means the registry's active epoch, which is what startup and tests want. A
// reload passes the epoch it reserved. policyVersion is the generation the
// chain is built for, stored on each ask for its audit records.
func approvalFilterOptions(cfg *config.Config, runtime *serveRuntime, flavor upstreamflavor.Flavor, epoch uint64, policyVersion int64) *filter.ApprovalOptions {
	if runtime == nil || runtime.approvals == nil || !cfg.Approvals.Enabled {
		return nil
	}
	if epoch == 0 {
		epoch = runtime.approvals.Epoch()
	}
	wait, _ := cfg.Approvals.ParsedWait()
	grantTTL, _ := cfg.Approvals.ParsedGrantTTL()
	podman := flavor == upstreamflavor.Podman
	return &filter.ApprovalOptions{
		Registry:      runtime.approvals,
		Epoch:         epoch,
		Wait:          wait,
		GrantTTL:      grantTTL,
		MaxBodyBytes:  cfg.Approvals.MaxBodyBytes,
		PolicyVersion: policyVersion,
		Principal: func(r *http.Request) (string, error) {
			return clientacl.RequestPrincipalWithoutPID(r)
		},
		IsStreaming: func(w http.ResponseWriter, r *http.Request) bool {
			return proxy.MayStreamForApproval(w, r, podman)
		},
		UpstreamIndex: func(r *http.Request) int {
			return upstream.PinnedEndpoint(r.Context()).Index()
		},
		Gates: approvalGates(cfg),
		Observe: func(profile, outcome string) {
			runtime.metrics.ObserveApproval(profile, outcome)
		},
	}
}

// approvalGates names the checks that still run after an approval and have
// not run yet when the operator is asked, so the rendering can say so.
func approvalGates(cfg *config.Config) []string {
	gates := []string{"request body policy"}
	if cfg.Ownership.Owner != "" || len(newOwnerScopes(cfg).byProfile) > 0 {
		gates = append(gates, "ownership")
	}
	hasVisibility := len(cfg.Response.VisibleResourceLabels) > 0 || len(cfg.Response.NamePatterns) > 0 ||
		len(cfg.Response.ImagePatterns) > 0 || len(cfg.Response.VisibleNetworks) > 0
	for _, profile := range cfg.Clients.Profiles {
		r := profile.Response
		if len(r.VisibleResourceLabels) > 0 || len(r.NamePatterns) > 0 ||
			len(r.ImagePatterns) > 0 || len(r.VisibleNetworks) > 0 {
			hasVisibility = true
			break
		}
	}
	if hasVisibility {
		gates = append(gates, "visibility")
	}
	return append(gates, "resource limits")
}

// closeApprovals cancels every pending ask and unused approval, wakes every
// request blocked in a wait and stops the janitor. Safe to call twice and on a
// runtime with approvals off.
func (r *serveRuntime) closeApprovals() {
	if r == nil || r.approvals == nil {
		return
	}
	r.approvals.Close()
	r.approvalHook.Close()
}

// approvalReloadEpoch reserves the epoch a reload's chain is built for. It
// returns 0 when approvals are off.
func approvalReloadEpoch(runtime *serveRuntime) uint64 {
	if runtime == nil || runtime.approvals == nil {
		return 0
	}
	return runtime.approvals.ReserveEpoch()
}

// swapAfterApprovalEpoch activates the reloaded chain's approval epoch and only
// then runs swap, which publishes the new chain. Revoking first means no
// approval of the old policy outlives the moment the new policy is live.
func swapAfterApprovalEpoch(runtime *serveRuntime, epoch uint64, logger *slog.Logger, swap func()) {
	activateApprovalEpoch(runtime, epoch, logger)
	swap()
}

// activateApprovalEpoch makes the reloaded chain's epoch the active one. The
// reload order is ReserveEpoch, build the chain, ActivateEpoch, then swap, so
// this runs before the new chain is published. Every ask and unused approval of the old chain is canceled
// and its waiter woken as canceled. The only failures are a closed
// registry (shutdown) and an epoch that was never reserved; reloads are
// serialized, so the second cannot happen, and both are logged.
func activateApprovalEpoch(runtime *serveRuntime, epoch uint64, logger *slog.Logger) {
	if runtime == nil || runtime.approvals == nil || epoch == 0 {
		return
	}
	if err := runtime.approvals.ActivateEpoch(epoch); err != nil {
		logger.Error("approvals: failed to activate the reloaded policy epoch", "epoch", epoch, "error", err)
	}
}

// warnIfApprovalsWithoutAudit says that approvals are on with no audit log.
// Without a sink an approval is recorded in the application log only, and the
// guarantee that an approval is never granted without its audit record cannot
// hold.
func warnIfApprovalsWithoutAudit(cfg *config.Config, logger *slog.Logger) {
	if cfg.Approvals.Enabled && !cfg.Log.Audit.Enabled {
		logger.Warn("approvals are enabled without log.audit: decisions are written to the application log only, so an approval can be granted without an audit record")
	}
}
