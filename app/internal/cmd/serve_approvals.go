package cmd

import (
	"log/slog"
	"net/http"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/clientacl"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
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
func newApprovalRegistry(cfg *config.Config, logger *slog.Logger, reg *metrics.Registry) (*approvals.Registry, error) {
	if !cfg.Approvals.Enabled {
		return nil, nil
	}
	askTTL, _ := cfg.Approvals.ParsedAskTTL()
	grantTTL, _ := cfg.Approvals.ParsedGrantTTL()
	registry, err := approvals.New(approvals.Config{
		AskTTL:               askTTL,
		GrantTTL:             grantTTL,
		MaxPendingPerProfile: cfg.Approvals.MaxPending,
		MaxNewPerHour:        cfg.Approvals.MaxNewPerHour,
		Observer:             approvalObserver(logger, reg),
	})
	if err != nil {
		return nil, err
	}
	reg.SetApprovalStats(func() metrics.ApprovalStats {
		st := registry.Stats()
		return metrics.ApprovalStats{PendingByProfile: st.PendingByProfile, GrantsUnused: st.GrantsUnused, Waiters: st.Waiters}
	})
	return registry, nil
}

// approvalObserver logs each approval lifecycle step and feeds the metrics. It
// carries ids and profile names only: never a request, a rendering or a
// principal.
func approvalObserver(logger *slog.Logger, reg *metrics.Registry) func(approvals.Event) {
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
	}
}

// approvalFilterOptions builds the hold-flow options for one chain, or nil
// when approvals are off. epoch is the policy epoch the chain is built for: 0
// means the registry's active epoch, which is what startup and tests want. A
// reload passes the epoch it reserved.
func approvalFilterOptions(cfg *config.Config, runtime *serveRuntime, flavor upstreamflavor.Flavor, epoch uint64) *filter.ApprovalOptions {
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
		Registry:     runtime.approvals,
		Epoch:        epoch,
		Wait:         wait,
		GrantTTL:     grantTTL,
		MaxBodyBytes: cfg.Approvals.MaxBodyBytes,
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
