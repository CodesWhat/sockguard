package config

import (
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
)

// ApprovalsAdminRoot is the fixed route prefix the operator approval endpoints
// own on the dedicated admin listener. The admin.* paths must not collide with
// it.
const ApprovalsAdminRoot = "/admin/approvals"

// RuleActionHold is the user-facing spelling of the third rule action. Inside
// the filter a hold rule compiles to a deny rule carrying a Hold flag, so any
// code that has not been taught about holds treats it as a deny.
const RuleActionHold = "hold"

const (
	// approvalsMaxWait is the longest approvals.wait. Docker SDKs commonly time
	// out between 30 and 60 seconds, so a wait past 55s would lose the 403 to a
	// client timeout.
	approvalsMaxWait = 55 * time.Second
	approvalsMinAsk  = time.Minute
	approvalsMaxAsk  = time.Hour
	// approvalsMinGrant and approvalsMaxGrant bound an approved, unused approval.
	approvalsMinGrant = 30 * time.Second
	approvalsMaxGrant = time.Hour

	approvalsMaxPendingCap = 16
	approvalsMaxNewPerHour = 240
	approvalsMinBodyBytes  = 1024
	approvalsMaxBodyBytes  = 1 << 20
)

// ParsedWait returns approvals.wait as a duration. The value is validated by
// Validate, so callers on a validated config can ignore the error.
func (c ApprovalsConfig) ParsedWait() (time.Duration, error) { return time.ParseDuration(c.Wait) }

// ParsedAskTTL returns approvals.ask_ttl as a duration.
func (c ApprovalsConfig) ParsedAskTTL() (time.Duration, error) { return time.ParseDuration(c.AskTTL) }

// ParsedGrantTTL returns approvals.grant_ttl as a duration.
func (c ApprovalsConfig) ParsedGrantTTL() (time.Duration, error) {
	return time.ParseDuration(c.GrantTTL)
}

// validateApprovals checks the approvals.* block and every hold rule.
//
// A hold rule needs approvals.enabled, and approvals.enabled needs a dedicated
// admin listener that only an operator can reach: a unix socket, or TCP with
// complete mutual TLS and none of the insecure_* acknowledgments. The in-band
// admin endpoints share the tenant-reachable main listener, so a decision made
// there could be made by the tenant being decided about.
func validateApprovals(cfg *Config, mode validateMode) []string {
	var errs []string
	c := cfg.Approvals

	if !c.Enabled {
		if c.Webhook.URL != "" || c.Webhook.SecretFile != "" {
			errs = append(errs, "approvals.webhook requires approvals.enabled: true")
		}
		for _, site := range holdRuleSites(cfg) {
			errs = append(errs, fmt.Sprintf("%s: action hold requires approvals.enabled: true", site))
		}
		return errs
	}

	errs = append(errs, validateApprovalsBounds(c)...)
	errs = append(errs, validateApprovalsWebhook(c.Webhook, mode)...)
	errs = append(errs, validateApprovalsAdmin(cfg)...)
	return errs
}

// holdRuleSites returns a label for every rule, top level and per client
// profile, whose action is hold.
func holdRuleSites(cfg *Config) []string {
	var sites []string
	for i, r := range cfg.Rules {
		if r.Action == RuleActionHold {
			sites = append(sites, fmt.Sprintf("rule %d", i+1))
		}
	}
	for pi, profile := range cfg.Clients.Profiles {
		for i, r := range profile.Rules {
			if r.Action == RuleActionHold {
				sites = append(sites, fmt.Sprintf("clients.profiles[%d].rules[%d]", pi, i))
			}
		}
	}
	return sites
}

func validateApprovalsBounds(c ApprovalsConfig) []string {
	var errs []string
	if d, err := time.ParseDuration(c.Wait); err != nil || d < 0 || d > approvalsMaxWait {
		errs = append(errs, fmt.Sprintf("approvals.wait must be a duration between 0s and %s, got %q", approvalsMaxWait, c.Wait))
	}
	if d, err := time.ParseDuration(c.AskTTL); err != nil || d < approvalsMinAsk || d > approvalsMaxAsk {
		errs = append(errs, fmt.Sprintf("approvals.ask_ttl must be a duration between %s and %s, got %q", approvalsMinAsk, approvalsMaxAsk, c.AskTTL))
	}
	if d, err := time.ParseDuration(c.GrantTTL); err != nil || d < approvalsMinGrant || d > approvalsMaxGrant {
		errs = append(errs, fmt.Sprintf("approvals.grant_ttl must be a duration between %s and %s, got %q", approvalsMinGrant, approvalsMaxGrant, c.GrantTTL))
	}
	if c.MaxPending < 1 || c.MaxPending > approvalsMaxPendingCap {
		errs = append(errs, fmt.Sprintf("approvals.max_pending must be between 1 and %d, got %d", approvalsMaxPendingCap, c.MaxPending))
	}
	if c.MaxNewPerHour < 1 || c.MaxNewPerHour > approvalsMaxNewPerHour {
		errs = append(errs, fmt.Sprintf("approvals.max_new_per_hour must be between 1 and %d, got %d", approvalsMaxNewPerHour, c.MaxNewPerHour))
	}
	if c.MaxBodyBytes < approvalsMinBodyBytes || c.MaxBodyBytes > approvalsMaxBodyBytes {
		errs = append(errs, fmt.Sprintf("approvals.max_body_bytes must be between %d and %d, got %d", approvalsMinBodyBytes, approvalsMaxBodyBytes, c.MaxBodyBytes))
	}
	return errs
}

// validateApprovalsWebhook checks approvals.webhook. The secret file is read
// only in full mode: a structural validation of a candidate supplied by a
// remote caller must not open files.
func validateApprovalsWebhook(w ApprovalsWebhookConfig, mode validateMode) []string {
	var errs []string
	if w.URL == "" && w.SecretFile == "" {
		return nil
	}
	if w.URL == "" {
		return append(errs, "approvals.webhook.url is required when approvals.webhook.secret_file is set")
	}
	if err := approvals.ValidateWebhookURL(w.URL); err != nil {
		errs = append(errs, "approvals.webhook.url "+err.Error())
	}
	if w.SecretFile == "" {
		return append(errs, "approvals.webhook.secret_file is required when approvals.webhook.url is set")
	}
	if mode != validateStructural {
		if _, err := approvals.ReadWebhookSecret(w.SecretFile); err != nil {
			errs = append(errs, "approvals.webhook.secret_file "+err.Error())
		}
	}
	return errs
}

func validateApprovalsAdmin(cfg *Config) []string {
	var errs []string
	if !cfg.Admin.Enabled {
		return append(errs, "approvals.enabled requires admin.enabled: true and a dedicated admin.listen")
	}
	listen := cfg.Admin.Listen
	if !listen.Configured() {
		return append(errs, "approvals.enabled requires a dedicated admin.listen (a unix socket, or TCP with mutual TLS): in-band admin shares the tenant-reachable listener, where a tenant could approve its own requests")
	}
	if isAbstractSocketPath(listen.Socket) {
		errs = append(errs, "approvals.enabled requires admin.listen.socket to be a filesystem path: an abstract unix socket (a leading @ or NUL) has no owner or mode, so any local process could connect and decide")
	}
	if listen.Address != "" && !listen.TLS.Complete() {
		errs = append(errs, "approvals.enabled requires admin.listen.address to use mutual TLS (admin.listen.tls cert_file, key_file and client_ca_file), or a unix admin.listen.socket: plaintext TCP, loopback included, lets any local process decide")
	}
	if listen.InsecureAllowPlainTCP || listen.InsecureAllowUnauthenticatedClients || listen.InsecureAllowWideOpen {
		errs = append(errs, "approvals.enabled does not allow any admin.listen.insecure_* flag")
	}
	for _, field := range []struct{ name, value string }{
		{"admin.path", cfg.Admin.Path},
		{"admin.policy_version_path", cfg.Admin.PolicyVersionPath},
		{"admin.policy_diff_path", cfg.Admin.PolicyDiffPath},
	} {
		if underApprovalsRoot(field.value) {
			errs = append(errs, fmt.Sprintf("%s must not equal or sit under %s, got %q", field.name, ApprovalsAdminRoot, field.value))
		}
	}
	return errs
}

// isAbstractSocketPath reports a Linux abstract-namespace unix socket name. It
// lives outside the filesystem, so no owner or mode protects it.
func isAbstractSocketPath(p string) bool {
	return strings.HasPrefix(p, "@") || strings.ContainsRune(p, 0)
}

func underApprovalsRoot(p string) bool {
	clean := path.Clean("/" + strings.TrimPrefix(p, "/"))
	return clean == ApprovalsAdminRoot || strings.HasPrefix(clean, ApprovalsAdminRoot+"/")
}
