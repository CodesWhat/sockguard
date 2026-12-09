package reload

import (
	"slices"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

func TestImmutableDiffDetectsApprovalsChange(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	for name, mutate := range map[string]func(*config.Config){
		"enabled":        func(c *config.Config) { c.Approvals.Enabled = true },
		"wait":           func(c *config.Config) { c.Approvals.Wait = "10s" },
		"ask_ttl":        func(c *config.Config) { c.Approvals.AskTTL = "5m" },
		"grant_ttl":      func(c *config.Config) { c.Approvals.GrantTTL = "1m" },
		"max_pending":    func(c *config.Config) { c.Approvals.MaxPending = 8 },
		"max_new":        func(c *config.Config) { c.Approvals.MaxNewPerHour = 40 },
		"max_body_bytes": func(c *config.Config) { c.Approvals.MaxBodyBytes = 2048 },
		"webhook_url":    func(c *config.Config) { c.Approvals.Webhook.URL = "https://hooks.example.com/x" },
		"webhook_secret": func(c *config.Config) { c.Approvals.Webhook.SecretFile = "/run/secrets/hook" },
	} {
		b := a
		mutate(&b)
		if got := ImmutableDiff(&a, &b); !equalUnordered(got, []string{"approvals"}) {
			t.Fatalf("ImmutableDiff(approvals %s change) = %v, want [approvals]", name, got)
		}
	}
	if !slices.Contains(ImmutableFields, "approvals") {
		t.Fatal("ImmutableFields does not contain approvals")
	}
}
