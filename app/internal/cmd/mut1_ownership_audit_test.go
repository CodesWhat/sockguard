package cmd

import (
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// The audit event reports the effective ownership of every profile that
// differs from root, including the one that lifts owner scoping, and nothing
// when no profile overrides the root.
func TestAuditOwnershipForReportsOnlyOverridingProfiles(t *testing.T) {
	t.Parallel()
	own := func(s string) *string { return &s }

	cfg := config.Defaults()
	cfg.Ownership.Owner = "root-owner"
	cfg.Clients.Profiles = []config.ClientProfileConfig{
		{Name: "inherits"},
		{Name: "team-a", Ownership: config.ClientProfileOwnershipConfig{Owner: own("team-a")}},
		{Name: "admin", Ownership: config.ClientProfileOwnershipConfig{Scope: config.OwnershipScopeAll}},
	}
	got := auditOwnershipFor(&cfg)
	want := map[string]logging.AuditOwnership{
		"team-a": {Owner: "team-a", Scope: "owner"},
		"admin":  {Owner: "root-owner", Scope: "all"},
	}
	if len(got) != len(want) {
		t.Fatalf("auditOwnershipFor = %+v, want %+v", got, want)
	}
	for name, w := range want {
		if got[name] != w {
			t.Fatalf("auditOwnershipFor[%q] = %+v, want %+v", name, got[name], w)
		}
	}

	cfg.Clients.Profiles = []config.ClientProfileConfig{{Name: "inherits"}}
	if got := auditOwnershipFor(&cfg); got != nil {
		t.Fatalf("auditOwnershipFor with no overriding profile = %+v, want nil", got)
	}
}
