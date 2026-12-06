package reload

import (
	"slices"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

func TestImmutableDiffDetectsExecSessionsChange(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	for name, mutate := range map[string]func(*config.Config){
		"enabled":     func(c *config.Config) { c.ExecSessions.Enabled = true },
		"ttl":         func(c *config.Config) { c.ExecSessions.TTL = "5m" },
		"max_entries": func(c *config.Config) { c.ExecSessions.MaxEntries = 8 },
	} {
		b := a
		mutate(&b)
		if got := ImmutableDiff(&a, &b); !equalUnordered(got, []string{"exec_sessions"}) {
			t.Fatalf("ImmutableDiff(exec_sessions %s change) = %v, want [exec_sessions]", name, got)
		}
	}
	if !slices.Contains(ImmutableFields, "exec_sessions") {
		t.Fatal("ImmutableFields does not contain exec_sessions")
	}
}
