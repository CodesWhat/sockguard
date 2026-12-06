package cmd

import (
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/ratelimit"
)

// The config package reserves the profile name the limiter uses for
// unassigned callers. The two constants are defined apart so neither package
// imports the other; this pins them together.
func TestReservedAnonymousProfileMatchesLimiterKey(t *testing.T) {
	if config.AnonymousProfile != ratelimit.AnonymousClientID {
		t.Fatalf("config.AnonymousProfile = %q, ratelimit.AnonymousClientID = %q; they must match",
			config.AnonymousProfile, ratelimit.AnonymousClientID)
	}
}
