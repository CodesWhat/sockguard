package cmd

import (
	"bytes"
	"strings"
	"testing"
)

// These mutants in this package stay alive on purpose, all verified by
// hand-applying the mutation and re-running it:
//
//   - verify.go writeVerifyText, `len(check.Name) > width`: `>=` updates the
//     running maximum on a tie, which stores the same width. The `<`
//     direction is a real change and the test below kills it.
//   - version.go shortCommit, `len(c) > n`: at len(c) == n, c[:n] is c.
//   - match.go, `matchedRuleIndex < len(cfg.Rules)`: Evaluate never returns an
//     index equal to the rule count, so `<=` decides the same way.
//   - serve.go effectiveUpstreamRequestTimeout, `d <= 0`: `< 0` returns d for
//     d == 0, and d is 0, which is what the guard returns anyway.
//   - serve.go startWatchdog and startReadiness, `interval <= 0`: health's own
//     StartWatchdog returns immediately on a non-positive interval, so `< 0`
//     only changes which no-op cancel func comes back.
//   - rule_reachability.go firstAllowedCatalogPath, the `+1` in
//     make([]catalogRuleMachine, 0, len(catalogMachines)+i+1): the catalog is
//     always in that slice and i is non-negative, so `-1` stays non-negative
//     and only changes a capacity hint.
//   - serve_ownership.go withOwnership, the `+1` in the middlewares map size
//     hint: a capacity hint only.
//   - policy_suggest.go collectSuggestions, `16*1024` read buffer: bufio
//     floors a size below 16 and readBoundedLine reassembles split lines, so
//     only the read granularity changes.
//   - policy_suggest.go sort comparator, `<` to `<=` on profile and path: both
//     are reached only when the two values differ, and (profile, path, method)
//     is unique per rule, so no pair compares equal.
//   - policy_suggest.go `len(rules) > suggestMaxRules`: at exactly the cap the
//     `>=` form drops zero rules and slices to the same length.
//   - match.go `strings.IndexByte(path, '?')` with `i >= 0`: runMatch rejects a
//     path that does not start with "/", so the index is never 0.
//   - rule_reachability.go catalogAllowWitness, `parent: -1` on the start
//     state: reachabilityWitness stops at index 0 and never follows it.
//   - rule_reachability.go catalogAllowWitness, the step check right after
//     reachabilityCandidateRunes (`>` to `>=`): the advance below charges at
//     least one more step for any live state, so the next check returns the
//     same indeterminate verdict.
//   - rule_reachability.go reachabilityCandidateRunes, the rune range filter on
//     the collected set: every member is a preferred rune or came through
//     addReachabilityBoundaryRunes, which applies the same filter.
//   - serve_listeners.go beginHandler, `nextID++` to `nextID--`: the id only has
//     to be unique and non-zero, and a descending sequence is both.
//   - serve.go startWatchdog, `exitAfter > 0`: health.NewDownTracker(0) never
//     trips, exactly like the nil tracker the guard leaves.
//   - report.go runReport, `cfgFile != "" && configFlagChanged(cmd)` guarding
//     the os.Stat: requireExplicitConfigFile already ran the same stat (and
//     rejected an empty path) for a selected config, so the guard only differs
//     if the file vanishes in between, and the later data == nil check
//     refuses that case too.
//   - validate.go `len(loadedBytes) > 0`: config.UnknownKeysBytes returns
//     nil, nil for empty input.

// TestCountVerifyFailuresCountsOnlyFailures pins what the exit-code count is
// counting. countVerifyFailures feeds the process exit status, so counting the
// wrong status, or counting in the wrong direction, turns a clean verify into
// a non-zero exit or the reverse.
func TestCountVerifyFailuresCountsOnlyFailures(t *testing.T) {
	tests := []struct {
		name   string
		checks []verifyCheck
		want   int
	}{
		{name: "no checks", checks: nil, want: 0},
		{
			name:   "all ok",
			checks: []verifyCheck{{Status: verifyStatusOK}, {Status: verifyStatusOK}},
			want:   0,
		},
		{
			name:   "skips do not count",
			checks: []verifyCheck{{Status: verifyStatusSkip}, {Status: verifyStatusSkip}},
			want:   0,
		},
		{
			name:   "one failure among passes",
			checks: []verifyCheck{{Status: verifyStatusOK}, {Status: verifyStatusFail}, {Status: verifyStatusSkip}},
			want:   1,
		},
		{
			name:   "every check failed",
			checks: []verifyCheck{{Status: verifyStatusFail}, {Status: verifyStatusFail}, {Status: verifyStatusFail}},
			want:   3,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := countVerifyFailures(tt.checks); got != tt.want {
				t.Fatalf("countVerifyFailures(%v) = %d, want %d", tt.checks, got, tt.want)
			}
		})
	}
}

// TestWriteVerifyTextPadsNamesToTheWidestName pins the column alignment of the
// text report. The width is measured over every check name before anything is
// styled, so a short name is padded out to the longest one and the detail
// column lines up.
func TestWriteVerifyTextPadsNamesToTheWidestName(t *testing.T) {
	var out bytes.Buffer
	writeVerifyText(&out, verifyReport{
		Config:  "/etc/sockguard/config.yaml",
		Version: "dev",
		Status:  verifyStatusOK,
		Checks: []verifyCheck{
			{Name: "tls", Status: verifyStatusOK, Detail: "short name"},
			{Name: "upstream-socket", Status: verifyStatusOK, Detail: "widest name"},
		},
	})

	got := out.String()
	if !strings.Contains(got, "tls              short name") {
		t.Fatalf("writeVerifyText did not pad the short name to the widest name's width:\n%s", got)
	}
	if !strings.Contains(got, "upstream-socket  widest name") {
		t.Fatalf("writeVerifyText did not write the widest name unpadded:\n%s", got)
	}
}
