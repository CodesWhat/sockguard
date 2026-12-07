package cmd

import (
	"bufio"
	"fmt"
	"strings"
	"testing"
)

// A would-deny line in the access log is attacker-influenced input, and it
// becomes an allow rule. The method and path sanitizers decide what may.
func TestSafeSuggestMethodByteAndLengthBounds(t *testing.T) {
	t.Parallel()
	for m, want := range map[string]bool{
		"A":                     true,
		"Z":                     true,
		"AZ":                    true,
		strings.Repeat("A", 16): true,
		strings.Repeat("A", 17): false,
		"@":                     false, // the byte before 'A'
		"[":                     false, // the byte after 'Z'
		"G@T":                   false,
		"G[T":                   false,
		"get":                   false,
		"GE\x00":                false,
		"":                      false,
	} {
		if got := safeSuggestMethod(m); got != want {
			t.Errorf("safeSuggestMethod(%q) = %v, want %v", m, got, want)
		}
	}
}

func TestGeneralizeSuggestPathLengthBound(t *testing.T) {
	t.Parallel()
	atLimit := "/" + strings.Repeat("g", suggestMaxPathBytes-1)
	if got, ok := generalizeSuggestPath(atLimit); !ok || got != atLimit {
		t.Fatalf("path of exactly %d bytes = %q, %v, want it kept", suggestMaxPathBytes, got, ok)
	}
	if got, ok := generalizeSuggestPath(atLimit + "g"); ok {
		t.Fatalf("path of %d bytes accepted as %q, want it refused", suggestMaxPathBytes+1, got)
	}
}

func TestReadBoundedLineLimitIsInclusive(t *testing.T) {
	t.Parallel()
	const limit = 8192
	at := strings.Repeat("a", limit) + "\n"
	line, tooLong, err := readBoundedLine(bufio.NewReaderSize(strings.NewReader(at), 4096), limit)
	if err != nil || tooLong || len(line) != limit {
		t.Fatalf("line of exactly the limit: len=%d tooLong=%v err=%v, want it kept", len(line), tooLong, err)
	}
	over := strings.Repeat("a", limit+1) + "\n"
	line, tooLong, err = readBoundedLine(bufio.NewReaderSize(strings.NewReader(over), 4096), limit)
	if err != nil || !tooLong || len(line) != 0 {
		t.Fatalf("line one past the limit: len=%d tooLong=%v err=%v, want it dropped", len(line), tooLong, err)
	}
}

func suggestLogLines(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, `{"msg":"request_would_deny","method":"GET","normalized_path":"/r%05d","reason_code":"no_matching_allow_rule"}`+"\n", i)
	}
	return b.String()
}

// The emitted snippet holds at most suggestMaxRules rules; exactly that many
// drops none, and each rule past it is counted.
func TestCollectSuggestionsRuleCapIsExact(t *testing.T) {
	t.Parallel()
	rules, stats, err := collectSuggestions(strings.NewReader(suggestLogLines(suggestMaxRules)))
	if err != nil || len(rules) != suggestMaxRules || stats.DroppedRules != 0 {
		t.Fatalf("at the cap: len=%d stats=%+v err=%v, want every rule kept", len(rules), stats, err)
	}
	rules, stats, err = collectSuggestions(strings.NewReader(suggestLogLines(suggestMaxRules + 3)))
	if err != nil || len(rules) != suggestMaxRules || stats.DroppedRules != 3 {
		t.Fatalf("past the cap: len=%d stats=%+v err=%v, want %d kept and 3 dropped", len(rules), stats, err, suggestMaxRules)
	}
}
