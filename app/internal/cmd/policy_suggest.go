package cmd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

const (
	// suggestMaxLineBytes bounds one access-log line. A longer line is counted
	// and skipped, never buffered.
	suggestMaxLineBytes = 64 * 1024
	// suggestMaxLines bounds how many lines are read from the input.
	suggestMaxLines = 1_000_000
	// suggestMaxRules bounds the size of the emitted snippet. Distinct
	// method+path pairs beyond it are counted and left out.
	suggestMaxRules = 500
	// suggestMaxPathBytes bounds one normalized path.
	suggestMaxPathBytes = 512

	suggestMsgWouldDeny = "request_would_deny"
)

var policySuggestFrom string

var policyCmd = &cobra.Command{
	Use:   "policy",
	Short: "Policy authoring helpers",
	// Without these, an unknown subcommand prints help to stdout and exits 0.
	Args:         cobra.NoArgs,
	RunE:         printCommandHelp,
	SilenceUsage: true,
}

var policySuggestCmd = &cobra.Command{
	Use:   "suggest",
	Short: "Suggest allow rules from warn or audit access-log traffic",
	Long: `Read JSON access-log lines recorded under a warn or audit rollout, group the
requests that would have been denied by method and normalized path, and print a
YAML rules snippet to stdout.

Every rule is a suggestion that needs operator review. Nothing is written to a
config file and nothing activates itself. Only the method and the normalized
path are read: query strings, headers, bodies, client addresses and request
IDs never reach the output. Container and other resource IDs (12 to 64 hex
characters) are generalized to "*" only after a literal resource segment, and
paths that start with an ID or have consecutive IDs are skipped; names are kept
literal. Input is bounded in
line length and line count, and the output is compiled with the real rule
compiler before it is printed.

Only would-denies that no allow rule matched (reason_code
no_matching_allow_rule) are suggested. A would-deny from an explicit deny or hold rule,
body inspection, ownership, visibility or rate limiting is counted and left
out, since an allow rule would override a deliberate deny or can't fix it. Each
rule is annotated with the profile the traffic came from; rules from a named
profile belong under that profile, not the root.`,
	Args: cobra.NoArgs,
	RunE: runPolicySuggest,
}

func init() {
	rootCmd.AddCommand(policyCmd)
	policyCmd.AddCommand(policySuggestCmd)
	policySuggestCmd.Flags().StringVar(&policySuggestFrom, "from", "", "access-log file of JSON lines, or - for stdin")
	_ = policySuggestCmd.MarkFlagRequired("from")
}

type suggestStats struct {
	Lines int
	// Records counts the lines that could be read as sockguard log records.
	Records      int
	WouldDeny    int
	Skipped      int
	ExplicitDeny int
	OtherLayer   int
	Truncated    bool
	DroppedRules int
}

type suggestKey struct {
	profile string
	method  string
	path    string
}

// suggestOutcome says what a would-deny record turned into.
type suggestOutcome int

const (
	suggestNotWouldDeny suggestOutcome = iota
	// suggestNotRecord isn't a sockguard log record at all.
	suggestNotRecord
	suggestRuleOK
	// suggestUnsafe is a rule-layer miss whose method or path can't be turned
	// into a safe rule.
	suggestUnsafe
	// suggestExplicitDeny matched a deliberate deny rule.
	suggestExplicitDeny
	// suggestOtherLayer was denied by something other than the rule layer, or
	// carries no reason_code, so an allow rule can't be the fix.
	suggestOtherLayer
)

type suggestRule struct {
	suggestKey
	count int
}

func runPolicySuggest(cmd *cobra.Command, _ []string) error {
	var in io.Reader
	if policySuggestFrom == "-" {
		in = cmd.InOrStdin()
	} else {
		f, err := os.Open(policySuggestFrom) // #nosec G304 -- access log path is an explicit local CLI flag.
		if err != nil {
			return fmt.Errorf("access log: %w", err)
		}
		defer func() { _ = f.Close() }()
		in = f
	}

	rules, stats, err := collectSuggestions(in)
	if err != nil {
		return err
	}
	out, err := renderSuggestions(rules, stats)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(cmd.OutOrStdout(), out); err != nil {
		return err
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "read %d lines, %d would-deny, %d suggested rules, %d skipped, %d explicit deny, %d other layer\n",
		stats.Lines, stats.WouldDeny, len(rules), stats.Skipped, stats.ExplicitDeny, stats.OtherLayer)
	if stats.Records == 0 {
		fmt.Fprintln(cmd.ErrOrStderr(), "warning: no line could be read as a log record. This doesn't look like a sockguard JSON log (log.format: json).")
	}
	return nil
}

// collectSuggestions reads bounded JSON access-log lines and returns the
// deduplicated, deterministically ordered rule suggestions.
func collectSuggestions(r io.Reader) ([]suggestRule, suggestStats, error) {
	var stats suggestStats
	counts := map[suggestKey]int{}
	br := bufio.NewReaderSize(r, 16*1024)

	for {
		line, tooLong, err := readBoundedLine(br, suggestMaxLineBytes)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, stats, fmt.Errorf("access log: %w", err)
		}
		atEOF := errors.Is(err, io.EOF)
		if atEOF && len(line) == 0 && !tooLong {
			break
		}
		if stats.Lines >= suggestMaxLines {
			stats.Truncated = true
			break
		}
		stats.Lines++

		if tooLong {
			stats.Skipped++
		} else if key, outcome := parseSuggestLine(line); outcome == suggestNotRecord {
			stats.Skipped++
		} else if stats.Records++; outcome != suggestNotWouldDeny {
			stats.WouldDeny++
			switch outcome {
			case suggestRuleOK:
				counts[key]++
			case suggestExplicitDeny:
				stats.ExplicitDeny++
			case suggestOtherLayer:
				stats.OtherLayer++
			default:
				stats.Skipped++
			}
		}
		if atEOF {
			break
		}
	}

	rules := make([]suggestRule, 0, len(counts))
	for k, n := range counts {
		rules = append(rules, suggestRule{suggestKey: k, count: n})
	}
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].profile != rules[j].profile {
			return rules[i].profile < rules[j].profile
		}
		if rules[i].path != rules[j].path {
			return rules[i].path < rules[j].path
		}
		return rules[i].method < rules[j].method
	})
	if len(rules) > suggestMaxRules {
		stats.DroppedRules = len(rules) - suggestMaxRules
		rules = rules[:suggestMaxRules]
	}
	return rules, stats, nil
}

// readBoundedLine returns one line without its newline. A line longer than max
// is drained and reported with tooLong set, with no content kept.
func readBoundedLine(br *bufio.Reader, max int) (line []byte, tooLong bool, err error) {
	var buf []byte
	for {
		chunk, isPrefix, rerr := br.ReadLine()
		if rerr != nil {
			return bytes.TrimRight(buf, "\r"), tooLong, rerr
		}
		if !tooLong {
			if len(buf)+len(chunk) > max {
				tooLong = true
				buf = nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		if !isPrefix {
			return buf, tooLong, nil
		}
	}
}

// isLogRecord reports whether a line has the time, level and msg sockguard's
// logger writes. The level spellings are slog's own, which keeps out other
// JSON logs that have the same three keys, such as dockerd's "info".
func isLogRecord(logTime, level any, msg string) bool {
	if s, ok := logTime.(string); !ok || s == "" || msg == "" {
		return false
	}
	switch level {
	case "DEBUG", "INFO", "WARN", "ERROR":
		return true
	}
	return false
}

// parseSuggestLine decodes only the fields the suggestion needs. Only a
// would-deny whose reason_code is no_matching_allow_rule can become a rule: an
// allowlist rather than a denylist, so a guard added later fails safe.
func parseSuggestLine(line []byte) (key suggestKey, outcome suggestOutcome) {
	var rec struct {
		// Time and Level only mark a line as a log record. They're untyped so
		// an odd value can't stop a would-deny from being read.
		Time       any    `json:"time"`
		Level      any    `json:"level"`
		Msg        string `json:"msg"`
		Method     string `json:"method"`
		RawPath    string `json:"path"`
		Path       string `json:"normalized_path"`
		Decision   string `json:"decision"`
		ReasonCode string `json:"reason_code"`
		Profile    string `json:"profile"`
	}
	if err := json.Unmarshal(line, &rec); err != nil {
		return key, suggestNotRecord
	}
	if rec.Msg != suggestMsgWouldDeny && rec.Decision != logging.DecisionWouldDeny {
		switch rec.Msg {
		case "sockguard started", "sockguard stopped", "request_denied":
			return key, suggestNotWouldDeny
		case "request":
			if rec.Method != "" && (rec.RawPath != "" || rec.Path != "") {
				return key, suggestNotWouldDeny
			}
		}
		if rec.Method != "" && rec.Path != "" && (rec.Decision == "allow" || rec.Decision == logging.DecisionDeny) {
			return key, suggestNotWouldDeny
		}
		// Startup warnings and other application lines are records too.
		if isLogRecord(rec.Time, rec.Level, rec.Msg) {
			return key, suggestNotWouldDeny
		}
		return key, suggestNotRecord
	}
	switch rec.ReasonCode {
	case filter.ReasonCodeNoMatchingAllowRule:
	case filter.ReasonCodeMatchedDenyRule, filter.ReasonCodeMatchedHoldRule:
		// A hold rule is as deliberate as a deny rule: an operator chose to be
		// asked about this request, so no allow rule is suggested for it.
		return key, suggestExplicitDeny
	default:
		return key, suggestOtherLayer
	}
	method := strings.ToUpper(rec.Method)
	if !safeSuggestMethod(method) {
		return key, suggestUnsafe
	}
	path, pathOK := generalizeSuggestPath(rec.Path)
	if !pathOK {
		return key, suggestUnsafe
	}
	return suggestKey{profile: rec.Profile, method: method, path: path}, suggestRuleOK
}

func safeSuggestMethod(m string) bool {
	if m == "" || len(m) > 16 {
		return false
	}
	for i := 0; i < len(m); i++ {
		if m[i] < 'A' || m[i] > 'Z' {
			return false
		}
	}
	return true
}

// generalizeSuggestPath replaces resource IDs with "*" and refuses any path
// that carries glob syntax or characters outside a conservative set. An ID is
// only generalized after a literal resource segment (/containers/<id>/logs),
// so a path that starts with an ID, or has two IDs in a row, is refused
// instead. Every emitted path therefore starts with a literal segment and
// never has consecutive "*" segments, which keeps a crafted would-deny
// request such as GET /0123456789ab from becoming an allow-everything rule.
func generalizeSuggestPath(p string) (string, bool) {
	if p == "" || len(p) > suggestMaxPathBytes || p[0] != '/' {
		return "", false
	}
	segs := strings.Split(p[1:], "/")
	prevGeneralized := false
	for i, s := range segs {
		if s == "" {
			return "", false
		}
		for j := 0; j < len(s); j++ {
			if !suggestPathByte(s[j]) {
				return "", false
			}
		}
		if s == "." || s == ".." {
			return "", false
		}
		if isHexID(s) {
			if i == 0 || prevGeneralized {
				return "", false
			}
			segs[i] = "*"
			prevGeneralized = true
			continue
		}
		prevGeneralized = false
	}
	return "/" + strings.Join(segs, "/"), true
}

func suggestPathByte(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return c == '-' || c == '_' || c == '.' || c == '~' || c == ':'
}

func isHexID(s string) bool {
	if len(s) < 12 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func renderSuggestions(rules []suggestRule, stats suggestStats) (string, error) {
	cfgRules := make([]config.RuleConfig, len(rules))
	for i, r := range rules {
		cfgRules[i] = config.RuleConfig{
			Match:  config.MatchConfig{Method: r.method, Path: r.path},
			Action: "allow",
			Reason: "suggested from warn/audit traffic",
		}
	}
	// The real compiler is the gate: nothing is printed that it rejects.
	if _, err := compileConfiguredRules(cfgRules); err != nil {
		return "", fmt.Errorf("suggested rules failed validation: %w", err)
	}

	var b strings.Builder
	b.WriteString("# SUGGESTION ONLY. Generated from warn/audit access-log traffic.\n")
	b.WriteString("# Review every rule before use. Nothing here is active until you copy it into your config.\n")
	b.WriteString("# Only method and normalized path were read; query values, headers and bodies are never included.\n")
	if stats.ExplicitDeny > 0 {
		fmt.Fprintf(&b, "# %d would-deny request(s) matched an explicit deny rule and were not suggested.\n", stats.ExplicitDeny)
	}
	if stats.OtherLayer > 0 {
		fmt.Fprintf(&b, "# %d would-deny request(s) came from body inspection, ownership, visibility or rate limiting; an allow rule cannot fix these.\n", stats.OtherLayer)
	}
	for _, r := range rules {
		if r.profile != "" {
			b.WriteString("# Rules marked with a profile belong under that profile's rules, not the root rules list.\n")
			break
		}
	}
	if stats.DroppedRules > 0 {
		fmt.Fprintf(&b, "# %d further distinct rules were left out (limit %d).\n", stats.DroppedRules, suggestMaxRules)
	}
	if stats.Truncated {
		fmt.Fprintf(&b, "# Input was cut at %d lines.\n", suggestMaxLines)
	}
	if len(rules) == 0 {
		b.WriteString("rules: []\n")
		return b.String(), nil
	}
	b.WriteString("rules:\n")
	for i, r := range rules {
		note := ""
		if r.method != "GET" && r.method != "HEAD" {
			note = " Write method: confirm this call is really needed."
		}
		fmt.Fprintf(&b, "  # Suggestion, requires review: seen %d time(s) as would-deny.%s\n", r.count, note)
		if r.profile != "" {
			fmt.Fprintf(&b, "  # profile: %s\n", suggestProfileLabel(r.profile))
		}
		fmt.Fprintf(&b, "  - match: { method: %s, path: %q }\n", cfgRules[i].Match.Method, cfgRules[i].Match.Path)
		b.WriteString("    action: allow\n")
		fmt.Fprintf(&b, "    reason: %q\n", cfgRules[i].Reason)
	}
	return b.String(), nil
}

// suggestProfileLabel returns a profile name that is safe to print in a
// comment: the same conservative byte set as paths, else a placeholder, so a
// logged name can't break out of the comment line.
func suggestProfileLabel(name string) string {
	if len(name) > 64 {
		return "(unprintable)"
	}
	for i := 0; i < len(name); i++ {
		if !suggestPathByte(name[i]) {
			return "(unprintable)"
		}
	}
	return name
}
