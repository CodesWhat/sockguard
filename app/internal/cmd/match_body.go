package cmd

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/spf13/cobra"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

// Body verdicts reported by `sockguard match --body-file`.
const (
	matchBodyAllow   = "allow"
	matchBodyDeny    = "deny"
	matchBodyNoCheck = "not_inspected"
	matchBodySkipped = "skipped"
)

// matchBody is what the request-body inspectors said about the sample body.
// Decision is allow or deny when an inspector ran, not_inspected when no
// inspector covers the route, and skipped when the rule decision is a denial.
type matchBody struct {
	Source       string   `json:"source"`
	Decision     string   `json:"decision"`
	Reason       string   `json:"reason,omitempty"`
	ReasonCode   string   `json:"reason_code,omitempty"`
	Status       int      `json:"status,omitempty"`
	Hard         bool     `json:"hard,omitempty"`
	Note         string   `json:"note,omitempty"`
	NotEvaluated []string `json:"not_evaluated,omitempty"`
}

// attachMatchBodyFile gives rule matching and the body inspectors one stream.
// The rule evaluator restores any bytes it reads, so this also works for stdin.
func attachMatchBodyFile(cmd *cobra.Command, source string, req *http.Request) error {
	req.ContentLength = -1
	if source == "-" {
		req.Body = io.NopCloser(cmd.InOrStdin())
		return nil
	}
	f, err := os.Open(source) // #nosec G304 -- body file is an explicit local CLI argument.
	if err != nil {
		return fmt.Errorf("body file: %w", err)
	}
	if info, err := f.Stat(); err == nil && info.Mode().IsRegular() {
		req.ContentLength = info.Size()
	}
	req.Body = f
	return nil
}

// inspectMatchBody runs the offline inspectors on the request the rules evaluated.
func inspectMatchBody(source string, req *http.Request, policy filter.PolicyConfig, mutation filter.MutationOptions, ruleDecision filter.Action) *matchBody {
	if source == "-" {
		source = "stdin"
	}
	out := &matchBody{Source: source}
	if ruleDecision != filter.ActionAllow {
		out.Decision = matchBodySkipped
		out.Note = "the rule decision stopped the request before body inspection"
		return out
	}
	result := filter.InspectBodyOffline(nil, req, policy, mutation)

	out.NotEvaluated = result.NotEvaluated
	switch {
	case !result.Inspected && len(result.NotEvaluated) > 0:
		out.Decision = matchBodyNoCheck
		out.Note = "no body inspector ran"
	case !result.Inspected:
		out.Decision = matchBodyNoCheck
		out.Note = "no request-body inspector covers this method and path"
	case result.Denied:
		out.Decision = matchBodyDeny
		out.Reason = result.Reason
		out.ReasonCode = result.ReasonCode
		out.Status = result.Status
		out.Hard = result.Hard
	default:
		out.Decision = matchBodyAllow
	}
	return out
}

// matchOverLimit says the create would be held for approval over a limit.
type matchOverLimit struct {
	Held bool `json:"held"`
	// Refused is the reason the normal limits give, which is also what the
	// client is told if the request can't be held.
	Refused string `json:"refused"`
}

// explainMatchOverLimit runs the two inspection passes the proxy runs under a
// rule with over_limit. It leaves the sample on req for the caller to read.
func explainMatchOverLimit(req *http.Request, maxBody int64, over *config.OverLimitConfig, policy filter.PolicyConfig, mutation filter.MutationOptions) *matchOverLimit {
	if req.Body == nil {
		return nil
	}
	sample, err := io.ReadAll(io.LimitReader(req.Body, maxBody+1))
	req.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(sample), req.Body), req.Body}
	if err != nil || int64(len(sample)) > maxBody {
		return nil
	}
	inspect := func(cfg filter.PolicyConfig) filter.OfflineBodyResult {
		pass := req.Clone(req.Context())
		pass.Body = io.NopCloser(bytes.NewReader(sample))
		pass.ContentLength = int64(len(sample))
		return filter.InspectBodyOffline(nil, pass, cfg, mutation)
	}
	normal := inspect(policy)
	if !normal.OverLimitEligible() || inspect(over.ToFilter().Widen(policy)).Denied {
		return nil
	}
	return &matchOverLimit{Held: true, Refused: normal.Reason}
}

func writeMatchOverLimit(w io.Writer, label func(string) string, over *matchOverLimit) {
	if over == nil {
		return
	}
	fmt.Fprintf(w, "%s the create would be held for operator approval; the normal limits refuse it: %s\n", label("Over limit:"), over.Refused)
}

func writeMatchBody(w io.Writer, label func(string) string, b *matchBody) {
	if b == nil {
		return
	}
	fmt.Fprintf(w, "%s %s\n", label("Body:"), b.Source)
	line := b.Decision
	if b.Reason != "" {
		line += ": " + b.Reason
	}
	if b.ReasonCode != "" {
		line += " (" + b.ReasonCode + ")"
	}
	fmt.Fprintf(w, "%s %s\n", label("Body decision:"), line)
	if b.Note != "" {
		fmt.Fprintf(w, "%s %s\n", label(""), b.Note)
	}
	for _, note := range b.NotEvaluated {
		fmt.Fprintf(w, "%s %s\n", label("Not evaluated:"), note)
	}
}
