package cmd

import (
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

// offlinePolicyConfig takes the policy config the proxy would build for the
// selected scope and strips what only a live daemon can answer. The blind-write
// and image-load settings are wired the way serve wires them; the exec
// inspectors' daemon lookups stay unset, and InspectBodyOffline reports them.
func offlinePolicyConfig(cfg *config.Config, policy filter.PolicyConfig) filter.PolicyConfig {
	policy = attachRuntimeInspectors(cfg, nil, policy)
	policy.Exec.InspectTarget = nil
	policy.Exec.InspectStart = nil
	policy.Exec.InspectStartLibpod = nil
	return policy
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
