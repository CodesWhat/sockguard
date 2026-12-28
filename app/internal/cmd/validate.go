package cmd

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/ui"
)

var validateCmd = &cobra.Command{
	Use:   "validate",
	Short: "Validate configuration file",
	Long:  "Parse and validate the sockguard configuration file, then print the effective rule set. V3 rejects insecure_skip_tls_verify and DOCKER_TLS without DOCKER_TLS_VERIFY.",
	Args:  cobra.NoArgs,
	RunE:  runValidate,
}

var validateStrict bool

// validateLoadConfig is a seam so tests can observe the single config read.
var validateLoadConfig = config.LoadWithData

func init() {
	validateCmd.Flags().BoolVar(&validateStrict, "strict", false, "exit non-zero when the configuration file has unrecognized keys")
	rootCmd.AddCommand(validateCmd)
}

func runValidate(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()
	errOut := cmd.ErrOrStderr()
	stdoutP := ui.New(out)
	stderrP := ui.New(errOut)

	if err := requireExplicitConfigFile(cmd, cfgFile); err != nil {
		wrapped := fmt.Errorf("config preflight: %w", err)
		printValidationFailure(errOut, stderrP)
		return wrapped
	}

	// validate reads the same SOCKGUARD_* overlay serve does (config.Load
	// below), so it owes the operator the same warning about a variable that
	// overlay ignores — this is the command they run to find out whether
	// their configuration says what they think it says. Warnings go to
	// stderr, leaving the report on stdout intact for anything parsing it.
	warnUnknownEnvVars(slog.New(slog.NewTextHandler(errOut, nil)), cfgFile, os.Environ())

	cfg, loadedBytes, err := validateLoadConfig(cfgFile)
	if err != nil {
		wrapped := fmt.Errorf("config load: %w", err)
		printValidationFailure(errOut, stderrP)
		return wrapped
	}

	// Detection runs on the bytes Load parsed (no second read). It can fail on
	// a file that loads, for example where an environment variable overrides a
	// value of the wrong type. That only warns, except under --strict, which
	// can't pass keys it never checked.
	var unknownKeys []string
	var unknownErr error
	if len(loadedBytes) > 0 {
		unknownKeys, unknownErr = config.UnknownKeysBytes(loadedBytes)
	}
	unknownLogger := slog.New(slog.NewTextHandler(errOut, nil))
	if unknownErr != nil {
		warnUnknownKeysUnchecked(unknownLogger, cfgFile, unknownErr)
	}
	logUnknownKeys(unknownLogger, cfgFile, unknownKeys)

	compatActive := config.ApplyCompat(cfg, discardLogger)

	// A failure prints no header, so it says here what was being checked.
	fail := func() {
		if cfg.FileNotFound() {
			fmt.Fprintf(errOut, "  %s  %s\n", stderrP.Dim("Config  "), describeConfig(cfgFile, true))
		}
		printValidationFailure(errOut, stderrP)
	}

	compiled, err := newServeDeps().validateRules(cfg)
	if err != nil {
		fail()
		return err
	}
	if _, _, err := resolveUpstreamSpecs(cfg, os.LookupEnv, discardLogger); err != nil {
		fail()
		return err
	}
	warnLogger := slog.New(slog.NewTextHandler(errOut, nil))
	warnIfRulesMatchNoKnownRoute(cfg, warnLogger)
	warnIfRulesAdmitDebugOrBuildkitControlRoutes(cfg, warnLogger)
	warnIfCreateAllowedWithResponseRedaction(cfg, warnLogger)
	warnIfProfileDisablesRedaction(cfg, warnLogger)
	warnIfQueryDenyRules(cfg, warnLogger)
	warnIfPingNotAllowed(cfg, warnLogger)
	warnIfHeaderCredentialsExpiring(cfg, warnLogger, time.Now())

	printHeader(out, stdoutP, cfg, compatActive)
	printRules(out, stdoutP, cfg, len(compiled))
	printClientProfiles(out, stdoutP, cfg)
	if validateStrict && unknownErr != nil {
		err := fmt.Errorf("could not check for unrecognized configuration keys (--strict): %w", unknownErr)
		printValidationFailure(errOut, stderrP)
		return err
	}
	if validateStrict && len(unknownKeys) > 0 {
		err := fmt.Errorf("%d unrecognized configuration key(s) (--strict)", len(unknownKeys))
		printValidationFailure(errOut, stderrP)
		return err
	}
	fmt.Fprintf(out, "  %s %s\n", stdoutP.Green(ui.Check), stdoutP.Green("validation passed"))
	return nil
}

func printHeader(out io.Writer, p *ui.Printer, cfg *config.Config, compatActive bool) {
	fmt.Fprintf(out, "  %s  %s\n", p.Dim("Config  "), describeConfig(cfgFile, cfg.FileNotFound()))
	fmt.Fprintf(out, "  %s  %s\n", p.Dim("Listen  "), listenerAddr(cfg))
	fmt.Fprintf(out, "  %s  %s\n", p.Dim("Upstream"), upstreamDisplayFromConfig(cfg))
	if compatActive {
		fmt.Fprintf(out, "  %s  %s\n", p.Dim("Mode    "), "tecnativa compatibility")
	}
	fmt.Fprintln(out)
}

// ruleActionDisplay returns the glyph and padded action label printRules shows
// for a configured rule action. A hold is neither an allow nor a refusal, so it
// gets its own label.
func ruleActionDisplay(p *ui.Printer, action string) (glyph, label string) {
	switch action {
	case "deny":
		return p.Red(ui.Cross), p.Red("deny ")
	case config.RuleActionHold:
		return p.Cyan(ui.Cross), p.Cyan("hold ")
	default:
		return p.Green(ui.Check), p.Green("allow")
	}
}

func printRules(out io.Writer, p *ui.Printer, cfg *config.Config, count int) {
	fmt.Fprintf(out, "  %s\n", p.Bold(fmt.Sprintf("Rules (%d)", count)))
	for _, r := range cfg.Rules {
		glyph, action := ruleActionDisplay(p, r.Action)
		method := r.Match.Method
		if method == "" {
			method = "*"
		}
		fmt.Fprintf(out, "    %s %s  %-6s %s%s%s%s%s\n", glyph, action, method, r.Match.Path, ruleQuerySuffix(r.Match.Query), ruleQueryKeysSuffix(r.Match.QueryKeys), ruleBodySuffix(r.Match.Body), ruleOverLimitSuffix(r.OverLimit))
	}
	fmt.Fprintln(out)
}

// ruleQuerySuffix renders a rule's match.query as " ?signal=USR1|SIGUSR1" for
// the rule listings, or "" when the rule has none.
func ruleQuerySuffix(query map[string][]string) string {
	if q := filter.FormatQuery(query); q != "" {
		return " ?" + q
	}
	return ""
}

// ruleQueryKeysSuffix renders a rule's match.query_keys as
// " query_keys=[all,limit]" for the rule listings, or "" when it is unset.
func ruleQueryKeysSuffix(keys []string) string {
	if k := filter.FormatQueryKeys(keys); k != "" {
		return " query_keys=" + k
	}
	return ""
}

// ruleBodySuffix renders a rule's match.body as " {name=team-app-*}" for the
// rule listings, or "" when the rule has none.
func ruleBodySuffix(body map[string][]string) string {
	if b := filter.FormatBody(body); b != "" {
		return " {" + b + "}"
	}
	return ""
}

// ruleOverLimitSuffix renders a rule's over_limit block as
// " over_limit=[allowed_images,max_pids]", naming the keys it sets, for the
// rule listings, or "" when the rule has none.
func ruleOverLimitSuffix(over *config.OverLimitConfig) string {
	if over == nil {
		return ""
	}
	var keys []string
	for _, key := range []struct {
		name string
		set  bool
	}{
		{"allowed_capabilities", len(over.AllowedCapabilities) > 0},
		{"allowed_images", len(over.AllowedImages) > 0},
		{"max_memory_bytes", over.MaxMemoryBytes != nil},
		{"max_memory_swap_bytes", over.MaxMemorySwapBytes != nil},
		{"max_pids", over.MaxPids != nil},
		{"max_nano_cpus", over.MaxNanoCPUs != nil},
	} {
		if key.set {
			keys = append(keys, key.name)
		}
	}
	return " over_limit=[" + strings.Join(keys, ",") + "]"
}

func printClientProfiles(out io.Writer, p *ui.Printer, cfg *config.Config) {
	if len(cfg.Clients.Profiles) == 0 {
		return
	}

	fmt.Fprintf(out, "  %s\n", p.Bold(fmt.Sprintf("Client Profiles (%d)", len(cfg.Clients.Profiles))))
	for _, profile := range cfg.Clients.Profiles {
		name := profile.Name
		if cfg.Clients.DefaultProfile == profile.Name {
			name += " (default)"
		}
		fmt.Fprintf(out, "    %s\n", p.Bold(name))
		for _, r := range profile.Rules {
			glyph, action := ruleActionDisplay(p, r.Action)
			method := r.Match.Method
			if method == "" {
				method = "*"
			}
			fmt.Fprintf(out, "      %s %s  %-6s %s%s%s%s%s\n", glyph, action, method, r.Match.Path, ruleQuerySuffix(r.Match.Query), ruleQueryKeysSuffix(r.Match.QueryKeys), ruleBodySuffix(r.Match.Body), ruleOverLimitSuffix(r.OverLimit))
		}
	}
	fmt.Fprintln(out)
}

func printValidationFailure(out io.Writer, p *ui.Printer) {
	fmt.Fprintf(out, "  %s %s\n", p.Red(ui.Cross), p.Red("validation failed"))
}
