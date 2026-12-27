package cmd

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

const fromEnvExample = "docker run --rm --env-file old.env ghcr.io/codeswhat/sockguard policy from-env > sockguard.yaml"

// fromEnvComments explains the settings that widen what a client can do.
var fromEnvComments = map[string]string{
	"insecure_allow_body_blind_writes":                   "permits writes Sockguard can't inspect or has no allowlist for, such as exec with any command",
	"insecure_allow_read_exfiltration":                   "permits reading container files, logs, process lists and images, and pushing images, where the rules allow",
	"insecure_accept_opaque_buildkit_tunnels":            "permits the BuildKit /session and /grpc tunnels, whose contents Sockguard can't inspect",
	"request_body.container_remove.allow_force":          "permits force removal of running containers",
	"request_body.container_remove.allow_remove_volumes": "permits removing a container's anonymous volumes with it",
	"request_body.container_remove.allow_remove_links":   "permits removing legacy container links",
}

var policyFromEnvCmd = &cobra.Command{
	Use:   "from-env",
	Short: "Print the YAML config equivalent to the Tecnativa or LinuxServer variables",
	Long: `Read the Tecnativa or LinuxServer docker-socket-proxy variables from the
process environment and print the equivalent YAML config to stdout.

No config file is read and no connection is made. SOCKGUARD_* variables are not
converted. Where the generated rules need an insecure acknowledgment for
Sockguard to start, the file has it commented out, with what it permits, and
stderr says so. Sockguard won't start until you turn it on or narrow the rules.

Example:
  ` + fromEnvExample,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runPolicyFromEnv,
}

func init() {
	policyCmd.AddCommand(policyFromEnvCmd)
}

func runPolicyFromEnv(cmd *cobra.Command, _ []string) error {
	errOut := cmd.ErrOrStderr()

	// ApplyCompat's and the unmapped-variable warnings, without the variable
	// values they can carry.
	logger := slog.New(slog.NewTextHandler(errOut, &slog.HandlerOptions{
		Level: slog.LevelWarn,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey || a.Key == "value" {
				return slog.Attr{}
			}
			return a
		},
	}))

	conv, err := config.ConvertCompatEnvironment(logger)
	if err != nil {
		return err
	}
	settings, err := config.ChangedSettings(conv.Defaults, conv.Config)
	if err != nil {
		return err
	}
	if conv.Flavor == "" && len(settings) == 0 {
		if set := slices.Concat(conv.Variables, conv.Unmapped); len(set) > 0 {
			return fmt.Errorf("nothing to convert: %s set, but no setting differs from the defaults", strings.Join(set, ", "))
		}
		return errors.New("no compat variables are set, so there is nothing to convert. Example: " + fromEnvExample)
	}
	// Checked here because the validation error would print the value.
	if !config.ValidLogLevel(conv.Config.Log.Level) {
		return errors.New("LOG_LEVEL isn't a level Sockguard accepts (debug, info, warn or error), so nothing was printed")
	}

	//nolint:staticcheck // SA1019: the deprecated setting is what GRPC and SESSION generate
	if conv.Config.InsecureAcceptOpaqueBuildkitTunnels {
		if err := checkBuildkitMediationConflict(); err != nil {
			return err
		}
	}

	needed, err := requiredAcknowledgments(conv.Config)
	if err != nil {
		return err
	}
	if settings, err = config.ChangedSettings(conv.Defaults, conv.Config); err != nil {
		return err
	}

	out := renderFromEnv(conv, settings, needed)

	// Nothing is printed that doesn't load, doesn't read back as what was
	// converted, or would still be refused once the acknowledgments it leaves
	// off are turned on.
	if _, err := config.LoadBytes([]byte(out)); err != nil {
		return fmt.Errorf("generated config does not load: %w", err)
	}
	acknowledged, err := config.LoadBytes([]byte(uncommentSettings(out, needed)))
	if err != nil {
		return fmt.Errorf("generated config does not load: %w", err)
	}
	if fields := differingFields(conv.Config, acknowledged); len(fields) > 0 {
		return fmt.Errorf("generated config doesn't read back as converted (%s), so nothing was printed", strings.Join(fields, ", "))
	}
	if _, err := validateAndCompileRules(acknowledged); err != nil {
		return fmt.Errorf("generated config does not validate: %w", err)
	}

	if _, err := io.WriteString(cmd.OutOrStdout(), out); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	for _, key := range needed {
		variable := "SOCKGUARD_" + strings.ToUpper(key)
		if on, err := strconv.ParseBool(os.Getenv(variable)); err == nil && on {
			fmt.Fprintf(errOut, "%s is off in this file. %s covers it while it's set.\n", key, variable)
			continue
		}
		fmt.Fprintf(errOut, "%s is off in this file. Sockguard won't start until you turn it on or narrow the rules.\n", key)
	}
	for _, alias := range [][2]string{{"SOCKET_PATH", "SOCKGUARD_UPSTREAM_SOCKET"}, {"LOG_LEVEL", "SOCKGUARD_LOG_LEVEL"}} {
		_, overridden := os.LookupEnv(alias[1])
		if overridden && strings.TrimSpace(os.Getenv(alias[0])) != "" {
			fmt.Fprintf(errOut, "%s was converted. %s still wins over the file while set.\n", alias[0], alias[1])
		}
	}
	if names := sockguardEnvNames(os.Environ()); len(names) > 0 {
		fmt.Fprintf(errOut, "Not converted, and still applied over the file while set: %s\n", strings.Join(names, ", "))
	}
	return nil
}

// checkBuildkitMediationConflict fails when SOCKGUARD_* variables configure
// BuildKit mediation. The variables alone start, because startup then skips the
// tunnel acknowledgment, but the file would set it and be refused beside them.
func checkBuildkitMediationConflict() error {
	names, err := config.EnvironmentBuildkitMediation()
	if err != nil {
		// The load error can carry a value, so it isn't wrapped.
		return errors.New("the SOCKGUARD_* variables don't load, so they can't be checked against the BuildKit tunnel setting and nothing was printed. Unset them for the conversion")
	}
	if len(names) > 0 {
		return fmt.Errorf("%s configure BuildKit mediation, which can't be combined with the insecure_accept_opaque_buildkit_tunnels the file would set, so nothing was printed. Unset them for the conversion, or move those settings into the file by hand in place of that line", strings.Join(names, ", "))
	}
	return nil
}

// differingFields names the exported Config fields that differ between a and b.
func differingFields(a, b *config.Config) []string {
	x, y := reflect.ValueOf(*a), reflect.ValueOf(*b)
	var fields []string
	for i := 0; i < x.NumField(); i++ {
		field := x.Type().Field(i)
		if field.IsExported() && !reflect.DeepEqual(x.Field(i).Interface(), y.Field(i).Interface()) {
			fields = append(fields, field.Name)
		}
	}
	return fields
}

// requiredAcknowledgments returns the insecure acknowledgments the startup
// checks require for cfg's rules that the variables don't set, and turns them on
// in cfg. Compat mode is not exempt from these checks: with the variables alone,
// Sockguard refuses to start. The file leaves them for a person to turn on.
func requiredAcknowledgments(cfg *config.Config) ([]string, error) {
	compiled, err := compileConfiguredRules(cfg.Rules)
	if err != nil {
		return nil, err
	}
	var needed []string
	if validateBodyBlindWriteRules(cfg, compiled) != nil {
		cfg.InsecureAllowBodyBlindWrites = true
		needed = append(needed, "insecure_allow_body_blind_writes")
	}
	if validateReadExfiltrationRules(cfg, compiled) != nil {
		cfg.InsecureAllowReadExfiltration = true
		needed = append(needed, "insecure_allow_read_exfiltration")
	}
	return needed, nil
}

// uncommentSettings turns on the settings renderFromEnv left commented out.
func uncommentSettings(out string, keys []string) string {
	for _, key := range keys {
		out = strings.Replace(out, "\n#"+key+": true\n", "\n"+key+": true\n", 1)
	}
	return out
}

// renderFromEnv writes the config file. The keys in off are top-level settings
// written commented out.
func renderFromEnv(conv *config.CompatConversion, settings []config.Setting, off []string) string {
	var b strings.Builder
	b.WriteString("# Generated by sockguard policy from-env.\n")
	if conv.Flavor != "" {
		fmt.Fprintf(&b, "# Flavor: %s\n", conv.Flavor)
	}
	fmt.Fprintf(&b, "# Read from: %s\n", strings.Join(conv.Variables, ", "))
	b.WriteString("# Remove those variables once this file is in use.\n\n")

	var open []string
	for _, setting := range settings {
		parts := strings.Split(setting.Key, ".")
		parents := parts[:len(parts)-1]
		same := 0
		for same < len(open) && same < len(parents) && open[same] == parents[same] {
			same++
		}
		for i := same; i < len(parents); i++ {
			fmt.Fprintf(&b, "%s%s:\n", strings.Repeat("  ", i), parents[i])
		}
		open = parents

		value := fmt.Sprintf("%v", setting.Value)
		if s, ok := setting.Value.(string); ok {
			value = fmt.Sprintf("%q", s)
		}
		comment, ok := fromEnvComments[setting.Key]
		if slices.Contains(off, setting.Key) {
			b.WriteString("# Sockguard won't start with the rules below until this is on.\n")
			fmt.Fprintf(&b, "# It %s.\n", comment)
			b.WriteString("# Turn it on, or narrow the rules.\n")
			fmt.Fprintf(&b, "#%s: %s\n", setting.Key, value)
			continue
		}
		if !ok && strings.Contains(setting.Key, "insecure_") {
			comment, ok = "insecure setting, review before use", true
		}
		if ok {
			comment = " # " + comment
		}
		fmt.Fprintf(&b, "%s%s: %s%s\n", strings.Repeat("  ", len(parents)), parts[len(parts)-1], value, comment)
	}

	if conv.Flavor == "" {
		return b.String()
	}
	b.WriteString("rules:\n")
	for _, rule := range conv.Config.Rules {
		fmt.Fprintf(&b, "  - match: { method: %q, path: %q }\n", rule.Match.Method, rule.Match.Path)
		fmt.Fprintf(&b, "    action: %s\n", rule.Action)
		if rule.Reason != "" {
			fmt.Fprintf(&b, "    reason: %q\n", rule.Reason)
		}
	}
	return b.String()
}

// sockguardEnvNames returns the names, never the values, of the SOCKGUARD_*
// variables in environ.
func sockguardEnvNames(environ []string) []string {
	var names []string
	for _, entry := range environ {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "SOCKGUARD_") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}
