package cmd

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

var cfgFile string

var rootCmd = &cobra.Command{
	Use:   "sockguard",
	Short: "Docker socket proxy. Control what gets through.",
	Long: `Sockguard is a Docker socket proxy that filters API requests
by HTTP method and path. It inspects request bodies when a route policy
or rule requires it.

Only explicitly allowed requests reach the Docker daemon.
Running sockguard without a subcommand starts the proxy (sockguard serve).`,
	RunE: func(cmd *cobra.Command, args []string) error {
		// Only arguments after "--" get this far.
		if err := noStrayArgs(cmd, args); err != nil {
			return usageError{err}
		}
		return serveCmd.RunE(cmd, args)
	},
}

func init() {
	registerRootFlags(rootCmd, &cfgFile, defaultConfigPath)
	// Silencing the root silences every command. Execute prints the help
	// hint for flag and argument mistakes instead of the usage text.
	rootCmd.SilenceUsage = true
	rootCmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return usageError{err} })
}

const defaultConfigPath = "/etc/sockguard/sockguard.yaml"

// registerRootFlags adds the flags every command shares. healthcheck registers
// them on a fresh command to read serve's arguments.
func registerRootFlags(cmd *cobra.Command, configPath *string, defaultPath string) {
	cmd.PersistentFlags().StringVarP(configPath, "config", "c", defaultPath, "config file path (an explicit path must exist)")
	cmd.PersistentFlags().String("policy-bundle-trust-config", "", "out-of-band signed-policy trust config path")
}

// printCommandHelp is the RunE of a command that only groups subcommands. Being
// runnable is what makes cobra check its arguments.
func printCommandHelp(cmd *cobra.Command, _ []string) error {
	return cmd.Help()
}

// usageError marks a flag or argument mistake.
type usageError struct{ error }

func (e usageError) Unwrap() error { return e.error }

func usageErrorf(format string, args ...any) error {
	return usageError{fmt.Errorf(format, args...)}
}

// noStrayArgs refuses positional arguments, naming the first one.
func noStrayArgs(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	arg := args[0]
	message := fmt.Sprintf("unexpected argument %q: %s takes no arguments", arg, cmd.CommandPath())
	if looksLikePath(arg) {
		message += ". To use it as the config file, pass -c " + arg
	}
	return errors.New(message)
}

func looksLikePath(arg string) bool {
	switch strings.ToLower(filepath.Ext(arg)) {
	case ".yaml", ".yml":
		return true
	}
	return strings.ContainsRune(arg, filepath.Separator)
}

// isUsageMistake says whether err came from how the command was typed. Cobra
// has no hook for missing required flags or bad arguments, so those are asked
// again.
func isUsageMistake(cmd *cobra.Command, err error) bool {
	// healthcheck prints its own errors and hint.
	if cmd.SilenceErrors {
		return false
	}
	var usage usageError
	return errors.As(err, &usage) ||
		cmd.ValidateArgs(cmd.Flags().Args()) != nil ||
		cmd.ValidateRequiredFlags() != nil ||
		cmd.ValidateFlagGroups() != nil
}

func printHelpHint(cmd *cobra.Command) {
	cmd.PrintErrf("Run '%s --help' for usage.\n", cmd.CommandPath())
}

// Execute runs the root command.
func Execute() error {
	cmd, err := rootCmd.ExecuteC()
	if err != nil && isUsageMistake(cmd, err) {
		printHelpHint(cmd)
	}
	return err
}
