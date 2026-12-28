package cmd

import (
	"github.com/spf13/cobra"
)

var cfgFile string

var rootCmd = &cobra.Command{
	Use:   "sockguard",
	Short: "Docker socket proxy. Control what gets through.",
	Long: `Sockguard is a Docker socket proxy that filters API requests
by HTTP method and path. It inspects request bodies when a route policy
or rule requires it.

Default-deny posture ensures only explicitly allowed operations
reach the Docker daemon.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return serveCmd.RunE(cmd, args)
	},
}

func init() {
	registerRootFlags(rootCmd, &cfgFile, defaultConfigPath)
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

// Execute runs the root command.
func Execute() error {
	return rootCmd.Execute()
}
