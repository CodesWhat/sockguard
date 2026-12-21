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
	rootCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "/etc/sockguard/sockguard.yaml", "config file path (an explicit path must exist)")
	rootCmd.PersistentFlags().String("policy-bundle-trust-config", "", "out-of-band signed-policy trust config path")
}

// Execute runs the root command.
func Execute() error {
	return rootCmd.Execute()
}
