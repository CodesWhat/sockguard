package cmd

import (
	"encoding/json"
	"fmt"
	"runtime"

	"github.com/spf13/cobra"

	"github.com/codeswhat/sockguard/v3/app/internal/ui"
	"github.com/codeswhat/sockguard/v3/app/internal/version"
)

var versionOutput string

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version information",
	Args:  cobra.NoArgs,
	RunE:  runVersion,
}

func init() {
	rootCmd.AddCommand(versionCmd)
	versionCmd.Flags().StringVarP(&versionOutput, "output", "o", "text", "output format: text or json")
}

// versionInfo is the JSON form of the version output.
type versionInfo struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Built   string `json:"built"`
	Go      string `json:"go"`
}

func runVersion(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()
	switch versionOutput {
	case "text":
		p := ui.New(out)
		fmt.Fprintf(out, "  %s %s\n", p.Bold("sockguard"), p.Dim(version.Version))
		fmt.Fprintf(out, "  %s  %s\n", p.Dim("commit"), shortCommit(version.Commit))
		fmt.Fprintf(out, "  %s  %s\n", p.Dim("built "), version.BuildDate)
		fmt.Fprintf(out, "  %s  %s\n", p.Dim("go    "), runtime.Version())
		return nil
	case "json":
		enc := json.NewEncoder(out)
		enc.SetEscapeHTML(false)
		return enc.Encode(versionInfo{version.Version, version.Commit, version.BuildDate, runtime.Version()})
	default:
		return usageErrorf("unknown output format %q (want text or json)", versionOutput)
	}
}

func shortCommit(c string) string {
	const n = 7
	if len(c) > n {
		return c[:n]
	}
	return c
}
