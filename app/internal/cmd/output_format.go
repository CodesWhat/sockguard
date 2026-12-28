package cmd

import "github.com/spf13/cobra"

const (
	outputText = "text"
	outputJSON = "json"
)

func addOutputFormatFlag(cmd *cobra.Command) {
	cmd.Flags().StringP("output", "o", outputText, "output format: text or json")
}

// resolveOutputFormat keeps existing flag spellings and rejects conflicting
// values when both spellings were explicitly used.
func resolveOutputFormat(cmd *cobra.Command, legacyFlag, legacyFormat string) (string, error) {
	if legacyFormat != outputText && legacyFormat != outputJSON {
		return "", usageErrorf("unsupported --%s value (must be text or json)", legacyFlag)
	}
	if !cmd.Flags().Changed("output") {
		return legacyFormat, nil
	}
	output, err := cmd.Flags().GetString("output")
	if err != nil {
		return "", err
	}
	if output != outputText && output != outputJSON {
		return "", usageErrorf("unsupported --output value (must be text or json)")
	}
	if cmd.Flags().Changed(legacyFlag) && output != legacyFormat {
		return "", usageErrorf("--output and --%s select different formats", legacyFlag)
	}
	return output, nil
}

func legacyJSONFormat(asJSON bool) string {
	if asJSON {
		return outputJSON
	}
	return outputText
}
