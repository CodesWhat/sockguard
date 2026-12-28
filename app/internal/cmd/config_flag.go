package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

// defaultsNotice follows a config path that no file was found at.
const defaultsNotice = "not found, using built-in defaults"

// describeConfig names the config a command ran with.
func describeConfig(path string, notFound bool) string {
	if notFound {
		return path + " " + defaultsNotice
	}
	return path
}

// wrapOnce adds prefix to err unless its message already starts with it.
func wrapOnce(prefix string, err error) error {
	if strings.HasPrefix(err.Error(), prefix) {
		return err
	}
	return fmt.Errorf("%s: %w", prefix, err)
}

func requireExplicitConfigFile(cmd *cobra.Command, configPath string) error {
	flag := cmd.Flag("config")
	if flag == nil && cmd.Root() != nil {
		flag = cmd.Root().Flag("config")
	}
	if flag == nil || !flag.Changed {
		return nil
	}

	if strings.TrimSpace(configPath) == "" {
		return fmt.Errorf("config file path cannot be empty")
	}

	if _, err := os.Stat(configPath); err != nil {
		return fmt.Errorf("config file: %w", err)
	}
	return nil
}
