package cmd

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/codeswhat/sockguard/v3/app/internal/contract"
)

// contractCLILines lists the commands and flags a script can name. The root
// command is "(root)". Hidden ones, help and completion are left out.
func contractCLILines(root *cobra.Command) []string {
	var lines []string
	var walk func(cmd *cobra.Command, path string)
	walk = func(cmd *cobra.Command, path string) {
		name := path
		if name == "" {
			name = "(root)"
		} else {
			lines = append(lines, "command "+name)
		}
		add := func(flag *pflag.Flag) {
			if flag.Hidden || flag.Name == "help" {
				return
			}
			line := "flag " + name + " --" + flag.Name + " " + flag.Value.Type()
			if flag.Shorthand != "" {
				line += " -" + flag.Shorthand
			}
			lines = append(lines, line)
		}
		cmd.NonInheritedFlags().VisitAll(add)
		cmd.InheritedFlags().VisitAll(add)
		for _, child := range cmd.Commands() {
			if child.Hidden || child.Name() == "help" || child.Name() == "completion" || strings.HasPrefix(child.Name(), "__") {
				continue
			}
			walk(child, strings.TrimSpace(path+" "+child.Name()))
		}
	}
	walk(root, "")
	return lines
}

func TestContractCommandsAndFlags(t *testing.T) {
	lines := contractCLILines(rootCmd)
	for _, anchor := range []string{"command serve", "flag (root) --config string -c", "flag policy suggest --from string"} {
		if !slices.Contains(lines, anchor) {
			t.Errorf("the walk no longer finds %q", anchor)
		}
	}
	if err := contract.Check(filepath.Join("..", "..", ".."), lines, "command", "flag"); err != nil {
		t.Error(err)
	}
}
