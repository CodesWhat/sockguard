package cmd

import (
	"bytes"
	"strings"
	"testing"
)

func TestCommandGroupsRefuseUnknownSubcommands(t *testing.T) {
	execute := func(args ...string) (string, string, error) {
		var out, errOut bytes.Buffer
		rootCmd.SetOut(&out)
		rootCmd.SetErr(&errOut)
		rootCmd.SetArgs(args)
		defer func() {
			rootCmd.SetOut(nil)
			rootCmd.SetErr(nil)
			rootCmd.SetArgs(nil)
		}()
		err := rootCmd.Execute()
		return out.String(), errOut.String(), err
	}
	for _, group := range []string{"policy", "approvals", "credential", "tls"} {
		stdout, stderr, err := execute(group, "no-such-command")
		if err == nil || stdout != "" || !strings.Contains(stderr, "Error: ") {
			t.Errorf("%s no-such-command: stdout %q, stderr %q, err %v", group, stdout, stderr, err)
		}
		stdout, _, err = execute(group)
		if err != nil || !strings.Contains(stdout, "Available Commands:") {
			t.Errorf("%s: stdout %q, err %v", group, stdout, err)
		}
	}
}
