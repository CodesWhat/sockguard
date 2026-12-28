package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyOutputAliasKeepsTheSameReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "invalid.yaml")
	if err := os.WriteFile(path, []byte("rules: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	legacy, _, legacyErr := runCLI(t, "", "verify", "-c", path, "--json")
	alias, _, aliasErr := runCLI(t, "", "verify", "-c", path, "-o", "json")
	if legacyErr == nil || aliasErr == nil || !json.Valid([]byte(alias)) || alias != legacy {
		t.Fatalf("legacy: %q, %v\nalias: %q, %v", legacy, legacyErr, alias, aliasErr)
	}
}

func TestCLIRejectsInvalidOrConflictingOutputFormats(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"invalid verify format", []string{"verify", "-o", "yaml"}, "unsupported --output value"},
		{"legacy false conflicts", []string{"verify", "--json=false", "-o", "json"}, "select different formats"},
		{"legacy true conflicts", []string{"approvals", "list", "--json", "--output", "text"}, "select different formats"},
		{"invalid show format", []string{"approvals", "show", "12345678", "-o", ""}, "unsupported --output value"},
		{"credential flag conflict", []string{"credential", "new", "--profile", "ci", "--no-expiry", "--format", "text", "-o", "json"}, "select different formats"},
		{"invalid legacy credential format", []string{"credential", "new", "--profile", "ci", "--no-expiry", "--format", "yaml"}, "unsupported --format value"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, _, err := runCLI(t, "", tt.args...)
			if err == nil || !strings.Contains(err.Error(), tt.want) || stdout != "" {
				t.Fatalf("error = %v, want %q and empty stdout", err, tt.want)
			}
		})
	}
}
