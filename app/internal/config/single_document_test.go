package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// singleDocumentLoaders is every way a config body is read: startup and reload
// from a file, LoadBytes (admin validate, policy diff, signed bundles and the
// bundle trust config) and the unknown-key check.
func singleDocumentLoaders(t *testing.T, body string) map[string]error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sockguard.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, loadErr := Load(path)
	_, _, requiredErr := LoadWithDataRequired(path)
	_, bytesErr := LoadBytes([]byte(body))
	_, unknownErr := UnknownKeysBytes([]byte(body))
	return map[string]error{"Load": loadErr, "LoadWithDataRequired": requiredErr, "LoadBytes": bytesErr, "UnknownKeysBytes": unknownErr}
}

func TestConfigRefusesContentAfterFirstDocument(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		line string
	}{
		"leading space on one-line key": {" log: {level: info}\nrules:\n  - match: {path: /x}\n    action: allow\n", "line 2"},
		"leading space on block key":    {"  log:\n    level: info\nrules: []\n", "line 3"},
		"comments before the dedent":    {" log: {level: info}\n\n# rules\n\nrules: []\n", "line 5"},
		"second document":               {"log: {level: info}\n---\nrules: []\n", "line 3"},
		"empty first document":          {"---\n---\nrules: []\n", "line 3"},
		"explicit null second document": {"log: {level: info}\n--- null\n", "line 2"},
		"content after end marker":      {"log: {level: info}\n...\nrules: []\n", "line 3"},
		"after a flow mapping":          {"{log: {level: info}}\nrules: []\n", "line 2"},
		"same line":                     {"{log: {level: info}} rules\n", "line 1"},
		"broken second document":        {"log: {level: info}\n---\nrules: [\n", "yaml:"},
	} {
		t.Run(name, func(t *testing.T) {
			for loader, err := range singleDocumentLoaders(t, tc.body) {
				if err == nil || !strings.Contains(err.Error(), "content after the first YAML document isn't read") ||
					!strings.Contains(err.Error(), tc.line) || !strings.Contains(err.Error(), "leading space") {
					t.Errorf("%s: %v, want trailing content refusal at %s", loader, err, tc.line)
				}
			}
		})
	}
}

func TestConfigAcceptsOneDocument(t *testing.T) {
	for name, body := range map[string]string{
		"empty":             "",
		"comments only":     "# a\n# b\n",
		"leading marker":    "---\nlog: {level: info}\n",
		"trailing end":      "log: {level: info}\n...\n",
		"trailing marker":   "log: {level: info}\n---\n",
		"marker, comment":   "log: {level: info}\n---\n# done\n",
		"end, comment":      "log: {level: info}\n...\n# done\n",
		"trailing comments": "log: {level: info}\n\n# done\n",
		"indented document": "  log:\n    level: info\n",
	} {
		t.Run(name, func(t *testing.T) {
			for loader, err := range singleDocumentLoaders(t, body) {
				if err != nil {
					t.Errorf("%s: %v", loader, err)
				}
			}
		})
	}
}

// Every shipped preset and example config must still load.
func TestShippedConfigsAreOneDocument(t *testing.T) {
	var paths []string
	presets, err := filepath.Glob(filepath.Join("..", "..", "configs", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	paths = append(paths, presets...)
	err = filepath.WalkDir(filepath.Join("..", "..", "..", "examples"), func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Name() == "sockguard.yaml" {
			paths = append(paths, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(presets) == 0 || len(paths) == len(presets) {
		t.Fatalf("found %d presets and %d configs, want both presets and examples", len(presets), len(paths))
	}
	for _, path := range paths {
		if _, err := Load(path); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
}
