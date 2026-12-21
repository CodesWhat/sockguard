package compat

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"
)

func TestDockerDependencyBoundary(t *testing.T) {
	const apiTypes = "github.com/docker/docker/api/types"

	t.Run("compat tests only use Docker API types", func(t *testing.T) {
		for _, path := range listDockerDependencies(t, ".", "-test", ".") {
			if path != apiTypes && !strings.HasPrefix(path, apiTypes+"/") {
				t.Errorf("compat tests depend on %s outside %s", path, apiTypes)
			}
		}
	})

	t.Run("proxy excludes the legacy Docker module", func(t *testing.T) {
		if paths := listDockerDependencies(t, "../..", "./app/cmd/sockguard"); len(paths) > 0 {
			t.Errorf("production proxy depends on legacy Docker packages: %s", strings.Join(paths, ", "))
		}
	})
}

func listDockerDependencies(t *testing.T, dir string, packages ...string) []string {
	t.Helper()

	const dockerImports = `{{if .Module}}{{if eq .Module.Path "github.com/docker/docker"}}{{.ImportPath}}{{end}}{{end}}`
	args := append([]string{"list", "-mod=readonly", "-deps", "-f", dockerImports}, packages...)
	cmd := exec.CommandContext(t.Context(), "go", args...)
	cmd.Dir = dir
	cmd.Env = append(cmd.Environ(), "GOWORK=off")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list in %s for %v: %v\n%s", dir, packages, err, stderr.String())
	}
	return strings.Fields(string(output))
}
