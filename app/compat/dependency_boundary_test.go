package compat

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"
)

func TestDockerDependencyBoundary(t *testing.T) {
	const (
		dockerModule = "github.com/docker/docker"
		copiedTypes  = "github.com/codeswhat/sockguard/v3/app/compat/internal/dockerv28"
	)

	t.Run("compat tests exclude the legacy Docker module", func(t *testing.T) {
		for _, dep := range listDependencies(t, ".", "-test", "./...") {
			if dep.module == dockerModule {
				t.Errorf("compat tests depend on %s from %s", dep.path, dockerModule)
			}
		}
	})

	t.Run("proxy excludes the legacy Docker module and its copied types", func(t *testing.T) {
		for _, dep := range listDependencies(t, "../..", "./app/cmd/sockguard") {
			if dep.module == dockerModule {
				t.Errorf("production proxy depends on %s from %s", dep.path, dockerModule)
			}
			if dep.path == copiedTypes || strings.HasPrefix(dep.path, copiedTypes+"/") {
				t.Errorf("production proxy depends on the test-only copy %s", dep.path)
			}
		}
	})
}

type dependency struct{ path, module string }

func listDependencies(t *testing.T, dir string, packages ...string) []dependency {
	t.Helper()

	const format = `{{.ImportPath}}|{{if .Module}}{{.Module.Path}}{{end}}`
	args := append([]string{"list", "-mod=readonly", "-deps", "-f", format}, packages...)
	cmd := exec.CommandContext(t.Context(), "go", args...)
	cmd.Dir = dir
	cmd.Env = append(cmd.Environ(), "GOWORK=off")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list in %s for %v: %v\n%s", dir, packages, err, stderr.String())
	}
	var deps []dependency
	// -test adds variants such as "pkg [pkg.test]", so split on lines.
	for line := range strings.Lines(string(output)) {
		path, module, _ := strings.Cut(strings.TrimSpace(line), "|")
		deps = append(deps, dependency{path: path, module: module})
	}
	return deps
}
