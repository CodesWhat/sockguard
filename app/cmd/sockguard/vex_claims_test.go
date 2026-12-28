package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// sockguard.openvex.json tells scanners these vulnerabilities don't apply
// because the affected packages aren't in the binary. Each entry lists those
// packages, including anything below them.
var vexAbsentPackages = map[string]string{
	"GO-2026-4610": "github.com/docker/cli/cli-plugins/manager",
	"GO-2026-5932": "golang.org/x/crypto/openpgp",
}

func TestVEXClaimsMatchTheBinary(t *testing.T) {
	raw, err := os.ReadFile("../../../sockguard.openvex.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Statements []struct {
			Vulnerability struct {
				Name string `json:"name"`
			} `json:"vulnerability"`
			Status        string `json:"status"`
			Justification string `json:"justification"`
		} `json:"statements"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}

	// Every platform in app/.goreleaser.yaml, plus the linux/arm/v7 image.
	for _, platform := range []string{"linux/amd64", "linux/arm64", "linux/arm", "linux/riscv64", "darwin/amd64", "darwin/arm64"} {
		goos, goarch, _ := strings.Cut(platform, "/")
		cmd := exec.Command("go", "list", "-deps", ".")
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list for %s: %v", platform, err)
		}
		deps := strings.Fields(string(out))
		if len(deps) < 100 {
			t.Fatalf("go list for %s returned %d packages", platform, len(deps))
		}
		for id, absent := range vexAbsentPackages {
			for _, dep := range deps {
				if dep == absent || strings.HasPrefix(dep, absent+"/") {
					t.Errorf("%s: %s links %s, so sockguard.openvex.json is wrong", id, platform, dep)
				}
			}
		}
	}

	if len(doc.Statements) != len(vexAbsentPackages) {
		t.Errorf("%d statements, %d checked here", len(doc.Statements), len(vexAbsentPackages))
	}
	for _, s := range doc.Statements {
		if vexAbsentPackages[s.Vulnerability.Name] == "" {
			t.Errorf("%s has no package check here", s.Vulnerability.Name)
		}
		if s.Status != "not_affected" || s.Justification != "vulnerable_code_not_present" {
			t.Errorf("%s: %s, %s isn't what this test proves", s.Vulnerability.Name, s.Status, s.Justification)
		}
	}
}
