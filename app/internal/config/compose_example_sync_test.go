package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestTraefikComposeReadmeDescribesBundledPresetParity(t *testing.T) {
	readmePath := filepath.Join("..", "..", "..", "examples", "compose", "traefik", "README.md")
	contents, err := os.ReadFile(readmePath)
	if err != nil {
		t.Fatalf("read %s: %v", readmePath, err)
	}
	text := string(contents)
	if strings.Contains(text, "Tighter than bundled preset") {
		t.Fatal("Traefik compose README still claims the example is tighter than the matching bundled preset")
	}
	if !strings.Contains(text, "Matches bundled preset") {
		t.Fatal("Traefik compose README does not state that the example matches the bundled preset")
	}
}

func TestTraefikComposeHeaderDescribesBundledPresetParity(t *testing.T) {
	composePath := filepath.Join("..", "..", "..", "examples", "compose", "traefik", "docker-compose.yml")
	contents, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("read %s: %v", composePath, err)
	}
	text := string(contents)
	if strings.Contains(text, "present in the bundled preset") {
		t.Fatal("Traefik compose header still claims the bundled preset carries the read-exfiltration acknowledgment")
	}
	if !strings.Contains(text, "matches the bundled preset") {
		t.Fatal("Traefik compose header does not state that its policy matches the bundled preset")
	}
}

// TestComposeExamplesInSyncWithCanonicalPresets guards every hand-maintained
// examples/compose/*/sockguard.yaml copy against drift from the canonical
// preset it mirrors. Each example's header says "update both files together";
// a copy that silently diverges ships a broken example. This bit github-actions-runner
// and gitlab-runner concretely: both example copies were missing
// insecure_allow_body_blind_writes / insecure_allow_read_exfiltration that
// the canonical presets carry, so `sockguard serve --config <example>`
// failed startup validation and `docker compose up` crash-looped — with no
// test catching it because only drydock and portwing had a sync guard.
//
// Add a new entry here whenever a new examples/compose/*/sockguard.yaml is
// introduced as a copy of an app/configs/*.yaml preset, so future drift is
// caught automatically instead of requiring a bespoke test per example.
//
// The connection envelope (upstream/log/health) and YAML comments are
// allowed to differ between canonical and example — only the
// security-relevant policy (rules, request-body inspection, response
// redaction, and the insecure_* acknowledgment flags) must stay in
// lockstep.
func TestComposeExamplesInSyncWithCanonicalPresets(t *testing.T) {
	cases := []struct {
		name      string
		canonical string
		example   string
	}{
		{
			name:      "drydock",
			canonical: filepath.Join("..", "..", "configs", "drydock.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "drydock", "sockguard.yaml"),
		},
		{
			name:      "cis-docker-benchmark",
			canonical: filepath.Join("..", "..", "configs", "cis-docker-benchmark.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "cis-docker-benchmark", "sockguard.yaml"),
		},
		{
			name:      "traefik",
			canonical: filepath.Join("..", "..", "configs", "traefik.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "traefik", "sockguard.yaml"),
		},
		{
			// The compose example directory runs Portwing standalone against
			// the shared docker.sock (no nested compose stack of its own —
			// see examples/compose/portwing/docker-compose.yml), so
			// portwing.yaml is the correct comparison target, not
			// portwing-with-compose.yaml.
			name:      "portwing",
			canonical: filepath.Join("..", "..", "configs", "portwing.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "portwing", "sockguard.yaml"),
		},
		{
			name:      "watchtower",
			canonical: filepath.Join("..", "..", "configs", "watchtower.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "watchtower", "sockguard.yaml"),
		},
		{
			name:      "portainer",
			canonical: filepath.Join("..", "..", "configs", "portainer.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "portainer", "sockguard.yaml"),
		},
		{
			name:      "homepage",
			canonical: filepath.Join("..", "..", "configs", "homepage.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "homepage", "sockguard.yaml"),
		},
		{
			name:      "homarr",
			canonical: filepath.Join("..", "..", "configs", "homarr.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "homarr", "sockguard.yaml"),
		},
		{
			name:      "dozzle",
			canonical: filepath.Join("..", "..", "configs", "dozzle.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "dozzle", "sockguard.yaml"),
		},
		{
			name:      "uptime-kuma",
			canonical: filepath.Join("..", "..", "configs", "uptime-kuma.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "uptime-kuma", "sockguard.yaml"),
		},
		{
			name:      "beszel",
			canonical: filepath.Join("..", "..", "configs", "beszel.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "beszel", "sockguard.yaml"),
		},
		{
			name:      "arcane",
			canonical: filepath.Join("..", "..", "configs", "arcane.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "arcane", "sockguard.yaml"),
		},
		{
			name:      "dockge",
			canonical: filepath.Join("..", "..", "configs", "dockge.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "dockge", "sockguard.yaml"),
		},
		{
			name:      "komodo",
			canonical: filepath.Join("..", "..", "configs", "komodo.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "komodo", "sockguard.yaml"),
		},
		{
			name:      "jenkins",
			canonical: filepath.Join("..", "..", "configs", "jenkins.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "jenkins", "sockguard.yaml"),
		},
		{
			name:      "woodpecker",
			canonical: filepath.Join("..", "..", "configs", "woodpecker.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "woodpecker", "sockguard.yaml"),
		},
		{
			name:      "diun",
			canonical: filepath.Join("..", "..", "configs", "diun.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "diun", "sockguard.yaml"),
		},
		{
			name:      "autoheal",
			canonical: filepath.Join("..", "..", "configs", "autoheal.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "autoheal", "sockguard.yaml"),
		},
		{
			name:      "github-actions-runner",
			canonical: filepath.Join("..", "..", "configs", "github-actions-runner.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "github-actions-runner", "sockguard.yaml"),
		},
		{
			name:      "gitlab-runner",
			canonical: filepath.Join("..", "..", "configs", "gitlab-runner.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "gitlab-runner", "sockguard.yaml"),
		},
		{
			// examples/compose/tri-tool/sockguard.yaml is a third hand-copy
			// of app/configs/portwing.yaml (the tri-tool stack runs sockguard
			// -> Portwing -> drydock with the plain, no-exec Portwing
			// preset), independent of examples/compose/portwing/sockguard.yaml.
			name:      "tri-tool (portwing leg)",
			canonical: filepath.Join("..", "..", "configs", "portwing.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "tri-tool", "sockguard.yaml"),
		},
		{
			// examples/compose/tri-tool/sockguard-with-exec.yaml is the
			// Edge-Mode + exec variant's hand-copy of
			// app/configs/portwing-with-exec.yaml, paired with
			// docker-compose.edge-exec.yml instead of docker-compose.yml.
			name:      "tri-tool (portwing-with-exec leg)",
			canonical: filepath.Join("..", "..", "configs", "portwing-with-exec.yaml"),
			example:   filepath.Join("..", "..", "..", "examples", "compose", "tri-tool", "sockguard-with-exec.yaml"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			canonical, err := Load(tc.canonical)
			if err != nil {
				t.Fatalf("load canonical %s: %v", tc.canonical, err)
			}
			example, err := Load(tc.example)
			if err != nil {
				t.Fatalf("load example %s: %v", tc.example, err)
			}

			if !reflect.DeepEqual(canonical.Rules, example.Rules) {
				t.Errorf("rules drifted between %s and %s\n canonical: %+v\n example:   %+v",
					tc.canonical, tc.example, canonical.Rules, example.Rules)
			}
			if !reflect.DeepEqual(canonical.RequestBody, example.RequestBody) {
				t.Errorf("request_body drifted between %s and %s\n canonical: %+v\n example:   %+v",
					tc.canonical, tc.example, canonical.RequestBody, example.RequestBody)
			}
			if !reflect.DeepEqual(canonical.Response, example.Response) {
				t.Errorf("response policy drifted between %s and %s\n canonical: %+v\n example:   %+v",
					tc.canonical, tc.example, canonical.Response, example.Response)
			}
			// Load applies SOCKGUARD_* overrides, which can make both sides
			// agree; compare the files' own ownership values.
			canonicalFileOwnership := ownershipFromFile(t, tc.canonical)
			exampleFileOwnership := ownershipFromFile(t, tc.example)
			if !reflect.DeepEqual(canonicalFileOwnership, exampleFileOwnership) {
				t.Errorf("ownership drifted between %s and %s\n canonical: %+v\n example:   %+v",
					tc.canonical, tc.example, canonicalFileOwnership, exampleFileOwnership)
			}
			if canonical.InsecureAllowBodyBlindWrites != example.InsecureAllowBodyBlindWrites {
				t.Errorf("insecure_allow_body_blind_writes drifted between %s (%v) and %s (%v)",
					tc.canonical, canonical.InsecureAllowBodyBlindWrites, tc.example, example.InsecureAllowBodyBlindWrites)
			}
			if canonical.InsecureAllowReadExfiltration != example.InsecureAllowReadExfiltration {
				t.Errorf("insecure_allow_read_exfiltration drifted between %s (%v) and %s (%v)",
					tc.canonical, canonical.InsecureAllowReadExfiltration, tc.example, example.InsecureAllowReadExfiltration)
			}
		})
	}
}

// ownershipFromFile parses one config file without the environment overlay.
func ownershipFromFile(t *testing.T, path string) OwnershipConfig {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	cfg, err := LoadBytes(data)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return cfg.Ownership
}
