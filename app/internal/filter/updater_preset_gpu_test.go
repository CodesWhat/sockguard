package filter_test

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// TestUpdaterPresetGPUOptIn holds every preset that creates or recreates user
// containers to refusing a docker run --gpus all create as shipped, and to
// admitting it, and a Compose GPU reservation, once the preset's own commented
// block is uncommented.
func TestUpdaterPresetGPUOptIn(t *testing.T) {
	body := func(driver string) string {
		return `{"Image":"x","HostConfig":{"DeviceRequests":[{"Driver":"` + driver + `","Count":-1,"DeviceIDs":null,"Capabilities":[["gpu"]],"Options":{}}]}}`
	}
	for _, preset := range []string{
		"drydock.yaml",
		"drydock-with-build.yaml",
		"drydock-with-compose.yaml",
		"drydock-with-mediated-build.yaml",
		"drydock-with-selfupdate.yaml",
		"portwing.yaml",
		"portwing-with-exec.yaml",
		"portwing-with-compose.yaml",
		"portwing-with-build.yaml",
		"portwing-with-mediated-build.yaml",
		"watchtower.yaml",
		"portainer.yaml",
		"dockge.yaml",
		"arcane-with-management.yaml",
		"komodo-with-deploy.yaml",
	} {
		t.Run(preset, func(t *testing.T) {
			shipped := buildDrydockPresetHandler(t, preset)
			fireDrydockCase(t, shipped, presetCase{"shipped-denies-gpus-all", http.MethodPost, "/containers/create", body(""), false})

			raw, err := os.ReadFile(filepath.Join("..", "..", "configs", preset))
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(string(raw), "\n")
			start := slices.IndexFunc(lines, func(line string) bool { return strings.TrimSpace(line) == "# allowed_device_requests:" })
			if start < 0 {
				t.Fatalf("%s has no commented allowed_device_requests block", preset)
			}
			indent := lines[start][:strings.Index(lines[start], "#")]
			for i := start; i < len(lines) && strings.HasPrefix(lines[i], indent+"# "); i++ {
				lines[i] = indent + strings.TrimPrefix(lines[i], indent+"# ")
			}
			path := filepath.Join(t.TempDir(), preset)
			if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(path)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if err := config.Validate(cfg); err != nil {
				t.Fatalf("Validate: %v", err)
			}
			opted := drydockPresetHandlerFromConfig(t, cfg)
			fireDrydockCase(t, opted, presetCase{"uncommented-allows-gpus-all", http.MethodPost, "/containers/create", body(""), true})
			composeNvidia := `{"Image":"x","HostConfig":{"DeviceRequests":[{"Driver":"nvidia","Count":1,"Capabilities":[["gpu"]]}]}}`
			fireDrydockCase(t, opted, presetCase{"uncommented-allows-compose-nvidia", http.MethodPost, "/containers/create", composeNvidia, true})
			fireDrydockCase(t, opted, presetCase{"uncommented-denies-other-driver", http.MethodPost, "/containers/create", body("amd"), false})
			foreignCDI := `{"Image":"x","HostConfig":{"DeviceRequests":[{"Driver":"","Count":0,"DeviceIDs":["vendor.com/disk=all"],"Capabilities":[["gpu"]]}]}}`
			fireDrydockCase(t, opted, presetCase{"uncommented-denies-foreign-cdi-id", http.MethodPost, "/containers/create", foreignCDI, false})
			namedForeignCDI := strings.Replace(foreignCDI, `"Driver":""`, `"Driver":"nvidia"`, 1)
			fireDrydockCase(t, opted, presetCase{"uncommented-denies-named-foreign-cdi-id", http.MethodPost, "/containers/create", namedForeignCDI, false})
		})
	}
}
