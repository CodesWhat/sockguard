package filter_test

import (
	"path/filepath"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// TestPresetExecAllowlistsPinEnv keeps a pinned exec command from being
// bypassed. An empty allowed_env_vars allows any variable, and one such as
// BASH_ENV or LD_PRELOAD can run other code ahead of a listed command.
func TestPresetExecAllowlistsPinEnv(t *testing.T) {
	// Its one allowed command is an interactive shell, so env adds nothing.
	exempt := map[string]bool{"dozzle-with-shell.yaml": true}

	paths, err := filepath.Glob(filepath.Join("..", "..", "configs", "*.yaml"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("list presets: %d found, err %v", len(paths), err)
	}
	pinned := 0
	for _, path := range paths {
		name := filepath.Base(path)
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("load %s: %v", name, err)
		}
		bodies := map[string]config.RequestBodyConfig{"request_body": cfg.RequestBody}
		for _, profile := range cfg.Clients.Profiles {
			bodies["profile "+profile.Name] = profile.RequestBody
		}
		for where, body := range bodies {
			if len(body.Exec.AllowedCommands) == 0 || exempt[name] {
				continue
			}
			pinned++
			if len(body.Exec.AllowedEnvVars) == 0 {
				t.Errorf("%s %s pins exec commands but not allowed_env_vars", name, where)
			}
		}
	}
	if pinned < 4 {
		t.Errorf("checked %d exec allowlists, want at least 4", pinned)
	}
}
