package filter_test

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

// topPsArgsCases covers the ps_args guard on GET /containers/*/top. ps_args
// reaches the daemon host's ps and its `e` flag prints each process's
// environment, so a consumer that sends none must not be able to pass one.
func topPsArgsCases(prefix string) []presetCase {
	top := prefix + "/containers/abc/top"
	return []presetCase{
		{"top-bare-allowed", http.MethodGet, top, "", true},
		{"top-ps-args-e-denied", http.MethodGet, top + "?ps_args=e", "", false},
		{"top-ps-args-aux-denied", http.MethodGet, top + "?ps_args=aux", "", false},
		{"top-ps-args-empty-denied", http.MethodGet, top + "?ps_args=", "", false},
		{"top-ps-args-cased-key-denied", http.MethodGet, top + "?Ps_Args=e", "", false},
		{"top-ps-args-encoded-key-denied", http.MethodGet, top + "?ps%5Fargs=e", "", false},
		{"top-ps-args-duplicate-denied", http.MethodGet, top + "?ps_args=-ef&ps_args=e", "", false},
		{"top-ps-args-with-other-query-denied", http.MethodGet, top + "?stream=0&ps_args=e", "", false},
		{"v-prefixed-top-ps-args-denied", http.MethodGet, "/v1.45" + top + "?ps_args=e", "", false},
	}
}

func TestTopPsArgsDeniedAcrossPresets(t *testing.T) {
	presets := []struct {
		file   string
		prefix []string
	}{
		{"portwing.yaml", []string{""}},
		{"portwing-with-exec.yaml", []string{""}},
		{"portwing-with-compose.yaml", []string{""}},
		{"portwing-with-build.yaml", []string{""}},
		{"portwing-with-mediated-build.yaml", []string{""}},
		{"gitlab-runner.yaml", []string{""}},
		{"podman-readonly.yaml", []string{"", "/libpod"}},
	}
	for _, p := range presets {
		t.Run(p.file, func(t *testing.T) {
			handler := buildDrydockPresetHandler(t, p.file)
			for _, prefix := range p.prefix {
				for _, c := range topPsArgsCases(prefix) {
					if prefix == "/libpod" && c.name == "v-prefixed-top-ps-args-denied" {
						continue
					}
					c.name = prefix + c.name
					fireDrydockCase(t, handler, c)
				}
			}
		})
	}
}

func TestRunnerAndCISPresetsDenyUnmaskedSystemPaths(t *testing.T) {
	for _, file := range []string{"gitlab-runner.yaml", "github-actions-runner.yaml", "cis-docker-benchmark.yaml"} {
		t.Run(file, func(t *testing.T) {
			handler := buildDrydockPresetHandler(t, file)
			// Only the denial rows: the allowed control row depends on each
			// preset's other create gates (limits, user, image allowlist).
			for _, c := range systemPathsDeniedCases(`{"Image":"alpine:3"`, true) {
				if c.allowed {
					continue
				}
				fireDrydockCase(t, handler, c)
			}
		})
	}
}

// presetCreateBases holds the opening of a create body each preset accepts, for
// the presets whose other gates refuse a bare image. A key is the preset file,
// with "#profile" for a client profile.
var presetCreateBases = map[string]string{
	"cis-docker-benchmark.yaml": `{"Image":"alpine:3","User":"1000","HostConfig":{"Memory":134217728,"NanoCpus":500000000,` +
		`"PidsLimit":100,"ReadonlyRootfs":true,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges:true"]`,
	"github-actions-runner.yaml": `{"Image":"alpine:3","HostConfig":{"SecurityOpt":["no-new-privileges:true"]`,
	"gitlab-runner.yaml":         `{"Image":"alpine:3","HostConfig":{"SecurityOpt":["no-new-privileges:true"]`,
	"jenkins.yaml":               `{"Image":"docker.io/jenkins/inbound-agent:3396.ve02b_5cde31b_2-5-jdk21"`,
}

// presetCreateURL carries a name so that presets whose create rule requires one
// match too.
const presetCreateURL = "/containers/create?name=nc_app_systempaths"

// createSurfaces returns a handler for every shipped policy, base or client
// profile, whose rules let POST /containers/create through, so a new preset is
// covered without being listed here.
func createSurfaces(t *testing.T) map[string]http.Handler {
	t.Helper()

	files, err := filepath.Glob(filepath.Join("..", "..", "configs", "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("list presets: %d found, err = %v", len(files), err)
	}

	surfaces := map[string]http.Handler{}
	add := func(name string, cfg *config.Config) {
		req := httptest.NewRequest(http.MethodPost, presetCreateURL, nil)
		if action, _, _ := filter.Evaluate(compileDrydockRules(t, cfg.Rules), req); action != filter.ActionAllow {
			return
		}
		surfaces[name] = drydockPresetHandlerFromConfig(t, cfg)
	}
	for _, file := range files {
		cfg, err := config.Load(file)
		if err != nil {
			t.Fatalf("load preset %s: %v", file, err)
		}
		add(filepath.Base(file), cfg)
		for _, profile := range cfg.Clients.Profiles {
			scoped := *cfg
			scoped.Rules = profile.Rules
			scoped.RequestBody = profile.RequestBody
			add(filepath.Base(file)+"#"+profile.Name, &scoped)
		}
	}
	return surfaces
}

func TestEveryCreateCapablePresetKeepsSystemPaths(t *testing.T) {
	surfaces := createSurfaces(t)
	// Guards the discovery itself: base presets, one with a name rule, and a
	// profile must be found.
	for _, name := range []string{"drydock.yaml", "portainer.yaml", "nextcloud-harp.yaml", "multi-listener.yaml#ci"} {
		if surfaces[name] == nil {
			t.Fatalf("create surface %s was not discovered", name)
		}
	}

	replay := `"MaskedPaths":` + filter.Docker29MaskedPathsJSON + `,"ReadonlyPaths":` + filter.Docker29ReadonlyPathsJSON
	for name, handler := range surfaces {
		t.Run(name, func(t *testing.T) {
			base, ok := presetCreateBases[name]
			if !ok {
				base = `{"Image":"alpine:3","HostConfig":{"NetworkMode":"bridge"`
			}
			create := func(body string) (int, string) {
				req := httptest.NewRequest(http.MethodPost, presetCreateURL, strings.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				return rec.Code, strings.TrimSpace(rec.Body.String())
			}
			// with adds fields to the HostConfig the base leaves open, or opens one.
			with := func(fields string) string {
				if strings.Contains(base, `"HostConfig":{`) {
					return base + "," + fields + "}}"
				}
				return base + `,"HostConfig":{` + fields + "}}"
			}
			closed := base + "}"
			if strings.Contains(base, `"HostConfig":{`) {
				closed += "}"
			}

			if code, got := create(closed); code != http.StatusOK {
				t.Fatalf("control create was refused (add an accepted body to presetCreateBases): %d %s", code, got)
			}
			if code, got := create(with(replay)); code != http.StatusOK {
				t.Errorf("replay of Docker's default arrays was refused: %d %s", code, got)
			}
			for field, want := range map[string]string{
				`"MaskedPaths":[]`:   "MaskedPaths is missing the default path",
				`"ReadonlyPaths":[]`: "ReadonlyPaths is missing the default path",
			} {
				if code, got := create(with(field)); code != http.StatusForbidden || !strings.Contains(got, want) {
					t.Errorf("%s: got %d %s, want 403 %q", field, code, got, want)
				}
			}
			custom := `"MaskedPaths":` + strings.Replace(filter.Docker29MaskedPathsJSON, `[`, `["/dev",`, 1)
			if code, got := create(with(custom)); code != http.StatusForbidden || !strings.Contains(got, "MaskedPaths has an entry that isn't a Docker default") {
				t.Errorf("custom masked path: got %d %s, want 403", code, got)
			}
			root := `"ReadonlyPaths":` + strings.Replace(filter.Docker29ReadonlyPathsJSON, `[`, `["/",`, 1)
			if code, got := create(with(root)); code != http.StatusForbidden || !strings.Contains(got, "ReadonlyPaths has an entry that isn't a Docker default") {
				t.Errorf("custom read-only path: got %d %s, want 403", code, got)
			}
			// A base that already carries SecurityOpt gets the entry appended
			// to it, since a second SecurityOpt key is refused as ambiguous.
			unconfined := with(`"SecurityOpt":["systempaths=unconfined"]`)
			if strings.Contains(base, `"SecurityOpt":[`) {
				unconfined = strings.Replace(closed, `"SecurityOpt":[`, `"SecurityOpt":["systempaths=unconfined",`, 1)
			}
			if code, got := create(unconfined); code != http.StatusForbidden || !strings.Contains(got, "systempaths=unconfined is not allowed") {
				t.Errorf("systempaths=unconfined: got %d %s, want 403", code, got)
			}
		})
	}
}
