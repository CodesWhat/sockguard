package cmd

import (
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// spoolingRoute is a route whose request body the filter copies to a temp file
// before forwarding it.
type spoolingRoute struct {
	method string
	path   string
	// kind names the requests in the warning.
	kind string
	// spools reports whether the request_body settings in scope get as far as
	// the temp file. Nil means they always do.
	spools func(cfg *config.Config, body config.RequestBodyConfig) bool
}

var spoolingRoutes = []spoolingRoute{
	{http.MethodPost, "/build", "builds", buildSpools},
	{http.MethodPost, "/libpod/build", "builds", buildSpools},
	{http.MethodPost, "/images/load", "image loads", imageLoadSpools},
	{http.MethodPost, "/libpod/images/load", "image loads", imageLoadSpools},
	{http.MethodPost, "/libpod/images/import", "image imports", imageImportSpools},
	{http.MethodPut, "/containers/sockguard-test/archive", "container archive uploads", nil},
	{http.MethodPut, "/libpod/containers/sockguard-test/archive", "container archive uploads", nil},
	{http.MethodPost, "/plugins/create", "plugin creates", nil},
}

// buildSpools is false only when nothing in a build is left to inspect: every
// build restriction is off and the blind write grant drops the Podman host
// image check.
func buildSpools(cfg *config.Config, body config.RequestBodyConfig) bool {
	return !cfg.InsecureAllowBodyBlindWrites ||
		!body.Build.AllowRunInstructions ||
		!body.Build.AllowRemoteContext ||
		body.Build.RestrictBaseImagesToImagePull ||
		body.RequiresInternalNetworks()
}

func imageLoadSpools(_ *config.Config, body config.RequestBodyConfig) bool {
	load := body.ImageLoad
	return load.AllowAllRegistries || load.AllowOfficial || load.AllowUntagged || len(load.AllowedRegistries) > 0
}

func imageImportSpools(_ *config.Config, body config.RequestBodyConfig) bool {
	return body.ImagePull.AllowImports
}

// warnIfTempStorageUnwritable warns when the rules allow a request that is
// spooled for inspection and no temp file can be created, which is what a
// read-only container without a volume at the temp directory looks like. It
// never stops startup: every other request works.
func warnIfTempStorageUnwritable(cfg *config.Config, logger *slog.Logger) {
	warnTempStorageUnwritable(cfg, logger, os.TempDir(), probeTempStorage)
}

// warnTempStorageUnwritable is the testable core of
// warnIfTempStorageUnwritable. The probe is injected because permissions don't
// stop a test that runs as root.
func warnTempStorageUnwritable(cfg *config.Config, logger *slog.Logger, dir string, probe func(dir string) error) {
	if cfg == nil || logger == nil {
		return
	}
	kinds := spoolingRequestKinds(cfg)
	if len(kinds) == 0 {
		return
	}
	err := probe(dir)
	if err == nil {
		return
	}
	logger.Warn("the temporary directory is not writable, so allowed requests that are copied there for inspection will be refused: mount a writable volume at this path, or set TMPDIR to a writable directory",
		"directory", dir,
		"affected_requests", strings.Join(kinds, ", "),
		"error", err,
	)
}

// probeTempStorage creates and removes a file in dir.
func probeTempStorage(dir string) error {
	file, err := os.CreateTemp(dir, "sockguard-probe-*")
	if err != nil {
		return err
	}
	_ = file.Close()
	return os.Remove(file.Name())
}

// spoolingRequestKinds lists what the rules of any reachable scope allow that
// needs temp storage. Top-level rules are skipped when clients.default_profile
// makes them unreachable.
func spoolingRequestKinds(cfg *config.Config) []string {
	var kinds []string
	check := func(body config.RequestBodyConfig, rules []config.RuleConfig) {
		compiled, err := compileConfiguredRules(rules)
		if err != nil {
			return
		}
		// An approved hold rule request is inspected like an allowed one.
		configured, compiled := holdProjectedRules(rules, compiled)
		for _, endpoint := range bodySensitiveWriteEndpoints {
			for _, spooling := range spoolingRoutes {
				if endpoint.method != spooling.method || endpoint.path != spooling.path ||
					slices.Contains(kinds, spooling.kind) ||
					spooling.spools != nil && !spooling.spools(cfg, body) {
					continue
				}
				if len(allowedCatalogPaths(endpoint.method, endpoint.path, endpoint.identifierShape, endpoint.exclusions, configured, compiled)) > 0 {
					kinds = append(kinds, spooling.kind)
				}
			}
		}
	}
	if strings.TrimSpace(cfg.Clients.DefaultProfile) == "" {
		check(cfg.RequestBody, cfg.Rules)
	}
	for _, profile := range cfg.Clients.Profiles {
		check(profile.RequestBody, profile.Rules)
	}
	slices.Sort(kinds)
	return kinds
}
