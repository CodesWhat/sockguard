package filter_test

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

// watchtowerUnknownFieldsHandler builds the Watchtower preset's handler with
// container_create.unknown_fields on warn and a logger the test can read.
func watchtowerUnknownFieldsHandler(t *testing.T) (http.Handler, *bytes.Buffer) {
	t.Helper()

	cfg, err := config.Load(filepath.Join("..", "..", "configs", "watchtower.yaml"))
	if err != nil {
		t.Fatalf("load preset watchtower.yaml: %v", err)
	}
	cfg.RequestBody.ContainerCreate.UnknownFields = config.UnknownFieldsWarn
	policy := cfg.RequestBody.ToFilterOptions()
	policy.DenyResponseVerbosity = filter.DenyResponseVerbosityVerbose
	policy.Exec.AllowBlindWrites = cfg.InsecureAllowBodyBlindWrites

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "allowed")
	})
	handler := filter.MiddlewareWithOptions(compileDrydockRules(t, cfg.Rules), logger, filter.Options{PolicyConfig: policy})(next)
	return handler, &buf
}

func TestWatchtowerCreateFixtureReportsNoUnknownFields(t *testing.T) {
	handler, logs := watchtowerUnknownFieldsHandler(t)

	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(watchtowerContainerCreateBody))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("watchtower create fixture status = %d, body %s", rec.Code, rec.Body.String())
	}
	if logs.Len() != 0 {
		t.Fatalf("watchtower recreate body logged unknown fields:\n%s", logs.String())
	}
}

func TestWatchtowerCreateWithMadeUpKeysLogsThemOnce(t *testing.T) {
	handler, logs := watchtowerUnknownFieldsHandler(t)

	body := strings.Replace(watchtowerContainerCreateBody, `"Hostname":""`, `"Hostname":"","ZetaRoot":1`, 1)
	body = strings.Replace(body, `"Binds":null`, `"Binds":null,"AlphaField":true`, 1)
	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("warn must allow the request, status = %d, body %s", rec.Code, rec.Body.String())
	}
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("logged %d lines, want one:\n%s", len(lines), logs.String())
	}
	if want := `unknown_fields="\"HostConfig.AlphaField\", \"ZetaRoot\""`; !strings.Contains(lines[0], want) {
		t.Fatalf("log line = %s\nwant it to contain %s", lines[0], want)
	}
}
