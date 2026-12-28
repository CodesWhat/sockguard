package filter

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// Every route that spools is refused when no temp file can be created, in every
// rollout mode, because the body was never inspected.
func TestUploadIsRefusedWithoutTemporaryStorage(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	t.Setenv("TMPDIR", missing)

	routes := []struct {
		name   string
		method string
		path   string
	}{
		{"build", http.MethodPost, "/build"},
		{"image load", http.MethodPost, "/images/load"},
		{"container archive", http.MethodPut, "/containers/abc/archive?path=/tmp"},
		{"plugin create", http.MethodPost, "/plugins/create?name=p"},
		{"libpod image import", http.MethodPost, "/libpod/images/import"},
	}

	allow, err := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionAllow})
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{PolicyConfig: PolicyConfig{
		ImageLoad: ImageLoadOptions{AllowAllRegistries: true},
		ImagePull: ImagePullOptions{AllowImports: true},
	}}

	for _, route := range routes {
		for _, mode := range []string{"enforce", "warn", "audit"} {
			t.Run(route.name+"/"+mode, func(t *testing.T) {
				var logs bytes.Buffer
				forwarded := false
				handler := MiddlewareWithOptions([]*CompiledRule{allow}, slog.New(slog.NewTextHandler(&logs, nil)), opts)(
					http.HandlerFunc(func(http.ResponseWriter, *http.Request) { forwarded = true }))

				meta := &logging.RequestMeta{RolloutMode: mode}
				req := httptest.NewRequest(route.method, route.path, strings.NewReader("body"))
				req = req.WithContext(logging.WithMeta(req.Context(), meta))
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)

				if forwarded {
					t.Fatal("an uninspected body was forwarded")
				}
				if rec.Code != http.StatusForbidden || meta.ReasonCode != reasonCodeRequestBodyInspectionFailed {
					t.Fatalf("status %d reason code %q", rec.Code, meta.ReasonCode)
				}
				if meta.Reason != noTempStorageReason {
					t.Fatalf("reason = %q, want %q", meta.Reason, noTempStorageReason)
				}
				if strings.Contains(rec.Body.String(), missing) {
					t.Fatalf("response names the directory: %s", rec.Body.String())
				}
				// The operator's log keeps the OS error, which names it.
				if !strings.Contains(logs.String(), missing) {
					t.Fatalf("log does not carry the cause: %s", logs.String())
				}
			})
		}
	}
}
