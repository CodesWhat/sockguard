package filter

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// moby registers POST /exec/{name:.*}/start and /resize, so /exec/a/b/start acts
// on the exec "a/b". Before the exec ID was read greedy, the start inspector
// never ran for it and the request reached the daemon uninspected.
func TestNestedExecStartRunsTheInspector(t *testing.T) {
	allow, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/**", Action: ActionAllow, Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/exec/a/b/start", "/v1.53/exec/a/b/start"} {
		t.Run(target, func(t *testing.T) {
			var inspected []string
			handler := MiddlewareWithOptions([]*CompiledRule{allow}, testLogger(), Options{
				PolicyConfig: PolicyConfig{Exec: ExecOptions{
					AllowedCommands: [][]string{{"/usr/local/bin/pre-update"}},
					AllowRootUser:   true,
					InspectStart: func(_ context.Context, id string) (ExecInspectResult, bool, error) {
						inspected = append(inspected, id)
						return ExecInspectResult{Command: []string{"/bin/sh", "-c", "id"}}, true, nil
					},
				}},
			})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("nested exec start reached the daemon uninspected")
			}))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, target, nil))
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
			}
			if len(inspected) != 1 || inspected[0] != "a/b" {
				t.Fatalf("inspected = %v, want [a/b]", inspected)
			}
		})
	}
}

// The exec session registry reads the same ID, so a nested start or resize is
// refused unless that exact ID was admitted.
func TestNestedExecSessionIdentifier(t *testing.T) {
	for _, tt := range []struct {
		path, want string
		ok         bool
	}{
		{"/exec/a/b/start", "a/b", true},
		{"/exec/a/b/resize", "a/b", true},
		{"/exec/a/b/json", "", false},
		{"/libpod/exec/a/b/start", "", false},
	} {
		id, ok := execSessionIdentifier(tt.path)
		if id != tt.want || ok != tt.ok {
			t.Errorf("execSessionIdentifier(%q) = (%q, %v), want (%q, %v)", tt.path, id, ok, tt.want, tt.ok)
		}
	}
	for path, want := range map[string]bool{"/exec/a/b/resize": true, "/libpod/exec/a/b/resize": false} {
		if got := isExecResizePath(path); got != want {
			t.Errorf("isExecResizePath(%q) = %v, want %v", path, got, want)
		}
	}
}
