package cmd

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
)

// TestPresetChainNextcloudHaRPStartsOnlyItsOwnExecs creates and starts an exec
// the way HaRP does, then starts one that someone else created in a container
// the preset doesn't cover. Its command and user would pass the preset's exec
// policy, so only the session registry can refuse it.
func TestPresetChainNextcloudHaRPStartsOnlyItsOwnExecs(t *testing.T) {
	own, foreign := strings.Repeat("a", 64), strings.Repeat("b", 64)
	demo, database := strings.Repeat("c", 64), strings.Repeat("d", 64)
	started := make(chan string, 2)
	base := &presetCreateDaemon{}
	inspect := func(id, container string) string {
		return `{"ID":"` + id + `","Running":false,"ExitCode":0,"ContainerID":"` + container + `","ProcessConfig":` +
			`{"tty":false,"entrypoint":"cat","arguments":["/etc/os-release"],"privileged":false}}`
	}
	daemon := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := apipath.NormalizePath(r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch {
		// Sockguard forwards the create to the container ID it resolved.
		case r.Method == http.MethodPost && path == "/containers/"+demo+"/exec":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"Id":"`+own+`"}`)
		case r.Method == http.MethodGet && path == "/exec/"+own+"/json":
			_, _ = io.WriteString(w, inspect(own, demo))
		case r.Method == http.MethodGet && path == "/exec/"+foreign+"/json":
			_, _ = io.WriteString(w, inspect(foreign, database))
		case r.Method == http.MethodGet && path == "/containers/"+database+"/json":
			_, _ = io.WriteString(w, `{"Id":"`+database+`","Name":"/database","Config":{"User":"","Labels":{}}}`)
		case r.Method == http.MethodGet && (path == "/containers/nc_app_demo/json" || path == "/containers/"+demo+"/json"):
			_, _ = io.WriteString(w, `{"Id":"`+demo+`","Name":"/nc_app_demo","Config":{"User":"","Labels":{}}}`)
		case r.Method == http.MethodPost && strings.HasPrefix(path, "/exec/") && strings.HasSuffix(path, "/start"):
			started <- path
			w.WriteHeader(http.StatusOK)
		default:
			base.ServeHTTP(w, r)
		}
	})
	addr := newPresetChain(t, "preset-harp-exec", "nextcloud-harp.yaml", daemon, nil)

	const startBody = `{"Detach":false,"Tty":false}`
	status, body := presetChainPost(t, addr, "/containers/nc_app_demo/exec",
		`{"AttachStdout":true,"AttachStderr":true,"Cmd":["cat","/etc/os-release"]}`)
	if status != http.StatusCreated {
		t.Fatalf("exec create status = %d, body = %s, want 201", status, body)
	}

	status, body = presetChainPost(t, addr, "/exec/"+foreign+"/start", startBody)
	if status != http.StatusForbidden || !strings.Contains(body, "exec_session_not_admitted") {
		t.Errorf("foreign exec start status = %d, body = %s, want 403", status, body)
	}
	if status, body = presetChainPost(t, addr, "/exec/"+own+"/start", startBody); status != http.StatusOK {
		t.Errorf("own exec start status = %d, body = %s, want 200", status, body)
	}
	if len(started) != 1 {
		t.Fatalf("daemon got %d exec starts, want 1", len(started))
	}
	if got, want := <-started, "/exec/"+own+"/start"; got != want {
		t.Errorf("daemon started %s, want %s", got, want)
	}
}
