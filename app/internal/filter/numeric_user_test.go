package filter

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestIsNumericUserSpec(t *testing.T) {
	tests := []struct {
		user string
		want bool
	}{
		{"1000", true},
		{"1000:1000", true},
		{"0", true},
		{"0:0", true},
		{"00042:007", true},
		{"4294967295", true},
		{"4294967296", false},
		{"99999999999999999999", false},
		{"", false},
		{":", false},
		{"1000:", false},
		{":1000", false},
		{"1000:1000:1000", false},
		{"app", false},
		{"app:1000", false},
		{"1000:staff", false},
		{"+1000", false},
		{"-1", false},
		{" 1000", false},
		{"1000 ", false},
		{"1000 :1000", false},
		{"1_000", false},
		{"0x10", false},
		{"१२३", false},
	}
	for _, tt := range tests {
		t.Run(tt.user, func(t *testing.T) {
			if got := IsNumericUserSpec(tt.user); got != tt.want {
				t.Fatalf("IsNumericUserSpec(%q) = %v, want %v", tt.user, got, tt.want)
			}
		})
	}
}

func TestContainerCreateRequireNumericUser(t *testing.T) {
	const (
		nonRoot = "container create denied: non-root user is required (set Config.User to a non-zero UID or non-root username)"
		numeric = "container create denied: Config.User must be a numeric uid[:gid] when require_numeric_user is set"
	)
	tests := []struct {
		name       string
		opts       ContainerCreateOptions
		body       string
		wantReason string
	}{
		{"default accepts a name", ContainerCreateOptions{RequireNonRootUser: true, AllowAllCapabilities: true}, `{"User":"app"}`, ""},
		{"strict accepts uid", ContainerCreateOptions{RequireNonRootUser: true, RequireNumericUser: true, AllowAllCapabilities: true}, `{"User":"1000"}`, ""},
		{"strict accepts uid:gid", ContainerCreateOptions{RequireNonRootUser: true, RequireNumericUser: true, AllowAllCapabilities: true}, `{"User":"1000:1000"}`, ""},
		{"strict denies name", ContainerCreateOptions{RequireNonRootUser: true, RequireNumericUser: true, AllowAllCapabilities: true}, `{"User":"app"}`, numeric},
		{"strict denies name with numeric gid", ContainerCreateOptions{RequireNonRootUser: true, RequireNumericUser: true, AllowAllCapabilities: true}, `{"User":"app:1000"}`, numeric},
		{"strict denies numeric uid with named group", ContainerCreateOptions{RequireNonRootUser: true, RequireNumericUser: true, AllowAllCapabilities: true}, `{"User":"1000:staff"}`, numeric},
		{"strict denies padded uid", ContainerCreateOptions{RequireNonRootUser: true, RequireNumericUser: true, AllowAllCapabilities: true}, `{"User":" 1000"}`, numeric},
		{"strict denies signed uid", ContainerCreateOptions{RequireNonRootUser: true, RequireNumericUser: true, AllowAllCapabilities: true}, `{"User":"+1000"}`, numeric},
		{"strict keeps root reason for root", ContainerCreateOptions{RequireNonRootUser: true, RequireNumericUser: true, AllowAllCapabilities: true}, `{"User":"root"}`, nonRoot},
		{"strict keeps root reason for uid zero", ContainerCreateOptions{RequireNonRootUser: true, RequireNumericUser: true, AllowAllCapabilities: true}, `{"User":"0:0"}`, nonRoot},
		{"strict keeps root reason for unset", ContainerCreateOptions{RequireNonRootUser: true, RequireNumericUser: true, AllowAllCapabilities: true}, `{}`, nonRoot},
		{"strict alone without the non-root rail is inert", ContainerCreateOptions{RequireNumericUser: true, AllowAllCapabilities: true}, `{"User":"app"}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/containers/create", bytes.NewBufferString(tt.body))
			reason, err := newContainerCreatePolicy(tt.opts).inspect(nil, req, "/containers/create")
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.wantReason {
				t.Fatalf("reason = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

func TestLibpodContainerCreateRequireNumericUser(t *testing.T) {
	strict := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{RequireNonRootUser: true, RequireNumericUser: true, AllowSystemdMode: true})
	loose := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{RequireNonRootUser: true, AllowSystemdMode: true})
	inert := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{RequireNumericUser: true, AllowSystemdMode: true})

	const numeric = "libpod container create denied: User must be a numeric uid[:gid] when require_numeric_user is set"
	tests := []struct {
		name   string
		policy libpodContainerCreatePolicy
		user   string
		want   string
	}{
		{"strict accepts uid:gid", strict, "1000:1000", ""},
		{"strict denies name", strict, "app", numeric},
		{"strict denies named group", strict, "1000:staff", numeric},
		{"strict denies padded uid", strict, " 1000", numeric},
		{"strict keeps root reason", strict, "root", "libpod container create denied: non-root user is required (set User to a non-zero UID or non-root username)"},
		{"default accepts a name", loose, "app", ""},
		{"strict without the non-root rail is inert", inert, "app", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := []byte(`{"image":"alpine","user":"` + tt.user + `"}`)
			if got := inspectLibpod(t, tt.policy, body); got != tt.want {
				t.Fatalf("reason = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestServiceRequireNumericUser(t *testing.T) {
	const numeric = "service denied: ContainerSpec.User must be a numeric uid[:gid] when require_numeric_user is set"
	tests := []struct {
		name string
		opts ServiceOptions
		user string
		want string
	}{
		{"strict accepts uid:gid", ServiceOptions{AllowOfficial: true, RequireNonRootUser: true, RequireNumericUser: true}, "1000:1000", ""},
		{"strict denies name", ServiceOptions{AllowOfficial: true, RequireNonRootUser: true, RequireNumericUser: true}, "app", numeric},
		{"default accepts a name", ServiceOptions{AllowOfficial: true, RequireNonRootUser: true}, "app", ""},
		{"strict without the non-root rail is inert", ServiceOptions{AllowOfficial: true, RequireNumericUser: true}, "app", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := newServicePolicy(tt.opts)
			body := `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","User":"` + tt.user + `"}}}`
			req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(body))
			reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.want {
				t.Fatalf("reason = %q, want %q", reason, tt.want)
			}
		})
	}
}

func TestExecRequireNumericUserDenyReason(t *testing.T) {
	const (
		numeric = "exec denied: exec User must be a numeric uid[:gid] when require_numeric_user is set"
		rootMsg = "exec denied: root exec user is not allowed"
		pinMsg  = "exec denied: exec user is not allowlisted"
	)
	cmd := []string{"sh", "-c", "id"}
	tests := []struct {
		name    string
		root    bool
		users   []string
		numeric bool
		user    string
		want    string
	}{
		{"root gate strict accepts uid", false, nil, true, "1000", ""},
		{"root gate strict accepts uid:gid", false, nil, true, "1000:1000", ""},
		{"root gate strict denies name", false, nil, true, "app", numeric},
		{"root gate strict denies named group", false, nil, true, "1000:staff", numeric},
		{"root gate strict denies padded uid", false, nil, true, " 1000", numeric},
		{"root gate strict keeps root reason", false, nil, true, "root", rootMsg},
		{"root gate strict keeps uid zero reason", false, nil, true, "0", rootMsg},
		{"root gate strict keeps unset reason", false, nil, true, "", rootMsg},
		{"root gate default accepts name", false, nil, false, "app", ""},
		{"allow_root_user without pin ignores strict", true, nil, true, "app", ""},
		{"pin strict accepts numeric entry", true, []string{"1000"}, true, "1000", ""},
		{"pin strict denies name even when pinned", true, []string{"app"}, true, "app", numeric},
		{"pin strict denies unlisted name", true, []string{"1000"}, true, "app", numeric},
		{"pin strict keeps pin reason for unlisted uid", true, []string{"1000"}, true, "2000", pinMsg},
		{"pin strict admits unset when pinned empty", true, []string{""}, true, "", ""},
		{"pin default admits pinned name", true, []string{"app"}, false, "app", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newExecPolicy(ExecOptions{
				AllowRootUser:      tt.root,
				AllowedUsers:       tt.users,
				RequireNumericUser: tt.numeric,
				AllowedCommands:    [][]string{cmd},
			})
			if got := p.denyReason(ExecInspectResult{Command: cmd, User: tt.user}); got != tt.want {
				t.Fatalf("reason = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestExecRequireNumericUserCoversCreateStartAndLibpod(t *testing.T) {
	cmd := []string{"sh", "-c", "id"}
	stored := map[string]ExecInspectResult{
		"numeric": {Command: cmd, User: "1000:1000"},
		"named":   {Command: cmd, User: "app"},
	}
	inspect := func(_ context.Context, id string) (ExecInspectResult, bool, error) {
		r, ok := stored[id]
		return r, ok, nil
	}
	p := newExecPolicy(ExecOptions{
		AllowedCommands:    [][]string{cmd},
		RequireNumericUser: true,
		InspectStart:       inspect,
		InspectStartLibpod: inspect,
	})
	post := func(path, body string) string {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		reason, err := p.inspect(slog.New(slog.NewTextHandler(io.Discard, nil)), req, path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return reason
	}
	for _, prefix := range []string{"", "/libpod"} {
		if r := post(prefix+"/containers/abc/exec", `{"Cmd":["sh","-c","id"],"User":"1000:1000"}`); r != "" {
			t.Fatalf("%s create with numeric User denied: %s", prefix, r)
		}
		if r := post(prefix+"/containers/abc/exec", `{"Cmd":["sh","-c","id"],"User":"app"}`); !strings.Contains(r, "require_numeric_user") {
			t.Fatalf("%s create with named User = %q, want the numeric denial", prefix, r)
		}
		if r := post(prefix+"/exec/numeric/start", `{}`); r != "" {
			t.Fatalf("%s start of numeric exec denied: %s", prefix, r)
		}
		if r := post(prefix+"/exec/named/start", `{}`); !strings.Contains(r, "require_numeric_user") {
			t.Fatalf("%s start of named exec = %q, want the numeric denial", prefix, r)
		}
	}
}

// TestRequireNumericUserConcurrent runs one policy from many goroutines under
// -race: the strict check reads only immutable policy fields.
func TestRequireNumericUserConcurrent(t *testing.T) {
	cmd := []string{"sh", "-c", "id"}
	exec := newExecPolicy(ExecOptions{AllowedCommands: [][]string{cmd}, RequireNumericUser: true})
	create := newContainerCreatePolicy(ContainerCreateOptions{RequireNonRootUser: true, RequireNumericUser: true, AllowAllCapabilities: true})

	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			user, wantExec, wantCreate := "1000", "", ""
			if i%2 == 1 {
				user = "app"
				wantExec = "exec denied: exec User must be a numeric uid[:gid] when require_numeric_user is set"
				wantCreate = "container create denied: Config.User must be a numeric uid[:gid] when require_numeric_user is set"
			}
			if got := exec.denyReason(ExecInspectResult{Command: cmd, User: user}); got != wantExec {
				t.Errorf("exec user %q: reason = %q, want %q", user, got, wantExec)
			}
			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"User":"`+user+`"}`))
			got, err := create.inspect(nil, req, "/containers/create")
			if err != nil || got != wantCreate {
				t.Errorf("create user %q: reason = %q err = %v, want %q", user, got, err, wantCreate)
			}
		}()
	}
	wg.Wait()
}
