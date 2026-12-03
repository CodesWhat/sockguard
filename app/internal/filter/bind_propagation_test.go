package filter

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

const testDaemonRoot = "/var/lib/docker"

// rootLookup counts calls to a stub DaemonRootDirFunc.
type rootLookup struct {
	root  string
	err   error
	calls int
}

func (l *rootLookup) fn(context.Context) (string, error) {
	l.calls++
	return l.root, l.err
}

// fixedDaemonRoot is a DaemonRootDirFunc that always answers testDaemonRoot.
func fixedDaemonRoot(context.Context) (string, error) { return testDaemonRoot, nil }

// otherModes is every propagation mode except mode.
func otherModes(mode string) []string {
	return slices.DeleteFunc(BindPropagationModes(), func(m string) bool { return m == mode })
}

func TestBindPropagationModesAreDockers(t *testing.T) {
	want := []string{"private", "rprivate", "shared", "rshared", "slave", "rslave"}
	if got := BindPropagationModes(); !slices.Equal(got, want) {
		t.Fatalf("BindPropagationModes() = %v, want %v", got, want)
	}
	BindPropagationModes()[0] = "mutated"
	if BindPropagationModes()[0] != "private" {
		t.Fatal("BindPropagationModes() exposes its backing array")
	}
}

func TestWithinDaemonRootMatchesDockerd(t *testing.T) {
	tests := []struct {
		source string
		want   bool
	}{
		{"/var/lib/docker", true},
		{"/var/lib/docker/deployments/app", true},
		{"/var/lib/docker/", true},
		// dockerd compares plain strings, in both directions.
		{"/var/lib/docker-data", true},
		{"/var/lib", true},
		{"/", true},
		{"/srv/app", false},
		{"/var/lib/containerd", false},
		// The source is compared as sent, not cleaned.
		{"/srv/../var/lib/docker/x", false},
		{"/var/lib/docker/../../../etc", true},
	}
	for _, tt := range tests {
		if got := withinDaemonRoot(tt.source, testDaemonRoot); got != tt.want {
			t.Errorf("withinDaemonRoot(%q) = %v, want %v", tt.source, got, tt.want)
		}
	}
}

func inspectCompatCreate(t *testing.T, opts ContainerCreateOptions, body string) (string, error) {
	t.Helper()
	opts.AllowedBindMounts = []string{"/var/lib/docker/deployments/app", "/srv/app", "/var", "/srv/a", "/srv/b", "/srv/c"}
	return newContainerCreatePolicy(opts).inspect(nil, makeInspectRequest(t, body), "/containers/create")
}

func bindsBody(binds ...string) string {
	quoted := make([]string, len(binds))
	for i, b := range binds {
		quoted[i] = `"` + b + `"`
	}
	return `{"Image":"alpine","HostConfig":{"Binds":[` + strings.Join(quoted, ",") + `]}}`
}

func mountBody(source, propagation string) string {
	bindOptions := ""
	if propagation != "" {
		bindOptions = `,"BindOptions":{"Propagation":"` + propagation + `"}`
	}
	return `{"Image":"alpine","HostConfig":{"Mounts":[{"Type":"bind","Source":"` + source + `","Target":"/data"` + bindOptions + `}]}}`
}

// TestContainerCreateBindPropagationExplicitModes sends every mode through
// both bind forms, against a list that names it and one that names every other
// mode. A named mode never needs the daemon root.
func TestContainerCreateBindPropagationExplicitModes(t *testing.T) {
	for _, mode := range BindPropagationModes() {
		for form, body := range map[string]string{
			"binds":  bindsBody("/srv/app:/app:ro," + mode),
			"mounts": mountBody("/srv/app", mode),
		} {
			t.Run(form+"/"+mode, func(t *testing.T) {
				lookup := &rootLookup{err: errors.New("must not be called")}
				reason, err := inspectCompatCreate(t, ContainerCreateOptions{AllowedBindPropagation: []string{mode}, DaemonRootDir: lookup.fn}, body)
				if err != nil || reason != "" {
					t.Fatalf("listed %s: reason = %q, err = %v, want allowed", mode, reason, err)
				}
				reason, err = inspectCompatCreate(t, ContainerCreateOptions{AllowedBindPropagation: otherModes(mode), DaemonRootDir: lookup.fn}, body)
				if err != nil || !strings.Contains(reason, `propagation "`+mode+`" is not allowed`) {
					t.Fatalf("unlisted %s: reason = %q, err = %v, want a refusal", mode, reason, err)
				}
				if lookup.calls != 0 {
					t.Fatalf("daemon root looked up %d times for a named mode", lookup.calls)
				}
			})
		}
	}
}

func TestContainerCreateBindPropagation(t *testing.T) {
	const (
		inRoot        = "/var/lib/docker/deployments/app"
		outsideRoot   = "/srv/app"
		deniedRSlave  = `container create denied: bind mount source "/var/lib/docker/deployments/app" is within the daemon root and sets no propagation, which the daemon makes rslave (see allowed_bind_propagation)`
		deniedDefault = `container create denied: bind mount source "/srv/app" sets no propagation, which defaults to rprivate (see allowed_bind_propagation)`
	)
	privateOnly := []string{"private", "rprivate"}
	slaveOnly := []string{"slave", "rslave"}
	tests := []struct {
		name      string
		opts      ContainerCreateOptions
		body      string
		want      string
		wantCalls int
	}{
		{name: "off: rshared bind", body: bindsBody(inRoot + ":/app:rshared")},
		{name: "off: rshared mount", body: mountBody(inRoot, "rshared")},

		{name: "binds: implicit rprivate outside the root", opts: ContainerCreateOptions{AllowedBindPropagation: privateOnly}, body: bindsBody(outsideRoot + ":/app"), wantCalls: 1},
		{name: "binds: implicit rprivate, rprivate unlisted", opts: ContainerCreateOptions{AllowedBindPropagation: slaveOnly}, body: bindsBody(outsideRoot + ":/app:ro"), want: deniedDefault, wantCalls: 1},
		{name: "binds: implicit rslave inside the root", opts: ContainerCreateOptions{AllowedBindPropagation: slaveOnly}, body: bindsBody(inRoot + ":/app"), wantCalls: 1},
		{name: "binds: implicit rslave, rslave unlisted", opts: ContainerCreateOptions{AllowedBindPropagation: privateOnly}, body: bindsBody(inRoot + ":/app"), want: deniedRSlave, wantCalls: 1},
		{name: "mounts: implicit rprivate outside the root", opts: ContainerCreateOptions{AllowedBindPropagation: privateOnly}, body: mountBody(outsideRoot, ""), wantCalls: 1},
		{name: "mounts: implicit rslave, rslave unlisted", opts: ContainerCreateOptions{AllowedBindPropagation: privateOnly}, body: mountBody(inRoot, ""), want: deniedRSlave, wantCalls: 1},
		{name: "mounts: empty BindOptions is implicit", opts: ContainerCreateOptions{AllowedBindPropagation: privateOnly}, body: `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"` + inRoot + `","Target":"/d","BindOptions":{}}]}}`, want: deniedRSlave, wantCalls: 1},
		{name: "mounts: lowercase type is a bind", opts: ContainerCreateOptions{AllowedBindPropagation: privateOnly}, body: `{"HostConfig":{"Mounts":[{"Type":"BIND","Source":"` + inRoot + `","Target":"/d"}]}}`, want: deniedRSlave, wantCalls: 1},
		{name: "ancestor of the root is rslave", opts: ContainerCreateOptions{AllowedBindPropagation: privateOnly}, body: bindsBody("/var:/host-var"), want: `container create denied: bind mount source "/var" is within the daemon root and sets no propagation, which the daemon makes rslave (see allowed_bind_propagation)`, wantCalls: 1},

		// With both defaults listed, or neither, the root can't change the answer.
		{name: "both defaults listed: no lookup", opts: ContainerCreateOptions{AllowedBindPropagation: []string{"rprivate", "rslave"}}, body: bindsBody(inRoot+":/a", outsideRoot+":/b")},
		{name: "CIS preset list: no lookup", opts: ContainerCreateOptions{AllowedBindPropagation: []string{"private", "rprivate", "slave", "rslave"}}, body: bindsBody(inRoot+":/a", outsideRoot+":/b")},
		{name: "neither default listed: no lookup", opts: ContainerCreateOptions{AllowedBindPropagation: []string{"rshared"}}, body: bindsBody(outsideRoot + ":/a"), want: `container create denied: bind mount source "/srv/app" sets no propagation, which defaults to rprivate or rslave (see allowed_bind_propagation)`},
		{name: "root read once for many binds", opts: ContainerCreateOptions{AllowedBindPropagation: privateOnly}, body: `{"HostConfig":{"Binds":["/srv/a:/a","/srv/b:/b"],"Mounts":[{"Type":"bind","Source":"/srv/c","Target":"/c"}]}}`, wantCalls: 1},

		// dockerd refuses these itself, so the named mode is all there is to judge.
		{name: "refused by dockerd: rprivate inside the root", opts: ContainerCreateOptions{AllowedBindPropagation: privateOnly}, body: bindsBody(inRoot + ":/app:rprivate")},
		{name: "refused by dockerd: private mount inside the root", opts: ContainerCreateOptions{AllowedBindPropagation: privateOnly}, body: mountBody(inRoot, "private")},

		{name: "upper-case mode is judged", opts: ContainerCreateOptions{AllowedBindPropagation: privateOnly}, body: bindsBody(outsideRoot + ":/app:RSHARED"), want: `container create denied: bind mount "/srv/app" propagation "rshared" is not allowed (see allowed_bind_propagation)`},
		{name: "every named mode is judged", opts: ContainerCreateOptions{AllowedBindPropagation: privateOnly}, body: bindsBody(outsideRoot + ":/app:rprivate,rshared"), want: `container create denied: bind mount "/srv/app" propagation "rshared" is not allowed (see allowed_bind_propagation)`},
		{name: "mount mode that isn't one", opts: ContainerCreateOptions{AllowedBindPropagation: privateOnly}, body: mountBody(outsideRoot, "bogus"), want: `container create denied: mount "/srv/app" propagation "bogus" is not allowed (see allowed_bind_propagation)`},
		{name: "named volume: no default to check", opts: ContainerCreateOptions{AllowedBindPropagation: []string{"rshared"}}, body: bindsBody("data:/data")},
		{name: "named volume: a named mode is still judged", opts: ContainerCreateOptions{AllowedBindPropagation: privateOnly}, body: bindsBody("data:/data:rshared"), want: `container create denied: bind mount "data" propagation "rshared" is not allowed (see allowed_bind_propagation)`},
		{name: "volume mount: not a bind", opts: ContainerCreateOptions{AllowedBindPropagation: []string{"rshared"}}, body: `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"data","Target":"/d"}]}}`},

		// A Podman upstream reads Config.Volumes keys as binds; dockerd doesn't.
		{name: "volumes key on an unprobed upstream", opts: ContainerCreateOptions{AllowedBindPropagation: privateOnly}, body: `{"Volumes":{"/srv/app:/app:rshared":{}}}`, want: `container create denied: bind mount "/srv/app" propagation "rshared" is not allowed (see allowed_bind_propagation)`},
		{name: "volumes key on dockerd", opts: ContainerCreateOptions{AllowedBindPropagation: privateOnly, DockerUpstream: true}, body: `{"Volumes":{"/srv/app:/app:rshared":{}}}`},

		// Podman picks rprivate wherever the source is, and needs no root.
		{name: "podman: rprivate inside the root", opts: ContainerCreateOptions{AllowedBindPropagation: privateOnly, PodmanUpstream: true}, body: bindsBody(inRoot + ":/app")},
		{name: "podman: rprivate unlisted", opts: ContainerCreateOptions{AllowedBindPropagation: slaveOnly, PodmanUpstream: true}, body: mountBody(inRoot, ""), want: `container create denied: bind mount source "/var/lib/docker/deployments/app" sets no propagation, which defaults to rprivate (see allowed_bind_propagation)`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lookup := &rootLookup{root: testDaemonRoot}
			tt.opts.DaemonRootDir = lookup.fn
			reason, err := inspectCompatCreate(t, tt.opts, tt.body)
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.want {
				t.Fatalf("inspect() reason = %q, want %q", reason, tt.want)
			}
			if lookup.calls != tt.wantCalls {
				t.Fatalf("daemon root looked up %d times, want %d", lookup.calls, tt.wantCalls)
			}
		})
	}
}

// TestBindPropagationFailsClosedWithoutTheRoot pins that a verdict needing the
// daemon root refuses the request with a 502 when the root can't be read.
func TestBindPropagationFailsClosedWithoutTheRoot(t *testing.T) {
	lookups := map[string]DaemonRootDirFunc{
		"no lookup":     nil,
		"lookup error":  (&rootLookup{err: errors.New("GET /info returned HTTP 500")}).fn,
		"relative root": (&rootLookup{root: "var/lib/docker"}).fn,
		"empty root":    (&rootLookup{}).fn,
	}
	for name, lookup := range lookups {
		t.Run("container create/"+name, func(t *testing.T) {
			_, err := inspectCompatCreate(t, ContainerCreateOptions{AllowedBindPropagation: []string{"rprivate"}, DaemonRootDir: lookup}, bindsBody("/srv/app:/app"))
			assertBindPropagationLookupFailure(t, err, "container create")
		})
		t.Run("service/"+name, func(t *testing.T) {
			_, err := newServicePolicy(ServiceOptions{AllowOfficial: true, AllowedBindMounts: []string{"/srv/app"}, AllowedBindPropagation: []string{"rslave"}, DaemonRootDir: lookup}).inspect(nil, newServiceTestRequest(t, serviceMountsBody(`{"Type":"bind","Source":"/srv/app","Target":"/d"}`)), "/services/create")
			assertBindPropagationLookupFailure(t, err, "service")
		})
	}
}

func assertBindPropagationLookupFailure(t *testing.T, err error, subject string) {
	t.Helper()
	rejection, ok := requestRejectionFromError(err)
	if !ok {
		t.Fatalf("error = %v, want a request rejection", err)
	}
	if rejection.status != http.StatusBadGateway || rejection.reasonCode != reasonCodeRequestBodyInspectionFailed {
		t.Fatalf("rejection = %d %s, want 502 %s", rejection.status, rejection.reasonCode, reasonCodeRequestBodyInspectionFailed)
	}
	if want := subject + " denied: could not read the daemon root"; !strings.HasPrefix(rejection.reason, want) {
		t.Fatalf("reason = %q, want prefix %q", rejection.reason, want)
	}
}

// TestBindPropagationLookupFailureThroughMiddleware pins the status and body
// the client sees when the daemon root read fails.
func TestBindPropagationLookupFailureThroughMiddleware(t *testing.T) {
	rule, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/create", Action: ActionAllow, Index: 0})
	if err != nil {
		t.Fatalf("CompileRule() error = %v", err)
	}
	rules := []*CompiledRule{rule}
	opts := Options{PolicyConfig: PolicyConfig{DenyResponseVerbosity: DenyResponseVerbosityVerbose, ContainerCreate: ContainerCreateOptions{
		AllowedBindMounts:      []string{"/srv/app"},
		AllowedBindPropagation: []string{"rslave"},
		DaemonRootDir:          (&rootLookup{err: errors.New("connection refused")}).fn,
	}}}
	reached := false
	handler := MiddlewareWithOptions(rules, testLogger(), opts)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	req := httptest.NewRequest(http.MethodPost, "/v1.45/containers/create", bytes.NewBufferString(bindsBody("/srv/app:/app")))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway || reached {
		t.Fatalf("status = %d, reached = %v, want 502 and not forwarded; body: %s", rec.Code, reached, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "could not read the daemon root") {
		t.Fatalf("body = %s, want the lookup failure reason", rec.Body.String())
	}
}

func newServiceTestRequest(t *testing.T, body string) *http.Request {
	t.Helper()
	return httptest.NewRequest(http.MethodPost, "/services/create", bytes.NewBufferString(body))
}

func serviceMountsBody(mounts ...string) string {
	return `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Mounts":[` + strings.Join(mounts, ",") + `]}}}`
}

func TestServiceBindPropagation(t *testing.T) {
	const inRoot = "/var/lib/docker/deployments/app"
	privateOnly := []string{"private", "rprivate"}
	tests := []struct {
		name      string
		allowed   []string
		mounts    []string
		want      string
		wantCalls int
	}{
		{name: "off: rshared", mounts: []string{`{"Type":"bind","Source":"/srv/app","Target":"/d","BindOptions":{"Propagation":"rshared"}}`}},
		{name: "listed mode", allowed: []string{"rslave"}, mounts: []string{`{"Type":"bind","Source":"/srv/app","Target":"/d","BindOptions":{"Propagation":"rslave"}}`}},
		{name: "unlisted mode", allowed: privateOnly, mounts: []string{`{"Type":"bind","Source":"/srv/app","Target":"/d","BindOptions":{"Propagation":"shared"}}`}, want: `service denied: mount "/srv/app" propagation "shared" is not allowed (see allowed_bind_propagation)`},
		{name: "implicit rprivate outside the root", allowed: privateOnly, mounts: []string{`{"Type":"bind","Source":"/srv/app","Target":"/d"}`}, wantCalls: 1},
		{name: "implicit rslave inside the root", allowed: privateOnly, mounts: []string{`{"Type":"bind","Source":"` + inRoot + `","Target":"/d"}`}, want: `service denied: bind mount source "/var/lib/docker/deployments/app" is within the daemon root and sets no propagation, which the daemon makes rslave (see allowed_bind_propagation)`, wantCalls: 1},
		{name: "an empty type is a bind", allowed: privateOnly, mounts: []string{`{"Source":"` + inRoot + `","Target":"/d"}`}, want: `service denied: bind mount source "/var/lib/docker/deployments/app" is within the daemon root and sets no propagation, which the daemon makes rslave (see allowed_bind_propagation)`, wantCalls: 1},
		{name: "volume mount", allowed: []string{"rshared"}, mounts: []string{`{"Type":"volume","Source":"data","Target":"/d"}`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lookup := &rootLookup{root: testDaemonRoot}
			policy := newServicePolicy(ServiceOptions{AllowOfficial: true, AllowedBindMounts: []string{"/srv/app", inRoot}, AllowedBindPropagation: tt.allowed, DaemonRootDir: lookup.fn})
			reason, err := policy.inspect(nil, newServiceTestRequest(t, serviceMountsBody(tt.mounts...)), "/services/create")
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.want {
				t.Fatalf("inspect() reason = %q, want %q", reason, tt.want)
			}
			if lookup.calls != tt.wantCalls {
				t.Fatalf("daemon root looked up %d times, want %d", lookup.calls, tt.wantCalls)
			}
		})
	}
}

func TestLibpodContainerCreateBindPropagation(t *testing.T) {
	create := func(fields string) string {
		return `{"systemd":"false","image":"alpine"` + fields + `}`
	}
	privateOnly := []string{"private", "rprivate"}
	tests := []struct {
		name    string
		allowed []string
		body    string
		want    string
	}{
		{name: "off: rshared mount and rootfs", body: create(`,"rootfs_propagation":"rshared","mounts":[{"type":"bind","source":"/srv/app","destination":"/d","options":["rshared"]}]`)},
		{name: "listed mount option", allowed: privateOnly, body: create(`,"mounts":[{"type":"bind","source":"/srv/app","destination":"/d","options":["ro","rprivate"]}]`)},
		{name: "unlisted mount option", allowed: privateOnly, body: create(`,"mounts":[{"type":"bind","source":"/srv/app","destination":"/d","options":["rshared"]}]`), want: `libpod container create denied: mount "/srv/app" propagation "rshared" is not allowed (see allowed_bind_propagation)`},
		{name: "unbindable can't be listed", allowed: privateOnly, body: create(`,"mounts":[{"type":"bind","source":"/srv/app","destination":"/d","options":["runbindable"]}]`), want: `libpod container create denied: mount "/srv/app" propagation "runbindable" is not allowed (see allowed_bind_propagation)`},
		{name: "implicit rprivate", allowed: privateOnly, body: create(`,"mounts":[{"type":"bind","source":"/var/lib/containers/x","destination":"/d"}]`)},
		{name: "implicit rprivate, rprivate unlisted", allowed: []string{"rslave"}, body: create(`,"mounts":[{"type":"bind","source":"/srv/app","destination":"/d"}]`), want: `libpod container create denied: bind mount source "/srv/app" sets no propagation, which defaults to rprivate (see allowed_bind_propagation)`},
		{name: "bind option makes a bind", allowed: []string{"rslave"}, body: create(`,"mounts":[{"type":"none","source":"/srv/app","destination":"/d","options":["rbind"]}]`), want: `libpod container create denied: bind mount source "/srv/app" sets no propagation, which defaults to rprivate (see allowed_bind_propagation)`},
		{name: "non-recursive bind defaults to private, rprivate listed", allowed: []string{"rprivate"}, body: create(`,"mounts":[{"type":"none","source":"/srv/app","destination":"/d","options":["bind"]}]`), want: `libpod container create denied: bind mount source "/srv/app" sets no propagation, which defaults to private (see allowed_bind_propagation)`},
		{name: "non-recursive bind defaults to private, private listed", allowed: []string{"private"}, body: create(`,"mounts":[{"type":"none","source":"/srv/app","destination":"/d","options":["bind"]}]`)},
		{name: "recursive rbind defaults to rprivate, private listed", allowed: []string{"private"}, body: create(`,"mounts":[{"type":"none","source":"/srv/app","destination":"/d","options":["rbind"]}]`), want: `libpod container create denied: bind mount source "/srv/app" sets no propagation, which defaults to rprivate (see allowed_bind_propagation)`},
		{name: "tmpfs has no default to check", allowed: []string{"rslave"}, body: create(`,"mounts":[{"type":"tmpfs","source":"tmpfs","destination":"/t","options":["noexec"]}]`)},
		{name: "named volume option", allowed: privateOnly, body: create(`,"volumes":[{"Name":"data","Dest":"/d","Options":["shared"]}]`), want: `libpod container create denied: volume "data" propagation "shared" is not allowed (see allowed_bind_propagation)`},
		{name: "rootfs propagation listed", allowed: []string{"rslave"}, body: create(`,"rootfs_propagation":"rslave"`)},
		{name: "rootfs propagation unlisted", allowed: privateOnly, body: create(`,"rootfs_propagation":"rshared"`), want: `libpod container create denied: rootfs propagation "rshared" is not allowed (see allowed_bind_propagation)`},
		{name: "rootfs propagation in capitals", allowed: privateOnly, body: create(`,"rootfs_propagation":"SHARED"`), want: `libpod container create denied: rootfs propagation "shared" is not allowed (see allowed_bind_propagation)`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowedBindMounts: []string{"/srv/app", "/var/lib/containers/x"}, AllowedBindPropagation: tt.allowed})
			req := httptest.NewRequest(http.MethodPost, "/libpod/containers/create", bytes.NewBufferString(tt.body))
			reason, err := policy.inspect(nil, req, "/libpod/containers/create")
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.want {
				t.Fatalf("inspect() reason = %q, want %q", reason, tt.want)
			}
		})
	}
}
