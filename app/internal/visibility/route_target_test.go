package visibility

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// libpodRead returns a classifier over the /libpod reads the gate resolves to
// kind, answering with the identifier the route carries.
func libpodRead(kind dockerresource.Kind) func(string) (string, bool) {
	return func(normPath string) (string, bool) {
		t := readTarget(normPath)
		return t.identifier, t.ok && t.libpod && t.kind == kind
	}
}

var (
	libpodContainerRead = libpodRead(dockerresource.KindContainer)
	libpodImageRead     = libpodRead(dockerresource.KindImage)
	libpodPodRead       = libpodRead(dockerresource.KindLibpodPod)
	libpodNetworkRead   = libpodRead(dockerresource.KindLibpodNetwork)
	libpodVolumeRead    = libpodRead(dockerresource.KindVolume)
	libpodSecretRead    = libpodRead(dockerresource.KindSecret)
)

// libpodExecRead resolves GET /libpod/exec/{id}/json.
func libpodExecRead(normPath string) (string, bool) {
	t := readTarget(normPath)
	return t.identifier, t.ok && t.libpod && t.exec
}

// networkInspectRead resolves a Docker-compat GET /networks/{id}.
func networkInspectRead(normPath string) (string, bool) {
	t := readTarget(normPath)
	return t.identifier, t.ok && !t.libpod && t.kind == dockerresource.KindNetwork && t.tail == ""
}

// dockerRead returns a classifier over the Docker-compat reads the gate
// resolves to kind, answering with the identifier the route carries.
func dockerRead(kind dockerresource.Kind) func(string) (string, bool) {
	return func(normPath string) (string, bool) {
		t := readTarget(normPath)
		return t.identifier, t.ok && !t.libpod && t.kind == kind
	}
}

var (
	dockerContainerRead = dockerRead(dockerresource.KindContainer)
	dockerImageRead     = dockerRead(dockerresource.KindImage)
	dockerVolumeRead    = dockerRead(dockerresource.KindVolume)
	dockerServiceRead   = dockerRead(dockerresource.KindService)
	dockerSecretRead    = dockerRead(dockerresource.KindSecret)
	dockerConfigRead    = dockerRead(dockerresource.KindConfig)
	dockerNodeRead      = dockerRead(dockerresource.KindNode)
)

// dockerExecRead resolves GET /exec/{id}/json.
func dockerExecRead(normPath string) (string, bool) {
	t := readTarget(normPath)
	return t.identifier, t.ok && !t.libpod && t.exec
}

func TestTargetKeepsTheGatesLegacyReadings(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		path string
		want string
		ok   bool
	}{
		// Podman's {name} is one segment, but the gate reads everything before
		// the tail.
		{"/libpod/containers/a/b/logs", "a/b", true},
		{"/libpod/images/reg.io/team/app/changes", "reg.io/team/app", true},
		// A single-segment route stays single.
		{"/libpod/pods/a/b/json", "", false},
		{"/libpod/volumes/a/b/json", "", false},
		// The experimental checkpoint listing has no catalog row.
		{"/containers/a/b/checkpoints", "a/b", true},
		{"/containers//checkpoints", "", false},
		// Volume names are greedy, exec names are read as one segment.
		{"/volumes/a/b", "a/b", true},
		{"/exec/a/b/json", "", false},
		// resolve answers for names no local image has.
		{"/libpod/images/web/resolve", "", false},
	} {
		got := pathTarget(tc.path)
		if got.ok != tc.ok || got.identifier != tc.want {
			t.Errorf("pathTarget(%q) = (%q, %v), want (%q, %v)", tc.path, got.identifier, got.ok, tc.want, tc.ok)
		}
	}
}

func TestRequestTargetReadsTheStampedRoute(t *testing.T) {
	t.Parallel()
	const normPath = "/containers/web/json"
	m, ok := route.Lookup(http.MethodGet, normPath)
	if !ok {
		t.Fatal("no route for " + normPath)
	}
	meta := &logging.RequestMeta{}
	meta.SetNormPath(http.MethodGet, normPath)
	if meta.Route != m || !meta.RouteFound {
		t.Fatal("SetNormPath did not stamp the route")
	}
	req := httptest.NewRequest(http.MethodGet, normPath, nil).WithContext(logging.WithMeta(context.Background(), meta))
	got := requestTarget(httptest.NewRecorder(), req, normPath)
	if !got.ok || got.kind != dockerresource.KindContainer || got.identifier != "web" {
		t.Errorf("requestTarget = %+v, want the web container", got)
	}

	post := httptest.NewRequest(http.MethodPost, "/containers/web/attach", nil)
	if got := requestTarget(httptest.NewRecorder(), post, "/containers/web/attach"); !got.post || got.identifier != "web" {
		t.Errorf("requestTarget(POST attach) = %+v, want the web container as a data post", got)
	}
}
