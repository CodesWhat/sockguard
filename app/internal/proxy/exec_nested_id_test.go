package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// moby registers POST /exec/{name:.*}/start, so /exec/a/b/start starts the exec
// "a/b". The hijack check, the stream class and the deadline class have to
// read it the way /exec/abc/start is read.
func TestNestedExecStartIsHijackedAndStreamed(t *testing.T) {
	t.Parallel()
	for _, target := range []string{"/exec/a/b/start", "/v1.45/exec/a/b/start", "/exec/a/b/c/start"} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodPost, target, nil)
			if !isHijackRequest(httptest.NewRecorder(), req) {
				t.Error("nested exec start is not a hijack request")
			}
			if !IsStreamingRequest(httptest.NewRecorder(), req) {
				t.Error("nested exec start is not a streaming request")
			}
			plain := httptest.NewRequest(http.MethodPost, "/exec/abc/start", nil)
			if got, want := isLongLivedUpstreamRequestForFlavor(httptest.NewRecorder(), req, false), isLongLivedUpstreamRequestForFlavor(httptest.NewRecorder(), plain, false); got != want {
				t.Errorf("nested exec start long-lived = %v, plain exec start = %v", got, want)
			}
			if !IsAlwaysStreamingPath(http.MethodPost, "/exec/a/b/start") {
				t.Error("nested exec start is not an always-streaming path")
			}
		})
	}
}

// Podman's libpod exec ID is one segment, so a nested libpod path stays no
// hijack candidate.
func TestNestedLibpodExecStartIsNotHijacked(t *testing.T) {
	t.Parallel()
	req := httptest.NewRequest(http.MethodPost, "/libpod/exec/a/b/start", nil)
	if isHijackRequest(httptest.NewRecorder(), req) {
		t.Error("nested libpod exec start is a hijack request")
	}
}
