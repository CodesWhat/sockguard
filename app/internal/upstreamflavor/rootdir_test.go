package upstreamflavor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProbeDockerRootDir(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		status  int
		body    string
		want    string
		wantErr string
	}{
		{name: "docker", status: http.StatusOK, body: `{"DockerRootDir":"/var/lib/docker","CgroupVersion":"2"}`, want: "/var/lib/docker"},
		{name: "relocated", status: http.StatusOK, body: `{"DockerRootDir":"/data/docker"}`, want: "/data/docker"},
		{name: "absent", status: http.StatusOK, body: `{"ID":"x"}`, wantErr: "no string DockerRootDir"},
		{name: "null", status: http.StatusOK, body: `{"DockerRootDir":null}`, wantErr: "not an absolute path"},
		{name: "numeric", status: http.StatusOK, body: `{"DockerRootDir":1}`, wantErr: "no string DockerRootDir"},
		{name: "empty", status: http.StatusOK, body: `{"DockerRootDir":""}`, wantErr: "not an absolute path"},
		{name: "relative", status: http.StatusOK, body: `{"DockerRootDir":"var/lib/docker"}`, wantErr: "not an absolute path"},
		{name: "bad json", status: http.StatusOK, body: `{`, wantErr: "upstream daemon root: decode"},
		{name: "http error", status: http.StatusInternalServerError, body: `{"DockerRootDir":"/var/lib/docker"}`, wantErr: "upstream daemon root: GET /info returned HTTP 500"},
		{name: "oversized", status: http.StatusOK, body: `{"x":"` + strings.Repeat("a", maxInfoBodyBytes) + `"}`, wantErr: "exceeds"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/info" {
					t.Errorf("request = %s %s, want GET /info", r.Method, r.URL.Path)
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()
			got, err := ProbeDockerRootDir(context.Background(), rewriteClient(srv))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want containing %q", err, tt.wantErr)
				}
				if got != "" {
					t.Fatalf("root = %q on error, want empty", got)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("ProbeDockerRootDir() = %q, %v, want %q", got, err, tt.want)
			}
		})
	}
}

func TestProbeDockerRootDirNilClient(t *testing.T) {
	t.Parallel()
	if _, err := ProbeDockerRootDir(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "upstream daemon root: no upstream client") {
		t.Fatalf("error = %v, want the nil client error", err)
	}
}

func TestProbeDockerRootDirDoesNotFollowRedirects(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/info" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`{"DockerRootDir":"/redirected"}`))
	}))
	defer srv.Close()
	if _, err := ProbeDockerRootDir(context.Background(), rewriteClient(srv)); err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("error = %v, want the redirect refused", err)
	}
}
