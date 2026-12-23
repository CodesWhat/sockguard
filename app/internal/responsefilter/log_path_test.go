package responsefilter

import (
	"io"
	"net/http"
	"testing"
)

// Podman's native inspect publishes the log file's host path twice, as LogPath
// and as HostConfig.LogConfig.Path.
func TestLogConfigPathRedaction(t *testing.T) {
	t.Parallel()

	const (
		logPath = "/var/lib/containers/storage/overlay-containers/abc/userdata/ctr.log"
		body    = `{"LogPath":"` + logPath + `","HostConfig":{"LogConfig":{"Type":"k8s-file","Config":null,"Path":"` + logPath + `","Tag":"x","Size":"0B"}}}`
	)
	for _, test := range []struct {
		name string
		opts Options
		body string
		want string
	}{
		{"redacted", Options{RedactMountPaths: true}, body,
			`{"LogPath":"<redacted>","HostConfig":{"LogConfig":{"Type":"k8s-file","Config":null,"Path":"<redacted>","Tag":"x","Size":"0B"}}}`},
		{"option off", Options{RedactSensitiveData: true}, body, body},
		{"docker has no path", Options{RedactMountPaths: true},
			`{"HostConfig":{"LogConfig":{"Type":"json-file","Config":{}}}}`,
			`{"HostConfig":{"LogConfig":{"Type":"json-file","Config":{}}}}`},
		{"no log config", Options{RedactMountPaths: true}, `{"HostConfig":{}}`, `{"HostConfig":{}}`},
		{"null log config", Options{RedactMountPaths: true}, `{"HostConfig":{"LogConfig":null}}`, `{"HostConfig":{"LogConfig":null}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			for _, path := range []string{"/containers/abc/json", "/libpod/containers/abc/json"} {
				resp := newResponseForTest(t, http.MethodGet, path, test.body)
				if err := New(test.opts).ModifyResponse(resp); err != nil {
					t.Fatalf("%s: %v", path, err)
				}
				got, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("%s: read body: %v", path, err)
				}
				assertSameJSONForTest(t, path, got, test.want)
			}
		})
	}
}

func TestLogConfigUnexpectedShapeIsRejected(t *testing.T) {
	t.Parallel()

	resp := newResponseForTest(t, http.MethodGet, "/containers/abc/json", `{"HostConfig":{"LogConfig":"/var/log/ctr.log"}}`)
	if err := New(Options{RedactMountPaths: true}).ModifyResponse(resp); err == nil {
		t.Fatal("a LogConfig that isn't an object was forwarded")
	}
}
