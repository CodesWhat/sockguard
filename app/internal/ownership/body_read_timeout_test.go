package ownership

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// A client that declares a body and then stalls must not hold the request open
// while the ownership layer waits on it. The filter's own read deadline is
// cleared before this layer runs, so this layer needs one of its own.
func TestOwnershipBodyReadsAreBoundedInTime(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		path string
	}{
		{name: "commit", path: "/commit?container=owned&repo=team/app"},
		{name: "container create", path: "/containers/create"},
		{name: "volume create", path: "/volumes/create"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fi := fakeInspector{resources: map[string]map[string]inspectResult{
				"containers": {"owned": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true}},
			}}
			forwarded := make(chan struct{}, 1)
			opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner", BodyReadTimeout: 200 * time.Millisecond}
			ownership := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(
				http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					forwarded <- struct{}{}
					w.WriteHeader(http.StatusCreated)
				}))
			var meta *logging.RequestMeta
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				meta = &logging.RequestMeta{RolloutMode: "enforce"}
				ownership.ServeHTTP(w, r.WithContext(logging.WithMeta(r.Context(), meta)))
			}))
			defer srv.Close()

			conn, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			// Declare 1000 bytes, send 2, then go quiet.
			_, err = fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"", tt.path)
			if err != nil {
				t.Fatal(err)
			}

			start := time.Now()
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("no response to a stalled body: %v", err)
			}
			defer resp.Body.Close()
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Fatalf("response took %v, want it bounded by the body read timeout", elapsed)
			}
			if resp.StatusCode != http.StatusRequestTimeout {
				t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusRequestTimeout)
			}
			select {
			case <-forwarded:
				t.Fatal("a request whose body never arrived was forwarded")
			default:
			}
			if !strings.Contains(meta.ReasonCode, reasonCodeOwnerRequestBodyTimeout) {
				t.Fatalf("reason code = %q, want %q", meta.ReasonCode, reasonCodeOwnerRequestBodyTimeout)
			}
		})
	}
}
