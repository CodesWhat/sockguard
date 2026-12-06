package ownership

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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

// deadlineRecordingWriter records every read deadline the middleware sets.
type deadlineRecordingWriter struct {
	*httptest.ResponseRecorder
	mu        sync.Mutex
	deadlines []time.Time
}

func (w *deadlineRecordingWriter) SetReadDeadline(t time.Time) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.deadlines = append(w.deadlines, t)
	return nil
}

func (w *deadlineRecordingWriter) recorded() []time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]time.Time(nil), w.deadlines...)
}

// A valid create is read under a finite deadline that is cleared again before
// the request is forwarded, so a streaming upstream exchange is not cut short
// by the body read bound.
func TestOwnershipClearsBodyReadDeadlineBeforeForwarding(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner", BodyReadTimeout: time.Minute}
	w := &deadlineRecordingWriter{ResponseRecorder: httptest.NewRecorder()}
	forwarded := false
	handler := middlewareWithDeps(testLogger(), opts, fakeInspector{}.inspectResource, fakeInspector{}.inspectExec)(
		http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			forwarded = true
			var body struct{ Labels map[string]string }
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode forwarded body: %v", err)
			}
			if got := body.Labels["com.sockguard.owner"]; got != "job-123" {
				t.Errorf("forwarded owner label = %q, want job-123", got)
			}
			got := w.recorded()
			if len(got) != 2 {
				t.Fatalf("read deadlines recorded before forwarding = %v, want a finite one then a cleared one", got)
			}
			if got[0].IsZero() || !got[0].After(time.Now()) {
				t.Errorf("first deadline = %v, want a finite deadline in the future", got[0])
			}
			if !got[1].IsZero() {
				t.Errorf("second deadline = %v, want it cleared to zero before forwarding", got[1])
			}
			rw.WriteHeader(http.StatusCreated)
		}))

	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"Labels":{"existing":"value"}}`))
	req.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(w, req)

	if !forwarded {
		t.Fatalf("request was not forwarded: status = %d body = %s", w.Code, w.Body.String())
	}
	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusCreated)
	}
	if got := w.recorded(); len(got) != 2 {
		t.Fatalf("read deadlines after the request = %v, want exactly two", got)
	}
}
