package proxy

import (
	"bufio"
	"bytes"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/credentialstream"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/metrics"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
	"github.com/codeswhat/sockguard/v3/app/internal/upstream"
)

// expiringFront is a proxy front end whose requests carry a credential the test
// expires or removes, behind the logging and metrics writers serve uses.
type expiringFront struct {
	server  *httptest.Server
	expire  func()
	remove  func()
	logs    *safeBuffer
	audit   *safeBuffer
	errors  *safeBuffer
	ended   atomic.Int32
	closeFn func()
}

func newExpiringFront(t *testing.T, h2 bool, daemon http.Handler) *expiringFront {
	t.Helper()
	socketPath := tempSocketPath(t, "expiry")
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	upstreamServer := &http.Server{Handler: daemon}
	go func() { _ = upstreamServer.Serve(ln) }()

	f := &expiringFront{logs: &safeBuffer{}, audit: &safeBuffer{}, errors: &safeBuffer{}}
	logger := slog.New(slog.NewTextHandler(f.logs, nil))
	var offset atomic.Int64
	base := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	f.expire = func() { offset.Store(int64(2 * time.Hour)) }
	store := credentialstream.NewStore()
	f.remove = func() { store.Apply(nil) }
	stream := &credentialstream.Stream{
		State: store.State(credentialstream.Credential{ID: "team-a", Profile: "ci"},
			credentialstream.Lifetime{Expires: base.Add(time.Hour), HasExpiry: true}),
		Profile:      "ci",
		CredentialID: "team-a",
		Logger:       logger,
		OnStreamEnd:  func(string, string, credentialstream.Cause) { f.ended.Add(1) },
		Now:          func() time.Time { return base.Add(time.Duration(offset.Load())) },
		NewTimer: func(time.Duration) (<-chan time.Time, func()) {
			timer := time.NewTimer(time.Millisecond)
			return timer.C, func() { timer.Stop() }
		},
	}

	resolver := upstream.NewSingleSocket(socketPath)
	handler := WithFullDuplex(NewWithTransport(resolver, logger, Options{}))
	handler = WithUpstreamDeadlines(handler, time.Minute, false)
	handler = HijackHandlerWithDialer(resolver, time.Hour, logger, handler)
	inner := handler
	handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(w, r.WithContext(credentialstream.WithContext(r.Context(), stream)))
	})
	handler = metrics.NewRegistry().Middleware()(handler)
	auditLogger := logging.NewAuditLogger(f.audit)
	handler = logging.AuditLogMiddleware(auditLogger, logging.AuditOptions{})(handler)
	handler = logging.AccessLogMiddleware(logger)(handler)

	f.server = httptest.NewUnstartedServer(handler)
	f.server.Config.ErrorLog = log.New(f.errors, "", 0)
	if h2 {
		f.server.EnableHTTP2 = true
		f.server.StartTLS()
	} else {
		f.server.Start()
	}
	// A stream that should have been cut fails the test instead of hanging it.
	f.server.Client().Timeout = 10 * time.Second
	var closed atomic.Bool
	f.closeFn = func() {
		if closed.Swap(true) {
			return
		}
		f.server.Client().CloseIdleConnections()
		f.server.Close()
		_ = upstreamServer.Close()
		_ = auditLogger.Close()
	}
	t.Cleanup(f.closeFn)
	return f
}

func (f *expiringFront) stopBeing(cause credentialstream.Cause) {
	if cause == credentialstream.CauseRemoved {
		f.remove()
		return
	}
	f.expire()
}

// endlessDaemon sends one line and then holds the response open.
func endlessDaemon(w http.ResponseWriter, r *http.Request) {
	_, _ = io.WriteString(w, "first\n")
	_ = http.NewResponseController(w).Flush()
	<-r.Context().Done()
}

func (f *expiringFront) do(t *testing.T, method, path string, body io.Reader) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, f.server.URL+path, body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := f.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func waitForText(t *testing.T, what string, buf *safeBuffer, text string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(buf.String(), text) {
		if time.Now().After(deadline) {
			t.Fatalf("%s never contained %q: %s", what, text, buf.String())
		}
		time.Sleep(time.Millisecond)
	}
}

func TestCredentialStreamCutsHTTPStreams(t *testing.T) {
	for _, tt := range []struct {
		name, method, path string
		h2                 bool
	}{
		{name: "follow logs", method: http.MethodGet, path: "/v1.45/containers/abc/logs?follow=1&stdout=1"},
		{name: "follow logs over http/2", method: http.MethodGet, path: "/containers/abc/logs?follow=1", h2: true},
		{name: "events", method: http.MethodGet, path: "/events"},
		{name: "events over http/2", method: http.MethodGet, path: "/events", h2: true},
		{name: "stats", method: http.MethodGet, path: "/containers/abc/stats"},
		{name: "wait", method: http.MethodPost, path: "/containers/abc/wait"},
		{name: "build", method: http.MethodPost, path: "/build"},
		{name: "libpod build", method: http.MethodPost, path: "/libpod/build"},
		{name: "libpod local build", method: http.MethodPost, path: "/libpod/local/build"},
	} {
		for _, cause := range []credentialstream.Cause{credentialstream.CauseExpired, credentialstream.CauseRemoved} {
			t.Run(tt.name+" "+string(cause), func(t *testing.T) {
				f := newExpiringFront(t, tt.h2, http.HandlerFunc(endlessDaemon))
				resp := f.do(t, tt.method, tt.path, nil)
				reader := bufio.NewReader(resp.Body)
				if line, err := reader.ReadString('\n'); err != nil || line != "first\n" {
					t.Fatalf("first line = %q, %v", line, err)
				}
				f.stopBeing(cause)
				if _, err := io.ReadAll(reader); err == nil {
					t.Fatal("the stream ended cleanly, want a cut stream")
				}
				waitForText(t, "audit log", f.audit, `"reason_code":"client_credential_`+string(cause)+`"`)
				waitForText(t, "log", f.logs, `msg="client credential `+string(cause)+`; stream ended" reason_code=client_credential_`+string(cause)+` credential_id=team-a profile=ci`)
				if f.ended.Load() != 1 {
					t.Fatalf("ended = %d, want 1", f.ended.Load())
				}
				if all := f.errors.String() + f.logs.String(); strings.Contains(all, "panic") {
					t.Fatalf("a panic was logged: %s", all)
				}
			})
		}
	}
}

func TestCredentialStreamCutsABuildStillUploading(t *testing.T) {
	f := newExpiringFront(t, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).EnableFullDuplex()
		_, _ = io.WriteString(w, "first\n")
		_ = http.NewResponseController(w).Flush()
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	body, upload := io.Pipe()
	t.Cleanup(func() { _ = upload.Close() })
	go func() { _, _ = upload.Write(make([]byte, 4096)) }()
	resp := f.do(t, http.MethodPost, "/build", body)
	reader := bufio.NewReader(resp.Body)
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	f.expire()
	if _, err := io.ReadAll(reader); err == nil {
		t.Fatal("the build ended cleanly, want a cut stream")
	}
	waitForText(t, "audit log", f.audit, "client_credential_expired")
}

func TestCredentialStreamBeforeResponseHeadersIsUnauthorized(t *testing.T) {
	for _, tt := range []struct {
		name, method, path string
	}{
		{name: "follow logs", method: http.MethodGet, path: "/containers/abc/logs?follow=1"},
		{name: "build", method: http.MethodPost, path: "/build"},
		{name: "attach", method: http.MethodPost, path: "/containers/abc/attach"},
		{name: "exec start", method: http.MethodPost, path: "/exec/abc/start"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			arrived := make(chan struct{})
			release := make(chan struct{})
			f := newExpiringFront(t, false, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				close(arrived)
				select {
				case <-r.Context().Done():
				case <-release:
				}
			}))
			t.Cleanup(func() { close(release) })
			go func() { <-arrived; f.expire() }()
			resp := f.do(t, tt.method, tt.path, nil)
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(body), "client credential rejected") {
				t.Fatalf("status = %d body = %q, want the credential 401", resp.StatusCode, body)
			}
			waitForText(t, "audit log", f.audit, `"decision":"deny"`)
			if strings.Contains(f.logs.String(), "upstream request failed") {
				t.Fatalf("the expiry was reported as an upstream failure: %s", f.logs.String())
			}
		})
	}
}

func TestCredentialStreamLetsFiniteRequestsFinish(t *testing.T) {
	for _, tt := range []struct {
		name, method, path string
	}{
		{name: "container create", method: http.MethodPost, path: "/containers/create"},
		{name: "image pull", method: http.MethodPost, path: "/images/create?fromImage=alpine"},
		{name: "image push", method: http.MethodPost, path: "/images/alpine/push"},
		{name: "logs without follow", method: http.MethodGet, path: "/containers/abc/logs?stdout=1"},
		{name: "stats once", method: http.MethodGet, path: "/containers/abc/stats?stream=false"},
		{name: "stop", method: http.MethodPost, path: "/containers/abc/stop"},
		{name: "system df", method: http.MethodGet, path: "/system/df"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			arrived := make(chan struct{})
			release := make(chan struct{})
			f := newExpiringFront(t, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(arrived)
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, "done")
			}))
			go func() {
				<-arrived
				f.expire()
				// Longer than the watcher's test timer by far.
				time.Sleep(20 * time.Millisecond)
				close(release)
			}()
			resp := f.do(t, tt.method, tt.path, nil)
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != http.StatusCreated || string(body) != "done" {
				t.Fatalf("status = %d body = %q err = %v, want 201 done", resp.StatusCode, body, err)
			}
			if f.ended.Load() != 0 {
				t.Fatal("a finite request was counted as an ended stream")
			}
		})
	}
}

// upgradeDaemon answers an attach or exec upgrade, echoes what it reads, and
// keeps talking after the client half-closes.
func upgradeDaemon(halfClosed, gone chan struct{}, more chan string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		conn, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
		line, err := buf.ReadString('\n')
		if err != nil {
			return
		}
		_, _ = io.WriteString(conn, line)
		_, _ = io.Copy(io.Discard, buf)
		close(halfClosed)
		for msg := range more {
			if _, err := io.WriteString(conn, msg); err != nil {
				break
			}
		}
		close(gone)
	}
}

// Not parallel: it counts goroutines.
func TestCredentialStreamEndsHijackedSessions(t *testing.T) {
	for _, path := range []string{"/v1.45/containers/abc/attach", "/exec/abc/start", "/libpod/containers/abc/attach"} {
		for _, cause := range []credentialstream.Cause{credentialstream.CauseExpired, credentialstream.CauseRemoved} {
			t.Run(path+" "+string(cause), func(t *testing.T) {
				baseline := runtime.NumGoroutine()
				halfClosed, gone, more := make(chan struct{}), make(chan struct{}), make(chan string)
				f := newExpiringFront(t, false, upgradeDaemon(halfClosed, gone, more))

				conn, err := net.Dial("tcp", f.server.Listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.WriteString(conn, "POST "+path+" HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: 0\r\n\r\n")
				reader := bufio.NewReader(conn)
				resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
				if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
					t.Fatalf("upgrade response = %v, %v", resp, err)
				}
				_, _ = io.WriteString(conn, "hi\n")
				if line, err := reader.ReadString('\n'); err != nil || line != "hi\n" {
					t.Fatalf("echo = %q, %v", line, err)
				}

				// A half-closed stdin doesn't end the session.
				if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
					t.Fatal(err)
				}
				<-halfClosed
				more <- "still here\n"
				if line, err := reader.ReadString('\n'); err != nil || line != "still here\n" {
					t.Fatalf("after half-close = %q, %v", line, err)
				}

				f.stopBeing(cause)
				if rest, err := io.ReadAll(reader); err != nil && len(rest) != 0 {
					t.Fatalf("after the end read %q, %v", rest, err)
				}
				// The daemon leg is closed too: its next write fails.
				func() {
					defer close(more)
					deadline := time.After(3 * time.Second)
					for {
						select {
						case more <- "x":
						case <-gone:
							return
						case <-deadline:
							t.Fatal("the upstream leg is still open")
						}
					}
				}()
				waitForText(t, "audit log", f.audit, "client_credential_"+string(cause))
				if f.ended.Load() != 1 {
					t.Fatalf("ended = %d, want 1", f.ended.Load())
				}
				_ = conn.Close()
				f.closeFn()
				waitForGoroutineDrain(t, baseline, 3*time.Second)
			})
		}
	}
}

// Every route that can be exempt from both deadlines is on exactly one side.
// A new route fails here until it is placed in credentialEndingStreams and in
// one of these lists.
func TestCredentialStreamPlacesEveryExemptRoute(t *testing.T) {
	ends := []string{
		"GET /events",
		"GET /libpod/events",
		"GET /containers/{name:.*}/attach/ws",
		"POST /containers/{name:.*}/wait",
		"POST /libpod/containers/{name}/wait",
		"GET /containers/{name:.*}/logs",
		"GET /libpod/containers/{name}/logs",
		"GET /services/{id}/logs",
		"GET /tasks/{id}/logs",
		"GET /containers/{name:.*}/stats",
		"GET /libpod/containers/{name}/stats",
		"GET /libpod/containers/stats",
		"GET /containers/{name:.*}/top",
		"GET /libpod/containers/{name}/top",
		"GET /libpod/pods/{name}/top",
		"POST /build",
		"POST /libpod/build",
		"POST /session",
		"POST /grpc",
	}
	finishes := []string{
		"POST /images/create",
		"POST /libpod/images/pull",
		"POST /images/{name:.*}/push",
		"POST /libpod/images/{name:.*}/push",
		"POST /libpod/manifests/{name}/push",
		"POST /libpod/manifests/{name:.*}/registry/{destination:.*}",
		"POST /images/load",
		"POST /libpod/images/load",
		"GET /images/get",
		"GET /images/{name:.*}/get",
		"GET /libpod/images/export",
		"GET /libpod/images/{name:.*}/get",
		"GET /containers/{name:.*}/export",
		"GET /libpod/containers/{name}/export",
		"GET /containers/{name:.*}/archive",
		"PUT /containers/{name:.*}/archive",
		"GET /libpod/containers/{name}/archive",
		"PUT /libpod/containers/{name}/archive",
		"POST /commit",
		"POST /libpod/commit",
		"POST /libpod/kube/play",
		"POST /libpod/play/kube",
		"POST /plugins/create",
		"POST /plugins/pull",
		"POST /plugins/{name:.*}/upgrade",
		"POST /plugins/{name:.*}/push",
		"POST /build/prune",
		"POST /containers/prune",
		"POST /images/prune",
		"POST /networks/prune",
		"POST /volumes/prune",
		"POST /libpod/containers/prune",
		"POST /libpod/images/prune",
		"POST /libpod/networks/prune",
		"POST /libpod/pods/prune",
		"POST /libpod/system/prune",
		"POST /libpod/volumes/prune",
	}

	var exempt []string
	for _, e := range route.Entries() {
		switch e.Stream {
		case route.StreamAlways, route.StreamQueryFollow, route.StreamQueryStreamDefTrue, route.StreamQueryStream, route.StreamLongFinite:
			exempt = append(exempt, e.Method+" "+e.Pattern)
		}
	}
	// Listed although they keep the deadlines.
	bounded := []string{"POST /libpod/local/build", "GET /libpod/pods/stats"}
	for _, r := range bounded {
		if !slices.ContainsFunc(route.Entries(), func(e route.Entry) bool { return e.Method+" "+e.Pattern == r }) {
			t.Errorf("%s is not a route", r)
		}
		if !credentialEndingStreams[r] {
			t.Errorf("credentialEndingStreams[%q] is not set", r)
		}
	}
	placed := slices.Concat(ends, finishes)
	slices.Sort(placed)
	slices.Sort(exempt)
	if !slices.Equal(placed, exempt) {
		var diff bytes.Buffer
		for _, r := range exempt {
			if !slices.Contains(placed, r) {
				diff.WriteString("\nnot placed: " + r)
			}
		}
		for _, r := range placed {
			if !slices.Contains(exempt, r) {
				diff.WriteString("\nnot an exempt route: " + r)
			}
		}
		t.Fatalf("placed routes differ from the exempt ones:%s", diff.String())
	}
	if want := len(placed) + len(bounded); len(credentialEndingStreams) != want {
		t.Fatalf("credentialEndingStreams has %d routes, want %d", len(credentialEndingStreams), want)
	}
	for side, routes := range map[bool][]string{true: ends, false: finishes} {
		for _, r := range routes {
			got, ok := credentialEndingStreams[r]
			if !ok || got != side {
				t.Errorf("credentialEndingStreams[%q] = %v (present %v), want %v", r, got, ok, side)
			}
		}
	}
}

func TestEndsWithCredential(t *testing.T) {
	for _, tt := range []struct {
		method, target string
		podman, want   bool
	}{
		{method: "GET", target: "/events", want: true},
		{method: "GET", target: "/v1.45/containers/a/logs?follow=true", want: true},
		{method: "GET", target: "/containers/a/logs"},
		{method: "GET", target: "/containers/a/logs?follow=0"},
		{method: "GET", target: "/services/a/logs?follow=1", want: true},
		{method: "GET", target: "/tasks/a/logs"},
		{method: "GET", target: "/containers/a/stats", want: true},
		{method: "GET", target: "/containers/a/stats?stream=false"},
		{method: "GET", target: "/containers/a/top?stream=1"},
		{method: "GET", target: "/containers/a/top?stream=1", podman: true, want: true},
		{method: "GET", target: "/libpod/pods/a/top?stream=true", podman: true, want: true},
		{method: "GET", target: "/libpod/pods/a/top", podman: true},
		{method: "GET", target: "/libpod/pods/stats", podman: true, want: true},
		{method: "GET", target: "/v5.0.0/libpod/pods/stats?all=true&stream=true", podman: true, want: true},
		{method: "GET", target: "/libpod/pods/stats?stream=false", podman: true},
		// Ambiguous on Podman: exempt from no deadline, ended all the same.
		{method: "GET", target: "/libpod/containers/a/logs?follow=true&Follow=false", podman: true, want: true},
		{method: "GET", target: "/libpod/containers/a/b/logs?follow=true", podman: true, want: true},
		{method: "POST", target: "/containers/a/wait", want: true},
		{method: "POST", target: "/build", want: true},
		{method: "POST", target: "/v5.0.0/libpod/local/build", podman: true, want: true},
		{method: "POST", target: "/session", want: true},
		{method: "POST", target: "/images/create"},
		{method: "GET", target: "/containers/a/archive"},
		{method: "POST", target: "/containers/a/restart"},
		{method: "POST", target: "/containers/create"},
		{method: "GET", target: "/system/df"},
		{method: "GET", target: "/not/a/route"},
	} {
		r := httptest.NewRequest(tt.method, tt.target, nil)
		if got := endsWithCredential(httptest.NewRecorder(), r, tt.podman, false); got != tt.want {
			t.Errorf("%s %s (podman %v) = %v, want %v", tt.method, tt.target, tt.podman, got, tt.want)
		}
	}
}
