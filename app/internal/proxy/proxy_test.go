package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/bodycodec"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/responsefilter"
	"github.com/codeswhat/sockguard/v3/app/internal/upstream"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// tempSocketPath returns a unique /tmp unix-socket path for a test. Uses
// os.CreateTemp so parallel tests and interrupted prior runs never collide,
// and /tmp (not t.TempDir()) to keep the path under macOS's 104-byte
// sun_path limit. t.Cleanup removes the path after the test.
func tempSocketPath(t *testing.T, label string) string {
	t.Helper()
	f, err := os.CreateTemp("/tmp", "dp-"+label+"-*.sock")
	if err != nil {
		t.Fatalf("create temp socket: %v", err)
	}
	path := f.Name()
	_ = f.Close()
	_ = os.Remove(path)
	t.Cleanup(func() { _ = os.Remove(path) })
	return path
}

func TestNew_ErrorHandler(t *testing.T) {
	t.Parallel()
	// Point at a socket that does not exist so the error handler fires.
	socketPath := "/tmp/dp-nonexistent-socket.sock"
	rp := NewWithOptions(socketPath, testLogger(), Options{})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rp.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Errorf("expected status %d, got %d", http.StatusBadGateway, rec.Code)
	}

	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("expected Content-Type application/json, got %s", ct)
	}

	var body httpjson.ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("response body is not valid JSON: %v", err)
	}
	if body.Message != "upstream Docker socket unreachable" {
		t.Errorf("unexpected message: %s", body.Message)
	}
	if strings.Contains(rec.Body.String(), socketPath) {
		t.Fatalf("response leaked upstream socket path: %q", rec.Body.String())
	}
}

type authorityRecordingTransport struct {
	host string
}

func (rt *authorityRecordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.host = req.Host
	return &http.Response{
		StatusCode: http.StatusNoContent,
		Header:     make(http.Header),
		Body:       http.NoBody,
		Request:    req,
	}, nil
}

func TestReverseProxyUsesDaemonHost(t *testing.T) {
	t.Parallel()

	transport := &authorityRecordingTransport{}
	rp := NewWithTransport(transport, testLogger(), Options{})
	req := httptest.NewRequest(http.MethodGet, "http://client.example/version", nil)
	rec := httptest.NewRecorder()
	rp.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	if transport.host != "docker" {
		t.Errorf("upstream Host = %q, want docker", transport.host)
	}
	if req.Host != "client.example" {
		t.Errorf("inbound Host = %q, want client.example", req.Host)
	}
}

func TestReverseProxyPreservesUpstreamBasePath(t *testing.T) {
	t.Parallel()
	requestURI := make(chan string, 1)
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestURI <- r.RequestURI
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(daemon.Close)
	ep, err := upstream.BuildEndpoint(upstream.EndpointSpec{
		Address:               "tcp://" + strings.TrimPrefix(daemon.URL, "http://") + "/gateway%2Fdocker/",
		InsecureAllowPlainTCP: true,
	})
	if err != nil {
		t.Fatalf("BuildEndpoint: %v", err)
	}
	resolver, err := upstream.New([]upstream.Endpoint{ep}, upstream.Options{Interval: -1})
	if err != nil {
		t.Fatalf("upstream.New: %v", err)
	}
	rp := NewWithTransport(resolver, testLogger(), Options{})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://client/v1.52/containers/a%2Fb/json?all=1", nil)
	rp.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	if got := <-requestURI; got != "/gateway%2Fdocker/v1.52/containers/a%2Fb/json?all=1" {
		t.Fatalf("daemon RequestURI = %q, want prefixed escaped path", got)
	}
}

func TestReverseProxyBasePathKeepsOriginalRouteForResponsePolicy(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		target     string
		body       string
		filterOpts responsefilter.Options
		wantStatus int
	}{
		{
			name:       "container inspect redaction",
			target:     "/v1.53/containers/abc/json?size=1",
			body:       `{"Config":{"Env":["SECRET=value"]}}`,
			filterOpts: responsefilter.Options{RedactContainerEnv: true},
			wantStatus: http.StatusOK,
		},
		{
			name:       "attestation statement fails closed",
			target:     "/v1.53/images/alpine/attestations?statement=true&platform=linux",
			body:       `{"statement":"SECRET=value"}`,
			wantStatus: http.StatusBadGateway,
		},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			requestURI := make(chan string, 1)
			daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requestURI <- r.RequestURI
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tt.body))
			}))
			t.Cleanup(daemon.Close)
			ep, err := upstream.BuildEndpoint(upstream.EndpointSpec{
				Address:               "tcp://" + strings.TrimPrefix(daemon.URL, "http://") + "/gateway",
				InsecureAllowPlainTCP: true,
			})
			if err != nil {
				t.Fatalf("BuildEndpoint: %v", err)
			}
			resolver, err := upstream.New([]upstream.Endpoint{ep}, upstream.Options{Interval: -1})
			if err != nil {
				t.Fatalf("upstream.New: %v", err)
			}
			responsePolicy := responsefilter.New(tt.filterOpts)
			var policyPath, policyQuery string
			rp := NewWithTransport(resolver, testLogger(), Options{
				ModifyResponse: func(resp *http.Response) error {
					policyPath = resp.Request.URL.Path
					policyQuery = resp.Request.URL.RawQuery
					return responsePolicy.ModifyResponse(resp)
				},
			})
			rec := httptest.NewRecorder()
			rp.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://client"+tt.target, nil))
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tt.wantStatus, rec.Body.String())
			}
			wantPath, wantQuery, _ := strings.Cut(tt.target, "?")
			if policyPath != wantPath || policyQuery != wantQuery {
				t.Fatalf("ModifyResponse classified Path=%q Query=%q, want %q %q", policyPath, policyQuery, wantPath, wantQuery)
			}
			if got := <-requestURI; got != "/gateway"+tt.target {
				t.Fatalf("daemon RequestURI = %q, want %q", got, "/gateway"+tt.target)
			}
			if strings.Contains(rec.Body.String(), "SECRET=value") {
				t.Fatalf("sensitive response was not redacted or rejected: %s", rec.Body.String())
			}
		})
	}
}

func TestNew_ErrorHandlerOmitsUntrustedErrorText(t *testing.T) {
	t.Parallel()
	var logs strings.Builder
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	rp := NewWithOptions("/tmp/unused.sock", logger, Options{})
	req := httptest.NewRequest(http.MethodPost, "/build", nil)
	req.TransferEncoding = []string{"chunked"}
	rec := httptest.NewRecorder()
	const canary = "private-trailer-value"
	rp.ErrorHandler(rec, req, errors.New("body read failed: "+canary))
	if rec.Code != http.StatusBadGateway || !strings.Contains(logs.String(), "upstream request failed") {
		t.Fatal("expected a logged upstream failure and a bad gateway response")
	}
	if strings.Contains(logs.String(), canary) || strings.Contains(rec.Body.String(), canary) {
		t.Fatal("upstream failure exposed untrusted error text")
	}
}

func TestNew_ErrorHandlerEncodeFailure(t *testing.T) {
	t.Parallel()
	rp := NewWithOptions("/tmp/does-not-matter.sock", testLogger(), Options{})
	writer := &erroringResponseWriter{}
	req := httptest.NewRequest(http.MethodGet, "/test", nil)

	rp.ErrorHandler(writer, req, errors.New("boom"))

	if writer.status != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d", writer.status, http.StatusBadGateway)
	}
}

// TestNew_ErrorHandlerDoesNotLogWarnOnSuccessfulEncode verifies that the warn
// log "failed to encode error response" is only emitted when httpjson.Write
// returns a non-nil error — i.e., the condition is "!= nil", not "== nil".
// Kills mutant: CONDITIONALS_NEGATION proxy.go:68 ("encErr != nil" → "encErr == nil").
func TestNew_ErrorHandlerDoesNotLogWarnOnSuccessfulEncode(t *testing.T) {
	t.Parallel()
	var logBuf strings.Builder
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	rp := NewWithOptions("/tmp/does-not-matter.sock", logger, Options{})

	// Use a normal recorder — httpjson.Write succeeds, so encErr == nil.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rp.ErrorHandler(rec, req, errors.New("dial boom"))

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadGateway)
	}

	// The warn log must NOT appear when encoding succeeds.
	if strings.Contains(logBuf.String(), "failed to encode error response") {
		t.Fatalf("unexpected warn log emitted on successful encode: %s", logBuf.String())
	}
}

// TestNew_ErrorHandlerLogsWarnOnEncodeFailure confirms the opposite: warn IS
// logged when httpjson.Write returns an error (encErr != nil path is exercised).
// Together with TestNew_ErrorHandlerDoesNotLogWarnOnSuccessfulEncode this kills
// the CONDITIONALS_NEGATION mutant by covering both outcomes of the condition.
func TestNew_ErrorHandlerLogsWarnOnEncodeFailure(t *testing.T) {
	t.Parallel()
	var logBuf strings.Builder
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	rp := NewWithOptions("/tmp/does-not-matter.sock", logger, Options{})

	// erroringResponseWriter.Write always returns io.ErrClosedPipe, causing
	// httpjson.Write to return an error.
	writer := &erroringResponseWriter{}
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rp.ErrorHandler(writer, req, errors.New("dial boom"))

	if !strings.Contains(logBuf.String(), "failed to encode error response") {
		t.Fatalf("expected warn log on encode failure, got: %s", logBuf.String())
	}
}

func TestNew_ErrorHandlerLogsRequestCorrelation(t *testing.T) {
	t.Parallel()
	var logBuf strings.Builder
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	rp := NewWithOptions("/tmp/does-not-matter.sock", logger, Options{})

	meta := &logging.RequestMeta{
		Decision:        "allow",
		Rule:            1,
		NormPath:        "/info",
		ClientRequestID: "client-456",
	}
	req := httptest.NewRequest(http.MethodGet, "/v1.45/info", nil)
	req.Header.Set("X-Request-ID", "trusted-123")
	req = req.WithContext(logging.WithMeta(req.Context(), meta))

	rec := httptest.NewRecorder()
	rp.ErrorHandler(rec, req, errors.New("dial boom"))

	logOutput := logBuf.String()
	if !strings.Contains(logOutput, `"msg":"upstream request failed"`) {
		t.Fatalf("expected upstream failure log, got: %s", logOutput)
	}
	if !strings.Contains(logOutput, `"request_id":"trusted-123"`) {
		t.Fatalf("expected request_id in proxy error log, got: %s", logOutput)
	}
	if !strings.Contains(logOutput, `"client_request_id":"client-456"`) {
		t.Fatalf("expected client_request_id in proxy error log, got: %s", logOutput)
	}
	if !strings.Contains(logOutput, `"normalized_path":"/info"`) {
		t.Fatalf("expected normalized_path in proxy error log, got: %s", logOutput)
	}
	if !strings.Contains(logOutput, `"decision":"allow"`) {
		t.Fatalf("expected decision in proxy error log, got: %s", logOutput)
	}
	if !strings.Contains(logOutput, `"rule":1`) {
		t.Fatalf("expected rule in proxy error log, got: %s", logOutput)
	}
}

func TestNew_ErrorHandlerStampsRequestMetaReasonCode(t *testing.T) {
	t.Parallel()
	rp := NewWithOptions("/tmp/does-not-matter.sock", testLogger(), Options{})

	meta := &logging.RequestMeta{Decision: "allow", ReasonCode: "matched_allow_rule", Reason: "allow"}
	req := httptest.NewRequest(http.MethodGet, "/info", nil)
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	rec := httptest.NewRecorder()

	rp.ErrorHandler(rec, req, errors.New("dial boom"))

	if meta.ReasonCode != reasonCodeUpstreamSocketUnreachable {
		t.Fatalf("ReasonCode = %q, want %q", meta.ReasonCode, reasonCodeUpstreamSocketUnreachable)
	}
	if meta.Reason != "upstream Docker socket unreachable" {
		t.Fatalf("Reason = %q, want %q", meta.Reason, "upstream Docker socket unreachable")
	}
}

func TestNew_ErrorHandlerStampsResponseRejectedReasonCode(t *testing.T) {
	t.Parallel()
	rp := NewWithOptions("/tmp/does-not-matter.sock", testLogger(), Options{})

	meta := &logging.RequestMeta{Decision: "allow", ReasonCode: "matched_allow_rule", Reason: "allow"}
	req := httptest.NewRequest(http.MethodGet, "/containers/json", nil)
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	rec := httptest.NewRecorder()

	rp.ErrorHandler(rec, req, responsefilter.ErrResponseRejected)

	if meta.ReasonCode != reasonCodeUpstreamResponseRejected {
		t.Fatalf("ReasonCode = %q, want %q", meta.ReasonCode, reasonCodeUpstreamResponseRejected)
	}
	if meta.Reason != "upstream Docker response rejected by sockguard policy" {
		t.Fatalf("Reason = %q, want %q", meta.Reason, "upstream Docker response rejected by sockguard policy")
	}
}

func TestNew_ErrorHandlerMapsDeadlineExceededToGatewayTimeout(t *testing.T) {
	t.Parallel()
	rp := NewWithOptions("/tmp/does-not-matter.sock", testLogger(), Options{})

	meta := &logging.RequestMeta{Decision: "allow", ReasonCode: "matched_allow_rule", Reason: "allow"}
	req := httptest.NewRequest(http.MethodGet, "/containers/json", nil)
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	rec := httptest.NewRecorder()

	rp.ErrorHandler(rec, req, fmt.Errorf("proxy: %w", context.DeadlineExceeded))

	if rec.Code != http.StatusGatewayTimeout {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusGatewayTimeout)
	}
	if meta.ReasonCode != reasonCodeUpstreamRequestTimeout {
		t.Fatalf("ReasonCode = %q, want %q", meta.ReasonCode, reasonCodeUpstreamRequestTimeout)
	}
	if meta.Reason != "upstream request timed out" {
		t.Fatalf("Reason = %q, want %q", meta.Reason, "upstream request timed out")
	}
}

// startMockDocker creates a Unix socket with an HTTP server that echoes
// the request method and path as JSON. Returns the socket path; the
// server is shut down via t.Cleanup.
func startMockDocker(t *testing.T) string {
	t.Helper()
	socketPath := tempSocketPath(t, "proxy")

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, `{"method":%q,"path":%q}`, r.Method, r.URL.Path)
		}),
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	return socketPath
}

func TestNew_ForwardsRequests(t *testing.T) {
	t.Parallel()
	socketPath := startMockDocker(t)
	rp := NewWithOptions(socketPath, testLogger(), Options{})

	tests := []struct {
		method string
		path   string
	}{
		{"GET", "/containers/json"},
		{"GET", "/v1.45/info"},
		{"POST", "/containers/create"},
		{"DELETE", "/containers/abc123"},
		{"HEAD", "/_ping"},
	}

	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, nil)
			rec := httptest.NewRecorder()
			rp.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d; body: %s", rec.Code, rec.Body.String())
			}

			if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
				t.Errorf("expected Content-Type application/json, got %s", ct)
			}

			// HEAD responses have no body
			if tt.method == "HEAD" {
				return
			}

			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("invalid JSON: %v — body: %s", err, rec.Body.String())
			}
			if body["method"] != tt.method {
				t.Errorf("upstream saw method %q, want %q", body["method"], tt.method)
			}
			if body["path"] != tt.path {
				t.Errorf("upstream saw path %q, want %q", body["path"], tt.path)
			}
		})
	}
}

func TestNew_PreservesResponseBody(t *testing.T) {
	t.Parallel()
	socketPath := startMockDocker(t)
	rp := NewWithOptions(socketPath, testLogger(), Options{})

	req := httptest.NewRequest("GET", "/version", nil)
	rec := httptest.NewRecorder()
	rp.ServeHTTP(rec, req)

	body, err := io.ReadAll(rec.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if len(body) == 0 {
		t.Error("expected non-empty response body")
	}
	if !strings.Contains(string(body), "/version") {
		t.Errorf("expected body to contain path, got: %s", string(body))
	}
}

func TestNew_ContainerTopForwardsCallerSelectedProcessArgumentsAndResponse(t *testing.T) {
	t.Parallel()
	socketPath := tempSocketPath(t, "container-top")

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	const processResponse = `{"Titles":["PID","COMMAND"],"Processes":[["42","/usr/bin/server --credential-file=/run/secrets/prod"]]}`
	seenPSArgs := make(chan string, 1)
	responseFilterCalled := false
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenPSArgs <- r.URL.Query().Get("ps_args")
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, processResponse)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	productionFilter := responsefilter.New(responsefilter.Options{
		RedactContainerEnv:    true,
		RedactMountPaths:      true,
		RedactNetworkTopology: true,
		RedactSensitiveData:   true,
		RedactHostTopology:    true,
	})
	rp := NewWithOptions(socketPath, testLogger(), Options{
		ModifyResponse: func(resp *http.Response) error {
			responseFilterCalled = true
			return productionFilter.ModifyResponse(resp)
		},
	})
	req := httptest.NewRequest(http.MethodGet, "/v1.53/containers/abc/top?ps_args=-ww+-eo+pid%2Cargs", nil)
	rec := httptest.NewRecorder()
	rp.ServeHTTP(rec, req)
	if !responseFilterCalled {
		t.Fatal("production response filter was not exercised")
	}

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if got := <-seenPSArgs; got != "-ww -eo pid,args" {
		t.Fatalf("upstream ps_args = %q, want caller-selected process argv format", got)
	}
	if rec.Body.String() != processResponse {
		t.Fatalf("response body = %q, want unmodified process argv %q", rec.Body.String(), processResponse)
	}
}

func TestNewWithOptions_RedactsProtectedResponses(t *testing.T) {
	t.Parallel()
	socketPath := tempSocketPath(t, "response-filter")

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{
				"Config":{"Env":["SECRET_TOKEN=shh","PATH=/usr/bin"]},
				"HostConfig":{"Binds":["/srv/secrets:/run/secrets:ro","named-cache:/cache"]},
				"Mounts":[
					{"Type":"bind","Source":"/srv/secrets","Destination":"/run/secrets"},
					{"Type":"volume","Source":"/var/lib/docker/volumes/cache/_data","Destination":"/cache"}
				]
			}`)
		}),
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	rp := NewWithOptions(socketPath, testLogger(), Options{
		ModifyResponse: responsefilter.New(responsefilter.Options{
			RedactContainerEnv: true,
			RedactMountPaths:   true,
		}).ModifyResponse,
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1.53/containers/abc123/json", nil)
	rp.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusOK, rec.Body.String())
	}

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("json.Unmarshal: %v\nbody: %s", err, rec.Body.String())
	}

	config, _ := body["Config"].(map[string]any)
	if env, _ := config["Env"].([]any); len(env) != 0 {
		t.Fatalf("Config.Env = %#v, want empty redacted array", config["Env"])
	}

	hostConfig, _ := body["HostConfig"].(map[string]any)
	binds, _ := hostConfig["Binds"].([]any)
	if gotBind, _ := binds[0].(string); gotBind != "<redacted>:/run/secrets:ro" {
		t.Fatalf("HostConfig.Binds[0] = %q, want %q", gotBind, "<redacted>:/run/secrets:ro")
	}
	if gotBind, _ := binds[1].(string); gotBind != "named-cache:/cache" {
		t.Fatalf("HostConfig.Binds[1] = %q, want named volume bind unchanged", gotBind)
	}

	mounts, _ := body["Mounts"].([]any)
	for i, mountValue := range mounts {
		mount, _ := mountValue.(map[string]any)
		if gotSource, _ := mount["Source"].(string); gotSource != "<redacted>" {
			t.Fatalf("Mounts[%d].Source = %q, want %q", i, gotSource, "<redacted>")
		}
	}
}

func TestNewWithOptions_RewrittenResponsesDropUpstreamTrailers(t *testing.T) {
	socketPath := tempSocketPath(t, "response-filter-trailers")

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	const (
		objectBody = `{"Config":{"Env":["SECRET_TOKEN=shh"]},"HostConfig":{"Binds":[]},"Mounts":[]}`
		listBody   = `[{"Name":"vol-a","Mountpoint":"/var/lib/containers/storage/volumes/vol-a/_data"}]`
	)
	upstream := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Digest", "sha-256=:stale-upstream-body:")
		w.Header().Set("Repr-Digest", "sha-256=:stale-upstream-representation:")
		w.Header().Set("Trailer", "Digest, X-Upstream-Trailer")
		w.Header().Set("X-Upstream-Metadata", "keep-me")
		w.WriteHeader(http.StatusOK)
		switch r.URL.Path {
		case "/v5.8.1/libpod/containers/ctr-a/json":
			_, _ = io.WriteString(w, objectBody)
		case "/v5.8.1/libpod/volumes/json":
			_, _ = io.WriteString(w, listBody)
		default:
			t.Errorf("unexpected upstream path %q", r.URL.Path)
		}
		w.Header().Set("Digest", "sha-256=:stale-upstream-trailer:")
		w.Header().Set("X-Upstream-Trailer", "must-not-reach-client")
	})}
	go func() { _ = upstream.Serve(ln) }()
	t.Cleanup(func() { _ = upstream.Close() })

	rp := NewWithOptions(socketPath, testLogger(), Options{
		ModifyResponse: responsefilter.New(responsefilter.Options{
			RedactContainerEnv: true,
			RedactMountPaths:   true,
		}).ModifyResponse,
	})
	front := httptest.NewServer(rp)
	t.Cleanup(front.Close)

	tests := []struct {
		name     string
		path     string
		redacted string
	}{
		{name: "object", path: "/v5.8.1/libpod/containers/ctr-a/json", redacted: `"Env":[]`},
		{name: "streaming list", path: "/v5.8.1/libpod/volumes/json", redacted: `"Mountpoint":"<redacted>"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := http.Get(front.URL + tt.path) // #nosec G107 -- test-only httptest server URL.
			if err != nil {
				t.Fatalf("GET through proxy: %v", err)
			}
			body, readErr := io.ReadAll(resp.Body)
			closeErr := resp.Body.Close()
			if readErr != nil {
				t.Fatalf("read response: %v", readErr)
			}
			if closeErr != nil {
				t.Fatalf("close response: %v", closeErr)
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200; body: %s", resp.StatusCode, body)
			}
			if !strings.Contains(string(body), tt.redacted) {
				t.Fatalf("body = %s, want rewrite containing %s", body, tt.redacted)
			}
			if got := resp.TransferEncoding; len(got) != 0 {
				t.Errorf("TransferEncoding = %#v, want fixed-length rewritten response", got)
			}
			if got, want := resp.ContentLength, int64(len(body)); got != want {
				t.Errorf("ContentLength = %d, want rewritten body length %d", got, want)
			}
			if got := resp.Header.Values("Trailer"); len(got) != 0 {
				t.Errorf("Trailer announcement = %#v, want none", got)
			}
			if len(resp.Trailer) != 0 {
				t.Errorf("Trailer = %#v, want no forwarded upstream trailers", resp.Trailer)
			}
			for _, name := range []string{"Content-Digest", "Digest", "Repr-Digest"} {
				if got := resp.Header.Values(name); len(got) != 0 {
					t.Errorf("%s = %#v, want stale digest metadata cleared", name, got)
				}
			}
			if got := resp.Header.Get("Content-Type"); got != "application/json; charset=utf-8" {
				t.Errorf("Content-Type = %q, want preserved JSON type", got)
			}
			if got := resp.Header.Get("X-Upstream-Metadata"); got != "keep-me" {
				t.Errorf("X-Upstream-Metadata = %q, want unrelated metadata preserved", got)
			}
		})
	}
}

func TestNewWithOptions_SkipsHeadProtectedResponses(t *testing.T) {
	t.Parallel()
	socketPath := tempSocketPath(t, "response-filter-head")

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
		}),
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	rp := NewWithOptions(socketPath, testLogger(), Options{
		ModifyResponse: responsefilter.New(responsefilter.Options{
			RedactContainerEnv: true,
		}).ModifyResponse,
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodHead, "/v1.53/containers/abc123/json", nil)
	rp.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("body len = %d, want 0", rec.Body.Len())
	}
}

func TestNewWithOptions_RejectsProtectedResponsesThatCannotBeSanitized(t *testing.T) {
	t.Parallel()
	socketPath := tempSocketPath(t, "response-reject")

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"Config":`)
		}),
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	rp := NewWithOptions(socketPath, testLogger(), Options{
		ModifyResponse: responsefilter.New(responsefilter.Options{
			RedactContainerEnv: true,
		}).ModifyResponse,
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1.53/containers/abc123/json", nil)
	rp.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusBadGateway, rec.Body.String())
	}

	var body httpjson.ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("json.Unmarshal: %v\nbody: %s", err, rec.Body.String())
	}
	if body.Message != "upstream Docker response rejected by sockguard policy" {
		t.Fatalf("message = %q, want %q", body.Message, "upstream Docker response rejected by sockguard policy")
	}
}

func TestNew_UpstreamDown(t *testing.T) {
	t.Parallel()
	// Point at a socket that does not exist.
	socketPath := "/tmp/dp-nonexistent-socket.sock"
	rp := NewWithOptions(socketPath, testLogger(), Options{})

	req := httptest.NewRequest("GET", "/info", nil)
	rec := httptest.NewRecorder()
	rp.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Errorf("expected 502, got %d", rec.Code)
	}

	var body httpjson.ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("response body is not valid JSON: %v", err)
	}
	if body.Message != "upstream Docker socket unreachable" {
		t.Errorf("unexpected message: %s", body.Message)
	}
	if strings.Contains(rec.Body.String(), socketPath) {
		t.Fatalf("response leaked upstream socket path: %q", rec.Body.String())
	}
}

func TestNew_UpstreamGoesAway(t *testing.T) {
	t.Parallel()
	// Start a real upstream, then shut it down before the request.
	socketPath := tempSocketPath(t, "goaway")

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})}
	go srv.Serve(ln)

	// Shut it down immediately — socket file remains but nothing is listening.
	srv.Close()
	ln.Close()
	os.Remove(socketPath)

	rp := NewWithOptions(socketPath, testLogger(), Options{})
	req := httptest.NewRequest("GET", "/info", nil)
	rec := httptest.NewRecorder()
	rp.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Errorf("expected 502, got %d", rec.Code)
	}
}

func TestNew_ConcurrentRequestsRemainIsolated(t *testing.T) {
	t.Parallel()
	socketPath := tempSocketPath(t, "proxy-concurrent")

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(
				w,
				`{"method":%q,"path":%q,"request_id":%q}`,
				r.Method,
				r.URL.Path,
				r.Header.Get("X-Request-ID"),
			)
		}),
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	rp := NewWithOptions(socketPath, testLogger(), Options{})

	const requestCount = 32

	type result struct {
		method string
		path   string
		id     string
		err    error
	}

	results := make(chan result, requestCount)
	var wg sync.WaitGroup

	for i := 0; i < requestCount; i++ {
		wg.Add(1)

		go func(i int) {
			defer wg.Done()

			method := http.MethodGet
			if i%2 == 1 {
				method = http.MethodPost
			}
			path := fmt.Sprintf("/containers/%d/json", i)
			id := strconv.Itoa(i)

			req := httptest.NewRequest(method, path, nil)
			req.Header.Set("X-Request-ID", id)
			rec := httptest.NewRecorder()

			rp.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				results <- result{err: fmt.Errorf("request %d status = %d, want 200; body: %s", i, rec.Code, rec.Body.String())}
				return
			}

			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				results <- result{err: fmt.Errorf("request %d invalid JSON: %w", i, err)}
				return
			}

			results <- result{
				method: body["method"],
				path:   body["path"],
				id:     body["request_id"],
			}
		}(i)
	}

	wg.Wait()
	close(results)

	seenIDs := make(map[string]bool, requestCount)
	for res := range results {
		if res.err != nil {
			t.Fatal(res.err)
		}
		if seenIDs[res.id] {
			t.Fatalf("duplicate request_id observed in upstream responses: %q", res.id)
		}
		seenIDs[res.id] = true

		expectedMethod := http.MethodGet
		if idNum, err := strconv.Atoi(res.id); err == nil && idNum%2 == 1 {
			expectedMethod = http.MethodPost
		}
		expectedPath := fmt.Sprintf("/containers/%s/json", res.id)

		if res.method != expectedMethod {
			t.Fatalf("response method for request_id %q = %q, want %q", res.id, res.method, expectedMethod)
		}
		if res.path != expectedPath {
			t.Fatalf("response path for request_id %q = %q, want %q", res.id, res.path, expectedPath)
		}
	}

	if len(seenIDs) != requestCount {
		t.Fatalf("observed %d request ids, want %d", len(seenIDs), requestCount)
	}
}

// TestNew_ClientCancelMidResponsePropagates verifies that when a client
// disconnects while the reverse proxy is mid-stream, the cancellation
// propagates to the upstream handler (via req.Context().Done()) and the
// server releases its goroutines instead of leaking them.
func TestNew_ClientCancelMidResponsePropagates(t *testing.T) {
	t.Parallel()
	socketPath := tempSocketPath(t, "cancel-mid-stream")

	upstreamCtx := make(chan struct{}, 1)

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	upstream := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			flusher, ok := w.(http.Flusher)
			if !ok {
				t.Error("upstream ResponseWriter is not a Flusher")
				return
			}
			flusher.Flush()

			// Write small chunks until the caller's context cancels. If the
			// proxy correctly forwards client disconnects, r.Context().Done()
			// fires and we stop.
			chunk := []byte("tick\n")
			deadline := time.After(5 * time.Second)
			for {
				select {
				case <-r.Context().Done():
					upstreamCtx <- struct{}{}
					return
				case <-deadline:
					t.Error("upstream never saw client context cancel")
					return
				default:
				}
				if _, err := w.Write(chunk); err != nil {
					upstreamCtx <- struct{}{}
					return
				}
				flusher.Flush()
				time.Sleep(5 * time.Millisecond)
			}
		}),
	}
	go func() { _ = upstream.Serve(ln) }()
	t.Cleanup(func() { _ = upstream.Close() })

	rp := NewWithOptions(socketPath, testLogger(), Options{})
	proxySrv := httptest.NewServer(rp)
	t.Cleanup(proxySrv.Close)

	ctx, cancel := context.WithCancel(context.Background())

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, proxySrv.URL+"/containers/abc/logs?stdout=1&follow=1", nil)
	if err != nil {
		cancel()
		t.Fatalf("new request: %v", err)
	}

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("client Do: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		cancel()
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	// Read one chunk so we know the body is actively streaming, then cancel.
	buf := make([]byte, 5)
	if _, err := io.ReadFull(resp.Body, buf); err != nil {
		_ = resp.Body.Close()
		cancel()
		t.Fatalf("read first chunk: %v", err)
	}

	cancel()
	_ = resp.Body.Close()

	select {
	case <-upstreamCtx:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream handler did not observe client cancellation within 3s")
	}
}

func TestNew_ErrorHandlerNamesBufferedBodySettingWhenResponseTooLarge(t *testing.T) {
	t.Parallel()
	rp := NewWithOptions("/tmp/does-not-matter.sock", testLogger(), Options{})

	for _, cause := range []error{
		fmt.Errorf("%w: %w", responsefilter.ErrResponseRejected, responsefilter.ErrResponseTooLarge),
		fmt.Errorf("%w: %w", responsefilter.ErrResponseRejected, bodycodec.ErrTooLarge),
	} {
		meta := &logging.RequestMeta{Decision: "allow", ReasonCode: "matched_allow_rule", Reason: "allow"}
		req := httptest.NewRequest(http.MethodGet, "/containers/json", nil)
		req = req.WithContext(logging.WithMeta(req.Context(), meta))
		rec := httptest.NewRecorder()

		rp.ErrorHandler(rec, req, cause)

		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502", rec.Code)
		}
		if meta.ReasonCode != reasonCodeUpstreamResponseTooLarge {
			t.Fatalf("ReasonCode = %q, want %q", meta.ReasonCode, reasonCodeUpstreamResponseTooLarge)
		}
		var body struct {
			Message string `json:"message"`
		}
		if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if !strings.Contains(body.Message, "response.max_buffered_body") {
			t.Fatalf("message %q should name response.max_buffered_body", body.Message)
		}
	}
}

func TestNew_ErrorHandlerMapsPathEscapeToBadRequest(t *testing.T) {
	t.Parallel()
	rp := NewWithOptions("/tmp/does-not-matter.sock", testLogger(), Options{})

	meta := &logging.RequestMeta{Decision: "allow", ReasonCode: "matched_allow_rule", Reason: "allow"}
	req := httptest.NewRequest(http.MethodGet, "/containers/json", nil)
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	rec := httptest.NewRecorder()

	rp.ErrorHandler(rec, req, fmt.Errorf("wrapped: %w", upstream.ErrPathEscapesPrefix))

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
	if meta.ReasonCode != reasonCodeUpstreamPathRejected {
		t.Fatalf("ReasonCode = %q, want %q", meta.ReasonCode, reasonCodeUpstreamPathRejected)
	}
}
