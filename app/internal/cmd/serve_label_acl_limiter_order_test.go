package cmd

import (
	"bufio"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// startContainerListStub serves an empty container list on a unix socket and
// counts every request it receives. Container-label ACL resolution issues one
// GET /containers/json per uncached client address, so the count is the
// number of daemon lookups the chain caused.
func startContainerListStub(t *testing.T, calls *atomic.Int32) string {
	t.Helper()
	socketPath := shortSocketPath(t, "label-limiter-upstream")
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close(); _ = os.Remove(socketPath) })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				br := bufio.NewReader(conn)
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					calls.Add(1)
					body := "[]"
					if !strings.Contains(req.URL.Path, "/containers/json") {
						body = "{}"
					}
					resp := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
						strconv.Itoa(len(body)) + "\r\n\r\n" + body
					if _, err := conn.Write([]byte(resp)); err != nil {
						return
					}
				}
			}()
		}
	}()
	return socketPath
}

// TestRateLimitedClientCausesNoLabelACLDaemonLookups pins that container-label
// ACL resolution, the one client-ACL step that talks to the Docker daemon,
// runs behind the rate limiter. A client that has spent its quota is refused
// with 429 before the chain issues another IP-to-container lookup, so a flood
// from one address cannot be amplified into daemon load.
func TestRateLimitedClientCausesNoLabelACLDaemonLookups(t *testing.T) {
	var daemonCalls atomic.Int32
	cfg := config.Defaults()
	cfg.Upstream.Socket = startContainerListStub(t, &daemonCalls)
	cfg.Clients.ContainerLabels.Enabled = true
	cfg.Clients.Profiles = []config.ClientProfileConfig{{
		Name: "limited",
		Limits: config.LimitsConfig{
			Rate: &config.RateLimitConfig{TokensPerSecond: 0.001, Burst: 1},
		},
	}}
	cfg.Clients.SourceIPProfiles = []config.ClientSourceIPProfileAssignmentConfig{{
		Profile: "limited",
		CIDRs:   []string{"192.0.2.0/24"},
	}}

	handler := buildServeHandler(t, &cfg, newDiscardLogger(), nil, nil, newServeTestDeps())

	send := func() int {
		req := httptest.NewRequest(http.MethodGet, "/version", nil)
		req.RemoteAddr = "192.0.2.10:12345"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := send(); code == http.StatusTooManyRequests {
		t.Fatalf("first request status = %d, want it admitted by the limiter", code)
	}
	baseline := daemonCalls.Load()
	if baseline == 0 {
		t.Fatal("first request caused no daemon lookup; the label ACL path is not exercised and the test would pass vacuously")
	}

	for i := 0; i < 20; i++ {
		if code := send(); code != http.StatusTooManyRequests {
			t.Fatalf("request %d status = %d, want %d once the bucket is empty", i+2, code, http.StatusTooManyRequests)
		}
	}
	if got := daemonCalls.Load(); got != baseline {
		t.Fatalf("daemon calls after 20 rate-limited requests = %d, want %d (no further lookups)", got, baseline)
	}
}

// TestLabelACLLayerSitsBehindTheRateLimiter pins the append order the test
// above depends on: a layer appended earlier is the inner one, so the label
// layer must come before withRateLimit and the identity layer after it.
func TestLabelACLLayerSitsBehindTheRateLimiter(t *testing.T) {
	cfg := config.Defaults()
	cfg.Clients.ContainerLabels.Enabled = true
	cfg.Clients.GlobalConcurrency = &config.GlobalConcurrencyConfig{MaxInflight: 4}

	names := serveHandlerLayerNames(buildServeHandlerLayers(&cfg, newDiscardLogger(), nil, nil, newServeTestDeps(), nil))
	index := func(name string) int {
		for i, got := range names {
			if got == name {
				return i
			}
		}
		t.Fatalf("layer %q not in chain %#v", name, names)
		return -1
	}
	if index("withClientLabelACL") >= index("withRateLimit") || index("withRateLimit") >= index("withClientACL") {
		t.Fatalf("want withClientLabelACL < withRateLimit < withClientACL in append order, got %#v", names)
	}
}

// startLabelledClientStub serves a container list holding one container at
// clientIP that carries the given labels, and 200 {} for everything else
// (container inspect, which the resolver uses as its liveness check).
func startLabelledClientStub(t *testing.T, clientIP string, labels map[string]string) string {
	t.Helper()
	labelJSON, err := json.Marshal(labels)
	if err != nil {
		t.Fatalf("marshal labels: %v", err)
	}
	list := `[{"Id":"abc123","Names":["/restricted"],"Labels":` + string(labelJSON) +
		`,"NetworkSettings":{"Networks":{"appnet":{"IPAddress":"` + clientIP + `"}}}}]`
	socketPath := shortSocketPath(t, "label-local-upstream")
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close(); _ = os.Remove(socketPath) })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				br := bufio.NewReader(conn)
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					body := "{}"
					if strings.HasSuffix(req.URL.Path, "/containers/json") {
						body = list
					}
					resp := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
						strconv.Itoa(len(body)) + "\r\n\r\n" + body
					if _, err := conn.Write([]byte(resp)); err != nil {
						return
					}
				}
			}()
		}
	}()
	return socketPath
}

// TestLabelACLStillAppliesToLocalEndpoints pins that moving label resolution
// behind the rate limiter did not exempt /health, /ready and /metrics from it.
// A container whose labels allow only GET /containers/json must be refused on
// all three, as on the single-stage chain, while a container whose labels
// grant them still reaches them.
func TestLabelACLStillAppliesToLocalEndpoints(t *testing.T) {
	const clientIP = "192.0.2.10"
	tests := []struct {
		name   string
		labels map[string]string
		want   map[string]int
	}{
		{
			name:   "restricted container is refused on local endpoints",
			labels: map[string]string{"com.sockguard.allow.get": "/containers/json"},
			want:   map[string]int{"/health": http.StatusForbidden, "/ready": http.StatusForbidden, "/metrics": http.StatusForbidden},
		},
		{
			name:   "granted container reaches local endpoints",
			labels: map[string]string{"com.sockguard.allow.get": "/health,/ready,/metrics"},
			want:   map[string]int{"/health": http.StatusOK, "/metrics": http.StatusOK},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Upstream.Socket = startLabelledClientStub(t, clientIP, tt.labels)
			cfg.Clients.ContainerLabels.Enabled = true
			cfg.Health.Enabled = true
			cfg.Health.Readiness.Enabled = true
			cfg.Metrics.Enabled = true

			handler := buildServeHandler(t, &cfg, newDiscardLogger(), nil, nil, newServeTestDeps())
			for path, want := range tt.want {
				req := httptest.NewRequest(http.MethodGet, path, nil)
				req.RemoteAddr = clientIP + ":12345"
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code != want {
					t.Errorf("GET %s status = %d, want %d; body=%s", path, rec.Code, want, rec.Body.String())
				}
			}
		})
	}
}
