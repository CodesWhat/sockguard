package cmd

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/health"
)

func TestHealthProbeListenerServesOnlyHealthStatus(t *testing.T) {
	upstream := httptest.NewServer(http.NotFoundHandler())
	defer upstream.Close()

	deps := newServeDeps()
	board := newListenerStatusBoard()
	monitor := health.NewMonitorWithDialer("test", healthProbeTestDialer{upstream.Listener.Addr().String()}, time.Now(), nil)
	monitor.ListenersFunc = board.snapshot
	probe, err := bindHealthProbeListener(deps, monitor, "127.0.0.1:0", "/healthz", board)
	if err != nil {
		t.Fatal(err)
	}
	fanIn := make(chan listenerResult, 1)
	publishListenerMember(deps, probe, fanIn, board)
	t.Cleanup(func() {
		_ = probe.server.Close()
		<-fanIn
	})

	client := &http.Client{Timeout: time.Second}
	check := func(method, path string, wantStatus int) {
		t.Helper()
		request, err := http.NewRequestWithContext(t.Context(), method, "http://"+probe.listener.Addr().String()+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != wantStatus {
			t.Errorf("%s %s status = %d, want %d", method, path, response.StatusCode, wantStatus)
		}
		if wantStatus != http.StatusNotFound && len(body) != 0 {
			t.Errorf("%s %s returned health details: %q", method, path, body)
		}
	}
	check(http.MethodGet, "/healthz", http.StatusOK)
	check(http.MethodHead, "/healthz", http.StatusOK)
	check(http.MethodPost, "/healthz", http.StatusNotFound)
	check(http.MethodGet, "/health", http.StatusNotFound)
	check(http.MethodGet, "/version", http.StatusNotFound)
	check(http.MethodGet, "/admin/policy/version", http.StatusNotFound)

	board.setState(probe.identity.Name, health.ListenerStateFailed)
	check(http.MethodGet, "/healthz", http.StatusServiceUnavailable)
}

type healthProbeTestDialer struct {
	address string
}

func (d healthProbeTestDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", d.address)
}
