package buildkitproxy

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/gateway"
	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/secrets"
)

// A peer canceling one stream (RST_STREAM) ends that stream only. The daemon
// does this to an in-flight health Check when its check times out or its
// session ends, while other calls may still be running on the same tunnel.
func TestBridgeCanceledStreamLeavesTunnelOpen(t *testing.T) {
	cases := []struct {
		name        string
		endpoint    Endpoint
		policy      Policy
		path        string
		sendHeaders bool
	}{
		{"passthrough before response", EndpointSession, Policy{Session: SessionPolicy{Health: true}}, "/grpc.health.v1.Health/Check", false},
		{"passthrough during response", EndpointSession, Policy{Session: SessionPolicy{Health: true}}, "/grpc.health.v1.Health/Check", true},
		{"filtered unary before response", EndpointGRPC, Policy{Session: SessionPolicy{Health: true}, Control: ControlPolicy{AllowInfo: true}}, "/moby.buildkit.v1.Control/Info", false},
		{"stream relay before response", EndpointSession, Policy{Session: SessionPolicy{Health: true, FileSend: FileSendPolicy{Allow: true}}}, "/moby.filesync.v1.FileSend/DiffCopy", false},
		{"stream relay during response", EndpointSession, Policy{Session: SessionPolicy{Health: true, FileSend: FileSendPolicy{Allow: true}}}, "/moby.filesync.v1.FileSend/DiffCopy", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entered := make(chan struct{}, 1)
			released := make(chan struct{}, 1)
			daemon := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Hold") == "" {
					w.WriteHeader(http.StatusOK)
					return
				}
				if tc.sendHeaders {
					// The bridge only flushes headers along with data, so send
					// one empty gRPC message.
					_, _ = w.Write(grpcFrame(nil))
					w.(http.Flusher).Flush()
				}
				entered <- struct{}{}
				<-r.Context().Done()
				released <- struct{}{}
			})
			logs := &syncLogBuffer{}
			logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			tb := newTestBridgeWithLogger(t, tc.endpoint, tc.policy, DefaultLimits(), daemon, logger)
			if tc.endpoint == EndpointSession {
				// FileSend is only admitted alongside an admitted Solve.
				if got := tb.registry.admitSolve(tb.session, testBuildkitSessionID, "ref", nil, 1, 1); got != solveAdmissionSucceeded {
					t.Fatalf("admitSolve = %v", got)
				}
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			req := newGRPCRequest(t, tc.path, "").WithContext(ctx)
			req.Header.Set("X-Hold", "1")
			headers := make(chan struct{}, 1)
			result := make(chan struct{})
			go func() {
				defer close(result)
				if resp, err := tb.driver.RoundTrip(req); err == nil {
					headers <- struct{}{}
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				}
			}()
			waitSignal(t, entered, "the held call to reach the far side")
			if tc.sendHeaders {
				waitSignal(t, headers, "the response headers")
			}
			cancel()
			waitSignal(t, result, "the canceled call to return")
			waitSignal(t, released, "the cancellation to reach the far side")

			select {
			case <-tb.done:
				t.Fatalf("one canceled stream ended the tunnel: %v\n%s", tb.err, logs.String())
			case <-time.After(200 * time.Millisecond):
			}
			resp, err := tb.driver.RoundTrip(newGRPCRequest(t, "/grpc.health.v1.Health/Check", ""))
			if err != nil {
				t.Fatalf("call after a canceled stream: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("call after a canceled stream: status %d", resp.StatusCode)
			}
			if out := logs.String(); strings.Contains(out, "level=WARN") || strings.Contains(out, "disposition=deny") {
				t.Fatalf("a canceled stream logged a warning or a denial:\n%s", out)
			}
		})
	}
}

// A gateway call runs under its build's context, so canceling the call has to
// be told apart by the stream's own context.
func TestBridgeCanceledGatewayStreamLeavesTunnelOpen(t *testing.T) {
	for _, method := range []string{"Inputs", "Ping"} {
		t.Run(method, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			leg := gatewayLifecycleLeg(func(r *http.Request) (*http.Response, error) {
				cancel()
				<-r.Context().Done()
				return nil, r.Context().Err()
			})
			b, _ := newGatewayLifecycleBridge(t, leg)
			req := newFramedGRPCRequest(t, "/"+gatewayService+"/"+method, &gateway.InputsRequest{}).WithContext(ctx)
			req.Header.Set(gatewayBuildHeader, "build")
			b.handleStream(httptest.NewRecorder(), req)
			if err := b.finalErr(); err != nil {
				t.Fatalf("one canceled gateway stream ended the tunnel: %v", err)
			}
		})
	}
}

func waitSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// buildkitd health-checks the client's session for as long as a build runs, so
// an admitted Solve has to carry those checks with session.health left off.
func TestBridgeSessionHealthFollowsAdmittedSolve(t *testing.T) {
	policy := Policy{
		Control: ControlPolicy{Solve: SolvePolicy{Allow: true}},
		Session: SessionPolicy{Secrets: SecretsPolicy{Allow: true, AllowedIDs: []string{"my-secret"}}},
	}
	tb := newTestBridge(t, EndpointSession, policy, DefaultLimits(), echoDaemonHandler())

	for i := range DefaultLimits().DeniedStreamBudget + 2 {
		resp, err := tb.driver.RoundTrip(newGRPCRequest(t, "/grpc.health.v1.Health/Check", ""))
		if err != nil {
			t.Fatalf("Check %d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if got := resp.Header.Get("Grpc-Status"); got != "" {
			t.Fatalf("Check %d: Grpc-Status = %q, want it forwarded", i, got)
		}
	}

	resp, err := tb.driver.RoundTrip(newFramedGRPCRequest(t, "/moby.buildkit.secrets.v1.Secrets/GetSecret", &secrets.GetSecretRequest{ID: "my-secret"}))
	if err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || len(body) == 0 || resp.Header.Get("Grpc-Status") != "" {
		t.Fatalf("GetSecret after health checks: body %d bytes, status %q, err %v", len(body), resp.Header.Get("Grpc-Status"), err)
	}
}
