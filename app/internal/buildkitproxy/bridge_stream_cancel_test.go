package buildkitproxy

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/control"
	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/filesync"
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

// A frontend build's calls run under the build's context. Ending the build ends
// those calls, and leaves the tunnel's other builds alone.
func TestBridgeEndedGatewayBuildLeavesTunnelOpen(t *testing.T) {
	for _, tc := range []struct {
		name  string
		end   func(context.Context) (context.Context, context.CancelFunc)
		wantS string
	}{
		{"canceled", context.WithCancel, "1"},
		{"out of time", func(ctx context.Context) (context.Context, context.CancelFunc) {
			return context.WithTimeout(ctx, 300*time.Millisecond)
		}, "4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inflight := make(chan struct{}, 1)
			leg := gatewayLifecycleLeg(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/"+gatewayService+"/Inputs" {
					inflight <- struct{}{}
				}
				<-r.Context().Done()
				return nil, r.Context().Err()
			})
			b := newUnitTestBridge(t, leg)
			b.policy.Control.Solve.Allow = true
			b.policy.Control.Solve.AllowFrontendGateway = true
			ctx, cancel := tc.end(context.Background())
			defer cancel()
			solve := newFramedGRPCRequest(t, "/moby.buildkit.v1.Control/Solve", &control.SolveRequest{Ref: "build", Session: testBuildkitSessionID}).WithContext(ctx)
			inputs := newFramedGRPCRequest(t, "/"+gatewayService+"/Inputs", &gateway.InputsRequest{})
			inputs.Header.Set(gatewayBuildHeader, "build")
			solveRec, inputsRec := httptest.NewRecorder(), httptest.NewRecorder()
			var wg sync.WaitGroup
			wg.Go(func() { b.handleStream(solveRec, solve) })
			wg.Go(func() { b.handleStream(inputsRec, inputs) })
			waitSignal(t, inflight, "the frontend call to be forwarded")
			if tc.wantS == "1" {
				cancel()
			}
			wg.Wait()
			if err := b.finalErr(); err != nil {
				t.Fatalf("one ended build closed the tunnel: %v", err)
			}
			for name, rec := range map[string]*httptest.ResponseRecorder{"Solve": solveRec, "Inputs": inputsRec} {
				if got := rec.Header().Get("Grpc-Status"); got != tc.wantS {
					t.Errorf("%s Grpc-Status = %q, want %s", name, got, tc.wantS)
				}
			}
		})
	}
}

// The checks on a Return only count for the build they were made against.
func TestGatewayReturnNeedsItsOwnBuildStillActive(t *testing.T) {
	forwarded := false
	b, g := newGatewayLifecycleBridge(t, gatewayLifecycleLeg(func(*http.Request) (*http.Response, error) {
		forwarded = true
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Grpc-Status": {"0"}}, Body: io.NopCloser(bytes.NewReader(grpcFrame(nil)))}, nil
	}))
	req := newFramedGRPCRequest(t, "/"+gatewayService+"/Return", &gateway.ReturnRequest{Result: &gateway.Result{Result: &gateway.Result_Ref{Ref: &gateway.Ref{Id: "result"}}}})
	req.Header.Set(gatewayBuildHeader, "build")
	req.Body = &gatewayEOFBody{ReadCloser: req.Body, atEOF: func() {
		b.registry.endGatewayBuild(g)
		if _, d := b.registry.beginGatewayBuild(t.Context(), b.session, "build", testBuildkitSessionID, b.policy); d != nil {
			t.Error(d)
		}
	}}
	logs := &syncLogBuffer{}
	b.logger = slog.New(slog.NewTextHandler(logs, nil))
	rec := httptest.NewRecorder()
	b.handleStream(rec, req)
	if forwarded {
		t.Fatal("a Return outlived its build")
	}
	checkUnaryStreamOutcome(t, b, rec, logs, "1", "", 0)
}

// A Return can still be waiting to reach BuildKit when its build finishes. The
// ref names the build there, so no other build may take it until Return is done.
func TestGatewayRefStaysReservedWhileItsReturnIsInFlight(t *testing.T) {
	inflight, release := make(chan struct{}, 1), make(chan struct{})
	b, g := newGatewayLifecycleBridge(t, gatewayLifecycleLeg(func(*http.Request) (*http.Response, error) {
		inflight <- struct{}{}
		<-release
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Grpc-Status": {"0"}}, Body: io.NopCloser(bytes.NewReader(grpcFrame(nil)))}, nil
	}))
	req := newFramedGRPCRequest(t, "/"+gatewayService+"/Return", &gateway.ReturnRequest{Result: &gateway.Result{Result: &gateway.Result_Ref{Ref: &gateway.Ref{Id: "result"}}}})
	req.Header.Set(gatewayBuildHeader, "build")
	rec := httptest.NewRecorder()
	var wg sync.WaitGroup
	wg.Go(func() { b.handleStream(rec, req) })
	waitSignal(t, inflight, "Return to be forwarded")
	b.registry.endGatewayBuild(g)
	if b.registry.gatewayBuild(b.session.Key, "build") != nil {
		t.Error("a finished build still accepts calls")
	}
	if _, d := b.registry.beginGatewayBuild(t.Context(), b.session, "build", testBuildkitSessionID, b.policy); d == nil {
		t.Error("another build took the ref while the old Return was in flight")
	}
	close(release)
	wg.Wait()
	if got := rec.Header().Get("Grpc-Status"); got != "0" {
		t.Errorf("Return Grpc-Status = %q, want its own reply", got)
	}
	next, d := b.registry.beginGatewayBuild(t.Context(), b.session, "build", testBuildkitSessionID, b.policy)
	if d != nil {
		t.Fatalf("the ref stayed reserved after Return finished: %v", d)
	}
	b.registry.endGatewayBuild(next)
	if len(b.registry.gatewayBuilds) != 0 {
		t.Errorf("finished builds left behind: %v", b.registry.gatewayBuilds)
	}
}

// Closing the tunnel that owned a finished build doesn't free the ref early:
// another tunnel of the same client can have the Return in flight.
func TestGatewayRefStaysReservedAfterItsOwnerCloses(t *testing.T) {
	b, g := newGatewayLifecycleBridge(t, nil)
	r := b.registry
	other := r.Open(b.session.Key, EndpointGRPC, "")
	begin := func() (*gatewayBuild, *mediationDenial) {
		return r.beginGatewayBuild(t.Context(), other, "build", testBuildkitSessionID, b.policy)
	}
	if !r.acquireGatewayCall(g) {
		t.Fatal("an active build refused a call")
	}
	r.endGatewayBuild(g)
	r.Close(b.session.ID)
	if _, d := begin(); d == nil {
		t.Error("another build took the ref while the old Return was in flight")
	}
	r.releaseGatewayCall(g)
	next, d := begin()
	if d != nil {
		t.Fatalf("the ref stayed reserved after Return finished: %v", d)
	}
	r.endGatewayBuild(next)
	if len(r.gatewayBuilds) != 0 {
		t.Errorf("finished builds left behind: %v", r.gatewayBuilds)
	}
}

// Canceling a stream doesn't take back a denial it already earned.
func TestBridgeCanceledStreamKeepsItsDenial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := newUnitTestBridge(t, gatewayLifecycleLeg(func(r *http.Request) (*http.Response, error) {
		_, _ = io.Copy(io.Discard, r.Body)
		cancel()
		return nil, r.Context().Err()
	}))
	logs := &syncLogBuffer{}
	b.logger = slog.New(slog.NewTextHandler(logs, nil))
	b.legs.endpoint = EndpointSession
	b.session = b.registry.Open(b.session.Key, EndpointSession, testBuildkitSessionID)
	b.policy = Policy{Session: SessionPolicy{FileSend: FileSendPolicy{Allow: true}}}
	b.limits.MaxMessageBytes = 1
	if got := b.registry.admitSolve(b.session, testBuildkitSessionID, "ref", nil, 1, 1); got != solveAdmissionSucceeded {
		t.Fatalf("admitSolve = %v", got)
	}
	req := newFramedGRPCRequest(t, "/moby.filesync.v1.FileSend/DiffCopy", &filesync.BytesMessage{Data: []byte("too long")}).WithContext(ctx)
	rec := httptest.NewRecorder()
	b.handleStream(rec, req)
	if got := rec.Header().Get("Grpc-Status"); got != "8" || !strings.Contains(logs.String(), "disposition=deny") {
		t.Fatalf("status = %q, want the size denial kept\n%s", got, logs.String())
	}
}

func TestBridgeCanceledStreamDistinguishesPacketDenialFromReadFailure(t *testing.T) {
	packet := framedPackets(t, reqPacket(1))
	for _, tc := range []struct {
		name        string
		request     []byte
		response    []byte
		truncated   bool
		wantCode    int
		wantDenials int
	}{
		{name: "invalid response packet", response: packet, wantCode: 3, wantDenials: 1},
		{name: "invalid request packet", request: framedPackets(t, statPacket("file")), wantCode: 3, wantDenials: 1},
		{name: "truncated response frame", response: packet[:len(packet)-1], truncated: true, wantCode: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			b := newUnitTestBridge(t, gatewayLifecycleLeg(func(r *http.Request) (*http.Response, error) {
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					return nil, err
				}
				var body io.Reader = bytes.NewReader(tc.response)
				if tc.truncated {
					body = io.MultiReader(body, iotest.ErrReader(r.Context().Err()))
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body)}, nil
			}))
			logs := &syncLogBuffer{}
			b.logger = slog.New(slog.NewTextHandler(logs, nil))
			b.legs.endpoint = EndpointSession
			b.session = b.registry.Open(b.session.Key, EndpointSession, testBuildkitSessionID)
			b.policy = Policy{Session: SessionPolicy{FileSync: FileSyncPolicy{Allow: true}}}
			if got := b.registry.admitSolve(b.session, testBuildkitSessionID, "ref", nil, 1, 1); got != solveAdmissionSucceeded {
				t.Fatalf("admitSolve = %v", got)
			}
			req := newFileSyncGRPCRequest(t, "", tc.request).WithContext(ctx)
			rec := httptest.NewRecorder()
			b.handleStream(rec, req)
			if got, msg := grpcStatusOf(t, rec.Result()); got != tc.wantCode {
				t.Errorf("Grpc-Status = %d (%s), want %d", got, msg, tc.wantCode)
			}
			out := logs.String()
			if got := strings.Count(out, "disposition=deny"); got != tc.wantDenials {
				t.Errorf("audit recorded %d denials, want %d\n%s", got, tc.wantDenials, out)
			}
			if tc.wantDenials > 0 && !strings.Contains(out, "reason_code=buildkit_protocol_error") {
				t.Errorf("missing protocol error in audit log:\n%s", out)
			}
			if got := len(b.guard.events); got != tc.wantDenials {
				t.Errorf("denied-stream budget recorded %d events, want %d", got, tc.wantDenials)
			}
		})
	}
}

func TestBridgeUnaryRequestReadCancellation(t *testing.T) {
	const protocolError = "buildkit_protocol_error"
	for _, tc := range []struct {
		name       string
		wire       []byte
		canceled   bool
		wantStatus string
		wantReason string
		wantBudget int
	}{
		{"truncated while canceled", grpcFrameHeader(1), true, "1", "", 0},
		{"live stream truncated", grpcFrameHeader(1), false, "3", protocolError, 1},
		{"trailing bytes while canceled", append(grpcFrame(nil), 0), true, "3", protocolError, 1},
	} {
		for _, rpc := range []struct {
			name string
			path string
		}{
			{"Control", "/moby.buildkit.v1.Control/Status"},
			{"Session", "/moby.buildkit.secrets.v1.Secrets/GetSecret"},
			{"Gateway", "/" + gatewayService + "/Inputs"},
		} {
			t.Run(rpc.name+"/"+tc.name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.canceled {
					cancel()
				}
				req := newGRPCRequest(t, rpc.path, "").WithContext(ctx)
				req.Body = io.NopCloser(bytes.NewReader(tc.wire))
				leg := &fakeClientLeg{err: io.ErrUnexpectedEOF}
				var b *bridge
				if rpc.name == "Gateway" {
					b, _ = newGatewayLifecycleBridge(t, leg)
					req.Header.Set(gatewayBuildHeader, "build")
				} else {
					b = newUnitTestBridge(t, leg)
					if rpc.name == "Session" {
						b.legs.endpoint = EndpointSession
						b.session = b.registry.Open(b.session.Key, EndpointSession, testBuildkitSessionID)
					}
				}
				logs := &syncLogBuffer{}
				b.logger = slog.New(slog.NewTextHandler(logs, nil))
				rec := httptest.NewRecorder()
				b.handleStream(rec, req)
				if leg.gotReq != nil {
					t.Fatal("invalid request reached the daemon")
				}
				checkUnaryStreamOutcome(t, b, rec, logs, tc.wantStatus, tc.wantReason, tc.wantBudget)
			})
		}
	}
}

func TestBridgeRefWaitCancellation(t *testing.T) {
	for _, tc := range []struct {
		name       string
		canceled   bool
		wantStatus string
		wantReason string
		wantBudget int
	}{
		{"canceled request", true, "1", "", 0},
		{"wait timed out", false, "7", "buildkit_ref_not_owned", 1},
	} {
		for _, gatewayCall := range []bool{false, true} {
			name := "Status"
			if gatewayCall {
				name = "Gateway"
			}
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					leg := &fakeClientLeg{err: io.ErrUnexpectedEOF}
					b := newUnitTestBridge(t, leg)
					var req *http.Request
					if gatewayCall {
						b.policy.Control.Solve.AllowFrontendGateway = true
						req = newFramedGRPCRequest(t, "/"+gatewayService+"/Inputs", &gateway.InputsRequest{})
						req.Header.Set(gatewayBuildHeader, "missing")
					} else {
						req = newFramedGRPCRequest(t, "/moby.buildkit.v1.Control/Status", &control.StatusRequest{Ref: "missing"})
					}
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					if tc.canceled {
						cancel()
					}
					logs := &syncLogBuffer{}
					b.logger = slog.New(slog.NewTextHandler(logs, nil))
					rec := httptest.NewRecorder()
					b.handleStream(rec, req.WithContext(ctx))
					if leg.gotReq != nil {
						t.Fatal("request for a missing ref reached the daemon")
					}
					checkUnaryStreamOutcome(t, b, rec, logs, tc.wantStatus, tc.wantReason, tc.wantBudget)
				})
			})
		}
	}
}

func TestBridgeFilteredUnaryResponseReadCancellation(t *testing.T) {
	wire := append(grpcFrameHeader(2), 0)
	for _, tc := range []struct {
		name       string
		canceled   bool
		wantStatus string
		wantReason string
	}{
		{"truncated while canceled", true, "1", ""},
		{"live stream truncated", false, "13", "buildkit_response_filter_failed"},
	} {
		for _, method := range []string{"Info", "Ping"} {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var build *gatewayBuild
				leg := gatewayLifecycleLeg(func(*http.Request) (*http.Response, error) {
					if tc.canceled {
						if build != nil {
							build.cancel(context.Canceled)
						} else {
							cancel()
						}
					}
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(wire))}, nil
				})
				var b *bridge
				var req *http.Request
				if method == "Ping" {
					b, build = newGatewayLifecycleBridge(t, leg)
					req = newFramedGRPCRequest(t, "/"+gatewayService+"/Ping", &gateway.PingRequest{})
					req.Header.Set(gatewayBuildHeader, "build")
				} else {
					b = newUnitTestBridge(t, leg)
					req = newGRPCRequest(t, "/moby.buildkit.v1.Control/Info", "")
				}
				logs := &syncLogBuffer{}
				b.logger = slog.New(slog.NewTextHandler(logs, nil))
				rec := httptest.NewRecorder()
				b.handleStream(rec, req.WithContext(ctx))
				if rec.Body.Len() != 0 {
					t.Errorf("filtered response sent %d bytes", rec.Body.Len())
				}
				checkUnaryStreamOutcome(t, b, rec, logs, tc.wantStatus, tc.wantReason, 0)
			})
		}
	}
}

func checkUnaryStreamOutcome(t *testing.T, b *bridge, rec *httptest.ResponseRecorder, logs *syncLogBuffer, wantStatus, wantReason string, wantBudget int) {
	t.Helper()
	resp := rec.Result()
	if statuses := append(resp.Header.Values("Grpc-Status"), resp.Trailer.Values("Grpc-Status")...); len(statuses) != 1 || statuses[0] != wantStatus {
		t.Errorf("Grpc-Status values = %q, want [%q]", statuses, wantStatus)
	}
	out := logs.String()
	if wantReason == "" {
		if strings.Contains(out, "disposition=deny") {
			t.Errorf("unexpected denial in audit log:\n%s", out)
		}
	} else if strings.Count(out, "disposition=deny") != 1 || !strings.Contains(out, "reason_code="+wantReason) {
		t.Errorf("want one %s denial in audit log:\n%s", wantReason, out)
	}
	if got := len(b.guard.events); got != wantBudget {
		t.Errorf("denied-stream budget recorded %d events, want %d", got, wantBudget)
	}
	if err := b.finalErr(); err != nil {
		t.Errorf("stream closed the tunnel: %v", err)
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
