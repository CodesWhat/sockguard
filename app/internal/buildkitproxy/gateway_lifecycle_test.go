package buildkitproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/gateway"

	"google.golang.org/protobuf/proto"
)

type gatewayCompletionDaemon struct {
	finish   func()
	canceled bool
}

func (d *gatewayCompletionDaemon) Close() error { return nil }
func (d *gatewayCompletionDaemon) RoundTrip(r *http.Request) (*http.Response, error) {
	d.finish()
	if d.canceled {
		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-time.After(2 * time.Second):
			return nil, context.DeadlineExceeded
		}
	}
	// Model a daemon that completes Control.Solve before flushing Return.
	select {
	case <-r.Context().Done():
		return nil, r.Context().Err()
	case <-time.After(20 * time.Millisecond):
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/grpc"}, "Grpc-Status": {"0"}}, Body: io.NopCloser(bytes.NewReader(grpcFrame(nil)))}, nil
}

func TestGatewayReturnCompletionRace(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		name := "normal completion"
		if canceled {
			name = "root canceled"
		}
		t.Run(name, func(t *testing.T) {
			daemon := &gatewayCompletionDaemon{canceled: canceled}
			b := newUnitTestBridge(t, daemon)
			b.policy.Control.Solve.AllowFrontendGateway = true
			t.Cleanup(func() { b.closeAll(nil) })
			g, d := b.registry.beginGatewayBuild(context.Background(), b.session, "build", testBuildkitSessionID, b.policy)
			if d != nil {
				t.Fatal(d)
			}
			t.Cleanup(func() { b.registry.endGatewayBuild(g) })
			if result := b.registry.admitSolve(b.session, testBuildkitSessionID, "build", nil, 0, 0); result != solveAdmissionSucceeded {
				t.Fatal(result)
			}
			daemon.finish = func() {
				if canceled {
					g.cancel(context.Canceled)
				} else {
					b.registry.endGatewayBuild(g)
				}
			}
			req := newFramedGRPCRequest(t, "/"+gatewayService+"/Return", &gateway.ReturnRequest{Result: &gateway.Result{Result: &gateway.Result_Ref{Ref: &gateway.Ref{Id: "result"}}}})
			req.Header.Set(gatewayBuildHeader, "build")
			rec := httptest.NewRecorder()
			started := time.Now()
			b.handleStream(rec, req)
			if canceled {
				if rec.Header().Get("Grpc-Status") == "0" || time.Since(started) > time.Second {
					t.Fatal("root cancellation did not promptly stop Return")
				}
			} else if got := rec.Header().Get("Grpc-Status"); got != "0" {
				t.Fatalf("completed root canceled its successful Return: %s", got)
			}
		})
	}
}

func TestGatewayReturnBuildDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		req := newFramedGRPCRequest(t, "/"+gatewayService+"/Return", &gateway.ReturnRequest{Result: &gateway.Result{Result: &gateway.Result_Ref{Ref: &gateway.Ref{Id: "result"}}}})
		req.Header.Set(gatewayBuildHeader, "build")
		leg := gatewayLifecycleLeg(func(r *http.Request) (*http.Response, error) {
			select {
			case <-r.Context().Done():
				return nil, r.Context().Err()
			case <-time.After(100 * time.Millisecond):
				t.Error("build deadline did not stop Return")
				return nil, context.DeadlineExceeded
			}
		})
		b := newUnitTestBridge(t, leg)
		b.policy.Control.Solve.AllowFrontendGateway = true
		t.Cleanup(func() { b.closeAll(nil) })
		logs := &syncLogBuffer{}
		b.logger = slog.New(slog.NewTextHandler(logs, nil))
		rec := httptest.NewRecorder()

		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
		defer cancel()
		g, d := b.registry.beginGatewayBuild(ctx, b.session, "build", testBuildkitSessionID, b.policy)
		if d != nil {
			t.Fatal(d)
		}
		t.Cleanup(func() { b.registry.endGatewayBuild(g) })
		if result := b.registry.admitSolve(b.session, testBuildkitSessionID, "build", nil, 0, 0); result != solveAdmissionSucceeded {
			t.Fatal(result)
		}
		b.handleStream(rec, req)
		checkUnaryStreamOutcome(t, b, rec, logs, "4", "", 0)
	})
}

func TestGatewayReturnBuildCancelAndCompletion(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		name, wantStatus := "normal completion", "0"
		wait := 5 * time.Millisecond
		if canceled {
			name, wantStatus = "build canceled", "1"
			wait = 100 * time.Millisecond
		}
		t.Run(name, func(t *testing.T) {
			var finish func()
			leg := gatewayLifecycleLeg(func(r *http.Request) (*http.Response, error) {
				finish()
				select {
				case <-r.Context().Done():
				case <-time.After(wait):
				}
				if err := r.Context().Err(); err != nil {
					return nil, err
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/grpc"}, "Grpc-Status": {"0"}}, Body: io.NopCloser(bytes.NewReader(grpcFrame(nil)))}, nil
			})
			b, g := newGatewayLifecycleBridge(t, leg)
			finish = func() { b.registry.endGatewayBuild(g) }
			if canceled {
				finish = func() { g.cancel(context.Canceled) }
			}
			logs := &syncLogBuffer{}
			b.logger = slog.New(slog.NewTextHandler(logs, nil))
			req := newFramedGRPCRequest(t, "/"+gatewayService+"/Return", &gateway.ReturnRequest{Result: &gateway.Result{Result: &gateway.Result_Ref{Ref: &gateway.Ref{Id: "result"}}}})
			req.Header.Set(gatewayBuildHeader, "build")
			rec := httptest.NewRecorder()
			b.handleStream(rec, req)
			checkUnaryStreamOutcome(t, b, rec, logs, wantStatus, "", 0)
		})
	}
}

type gatewayLifecycleLeg func(*http.Request) (*http.Response, error)

func (f gatewayLifecycleLeg) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGatewayCompletingSiblingPreservesActiveBuild(t *testing.T) {
	forwarded := false
	leg := gatewayLifecycleLeg(func(r *http.Request) (*http.Response, error) {
		forwarded = true
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/grpc"}, "Grpc-Status": {"0"}}, Body: io.NopCloser(bytes.NewReader(grpcFrame(nil)))}, nil
	})
	b := newUnitTestBridge(t, leg)
	b.policy.Control.Solve.AllowFrontendGateway = true
	t.Cleanup(func() { b.registry.Close(b.session.ID); b.closeAll(nil) })
	var first *gatewayBuild
	for _, ref := range []string{"first", "second"} {
		g, d := b.registry.beginGatewayBuild(t.Context(), b.session, ref, testBuildkitSessionID, b.policy)
		if d != nil {
			t.Fatal(d)
		}
		if result := b.registry.admitSolve(b.session, testBuildkitSessionID, ref, nil, 0, 0); result != solveAdmissionSucceeded {
			t.Fatal(result)
		}
		if ref == "first" {
			first = g
		}
	}
	b.registry.endGatewayBuild(first)
	req := newFramedGRPCRequest(t, "/"+gatewayService+"/Ping", &gateway.PingRequest{})
	req.Header.Set(gatewayBuildHeader, "second")
	rec := httptest.NewRecorder()
	b.handleStream(rec, req)
	if !forwarded || rec.Header().Get("Grpc-Status") != "0" {
		t.Fatalf("active sibling was lost: forwarded=%v status=%q", forwarded, rec.Header().Get("Grpc-Status"))
	}
}

func TestGatewayReturnStampsForwardedImageConfig(t *testing.T) {
	forwarded := false
	leg := gatewayLifecycleLeg(func(r *http.Request) (*http.Response, error) {
		_, payload, err := readUnaryGRPCMessage(r.Body, DefaultLimits().MaxMessageBytes)
		if err != nil {
			return nil, err
		}
		var returned gateway.ReturnRequest
		if err := proto.Unmarshal(payload, &returned); err != nil {
			return nil, err
		}
		var config struct {
			Config struct{ Labels map[string]string }
		}
		if err := json.Unmarshal(returned.GetResult().GetMetadata()[imageConfigKey], &config); err != nil {
			return nil, err
		}
		if config.Config.Labels["owner"] != "team-a" || config.Config.Labels["keep"] != "yes" {
			t.Errorf("forwarded image labels = %v, want stamped owner and retained metadata", config.Config.Labels)
		}
		forwarded = true
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/grpc"}, "Grpc-Status": {"0"}}, Body: io.NopCloser(bytes.NewReader(grpcFrame(nil)))}, nil
	})
	b := newUnitTestBridge(t, leg)
	b.policy.Control.Solve.AllowFrontendGateway = true
	b.policy.ImageOwnership = ImageOwnershipPolicy{sourcesAuthorized: true, Owner: "team-a", LabelKey: "owner", RequireConfig: true}
	t.Cleanup(func() { b.registry.Close(b.session.ID); b.closeAll(nil) })
	if _, d := b.registry.beginGatewayBuild(t.Context(), b.session, "build", testBuildkitSessionID, b.policy); d != nil {
		t.Fatal(d)
	}
	if result := b.registry.admitSolve(b.session, testBuildkitSessionID, "build", nil, 0, 0); result != solveAdmissionSucceeded {
		t.Fatal(result)
	}
	req := newFramedGRPCRequest(t, "/"+gatewayService+"/Return", &gateway.ReturnRequest{Result: &gateway.Result{
		Result:   &gateway.Result_Ref{Ref: &gateway.Ref{Id: "result"}},
		Metadata: map[string][]byte{imageConfigKey: []byte(`{"config":{"Labels":{"owner":"forged","keep":"yes"}}}`)},
	}})
	req.Header.Set(gatewayBuildHeader, "build")
	rec := httptest.NewRecorder()
	b.handleStream(rec, req)
	if !forwarded || rec.Header().Get("Grpc-Status") != "0" {
		t.Fatalf("Return not forwarded: forwarded=%v status=%q", forwarded, rec.Header().Get("Grpc-Status"))
	}
}

func TestGatewayDenialsRespectAbuseBudget(t *testing.T) {
	for _, quota := range []bool{false, true} {
		name := "policy denial"
		if quota {
			name = "solve quota"
		}
		t.Run(name, func(t *testing.T) {
			b := newUnitTestBridge(t, &fakeClientLeg{})
			b.policy.Control.Solve.AllowFrontendGateway = true
			b.guard = newStreamAbuseGuard(Limits{DeniedStreamBudget: 1, DeniedStreamWindow: time.Minute})
			t.Cleanup(func() { b.registry.Close(b.session.ID); b.closeAll(nil) })
			g, d := b.registry.beginGatewayBuild(t.Context(), b.session, "build", testBuildkitSessionID, b.policy)
			if d != nil {
				t.Fatal(d)
			}
			if result := b.registry.admitSolve(b.session, testBuildkitSessionID, "build", nil, 0, 0); result != solveAdmissionSucceeded {
				t.Fatal(result)
			}
			if quota {
				for range maxGatewaySolvesPerBuild {
					if !b.registry.admitGatewaySolve(g) {
						t.Fatal("solve quota exhausted early")
					}
				}
			}
			for i := range 2 {
				method, status := "Return", "7"
				var message proto.Message = &gateway.ReturnRequest{}
				if quota {
					method, status, message = "Solve", "8", &gateway.SolveRequest{}
				}
				req := newFramedGRPCRequest(t, "/"+gatewayService+"/"+method, message)
				req.Header.Set(gatewayBuildHeader, "build")
				rec := httptest.NewRecorder()
				b.handleStream(rec, req)
				if got := rec.Header().Get("Grpc-Status"); got != status {
					t.Fatalf("denial status=%q, want %q", got, status)
				}
				open := b.finalErr() == nil
				if want := quota || i == 0; open != want {
					t.Fatalf("tunnel open=%v after denial %d, want %v", open, i+1, want)
				}
			}
		})
	}
}
func (f gatewayLifecycleLeg) Close() error { return nil }

type gatewayEOFBody struct {
	io.ReadCloser
	atEOF func()
}

func (b *gatewayEOFBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF && b.atEOF != nil {
		f := b.atEOF
		b.atEOF = nil
		f()
	}
	return n, err
}

func newGatewayLifecycleBridge(t *testing.T, leg clientLegConn) (*bridge, *gatewayBuild) {
	t.Helper()
	b := newUnitTestBridge(t, leg)
	b.policy.Control.Solve.AllowFrontendGateway = true
	t.Cleanup(func() { b.closeAll(nil) })
	g, d := b.registry.beginGatewayBuild(context.Background(), b.session, "build", testBuildkitSessionID, b.policy)
	if d != nil {
		t.Fatal(d)
	}
	t.Cleanup(func() { b.registry.endGatewayBuild(g) })
	if result := b.registry.admitSolve(b.session, testBuildkitSessionID, "build", nil, 0, 0); result != solveAdmissionSucceeded {
		t.Fatal(result)
	}
	return b, g
}

func TestGatewayCancellationBeforeDispatch(t *testing.T) {
	for _, method := range []string{"Inputs", "Ping", "Return", "Solve"} {
		for _, cause := range []string{"root canceled", "root completed", "request canceled", "request deadline"} {
			t.Run(method+"/"+cause, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					called := false
					leg := gatewayLifecycleLeg(func(r *http.Request) (*http.Response, error) {
						called = true
						return nil, context.Canceled
					})
					b, g := newGatewayLifecycleBridge(t, leg)
					deadline := time.Now().Add(time.Second)
					ctx, cancel := context.WithDeadline(t.Context(), deadline)
					defer cancel()
					logs := &syncLogBuffer{}
					b.logger = slog.New(slog.NewTextHandler(logs, nil))
					req := newFramedGRPCRequest(t, "/"+gatewayService+"/"+method, &gateway.InputsRequest{})
					switch method {
					case "Solve":
						req = newFramedGRPCRequest(t, "/"+gatewayService+"/Solve", &gateway.SolveRequest{})
					case "Return":
						req = newFramedGRPCRequest(t, "/"+gatewayService+"/Return", &gateway.ReturnRequest{Result: &gateway.Result{Result: &gateway.Result_Ref{Ref: &gateway.Ref{Id: "result"}}}})
					}
					req = req.WithContext(ctx)
					req.Header.Set(gatewayBuildHeader, "build")
					req.Body = &gatewayEOFBody{ReadCloser: req.Body, atEOF: func() {
						switch cause {
						case "root canceled":
							g.cancel(context.Canceled)
						case "root completed":
							b.registry.endGatewayBuild(g)
						case "request canceled":
							cancel()
						case "request deadline":
							<-ctx.Done()
						}
					}}
					rec := httptest.NewRecorder()
					b.handleStream(rec, req)
					if called {
						t.Fatal("canceled gateway request reached daemon transport")
					}
					wantStatus := "1"
					if cause == "request deadline" {
						wantStatus = "4"
					}
					checkUnaryStreamOutcome(t, b, rec, logs, wantStatus, "", 0)
					if g.solves != 0 {
						t.Errorf("canceled call consumed %d frontend Solve slots", g.solves)
					}
				})
			})
		}
	}
}

func TestGatewayRootCancellationIsSynchronous(t *testing.T) {
	var g *gatewayBuild
	called := false
	leg := gatewayLifecycleLeg(func(r *http.Request) (*http.Response, error) {
		called = true
		g.cancel(context.Canceled)
		if r.Context().Err() != context.Canceled {
			t.Error("root cancellation returned before outgoing context was canceled")
		}
		return nil, context.Canceled
	})
	b, build := newGatewayLifecycleBridge(t, leg)
	g = build
	req := newFramedGRPCRequest(t, "/"+gatewayService+"/Inputs", &gateway.InputsRequest{})
	req.Header.Set(gatewayBuildHeader, "build")
	b.handleStream(httptest.NewRecorder(), req)
	if !called {
		t.Fatal("active request did not reach daemon transport")
	}
}

func TestGatewayIncomingCancellationStopsForwarding(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	called := false
	leg := gatewayLifecycleLeg(func(r *http.Request) (*http.Response, error) {
		called = true
		cancel()
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
			t.Error("incoming request cancellation did not cancel daemon transport")
		}
		return nil, context.Canceled
	})
	b, _ := newGatewayLifecycleBridge(t, leg)
	req := newFramedGRPCRequest(t, "/"+gatewayService+"/Inputs", &gateway.InputsRequest{}).WithContext(ctx)
	req.Header.Set(gatewayBuildHeader, "build")
	b.handleStream(httptest.NewRecorder(), req)
	if !called {
		t.Fatal("active request did not reach daemon transport")
	}
}

func TestGatewayBuildRefLengthBudget(t *testing.T) {
	t.Parallel()
	for _, delta := range []int{-1, 0, 1} {
		t.Run(fmt.Sprintf("limit%+d", delta), func(t *testing.T) {
			ref := strings.Repeat("r", maxBuildkitRefBytes+delta)
			called := false
			wantForwardedRef := ""
			leg := gatewayLifecycleLeg(func(req *http.Request) (*http.Response, error) {
				called = true
				if req.Header.Get(gatewayBuildHeader) != wantForwardedRef {
					t.Error("gateway did not forward the scoped build ref")
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/grpc"}, "Grpc-Status": {"0"}}, Body: io.NopCloser(bytes.NewReader(grpcFrame(nil)))}, nil
			})
			b := newUnitTestBridge(t, leg)
			wantForwardedRef = daemonBuildRef(b.session.Key, ref)
			b.policy.Control.Solve.AllowFrontendGateway = true
			t.Cleanup(func() { b.closeAll(nil) })
			if delta <= 0 {
				g, d := b.registry.beginGatewayBuild(t.Context(), b.session, ref, testBuildkitSessionID, b.policy)
				if d != nil {
					t.Fatal(d)
				}
				t.Cleanup(func() { b.registry.endGatewayBuild(g) })
				if admission := b.registry.admitSolve(b.session, testBuildkitSessionID, ref, nil, 0, 0); admission != solveAdmissionSucceeded {
					t.Fatalf("valid ref admission=%v", admission)
				}
			}
			req := newFramedGRPCRequest(t, "/"+gatewayService+"/Ping", &gateway.PingRequest{})
			req.Header.Set(gatewayBuildHeader, ref)
			rec := httptest.NewRecorder()
			b.handleStream(rec, req)
			want := "0"
			if delta > 0 {
				want = "3"
			}
			if got := rec.Header().Get("Grpc-Status"); got != want || called != (delta <= 0) {
				t.Fatalf("status=%q forwarded=%v, want status=%q forwarded=%v", got, called, want, delta <= 0)
			}
		})
	}
}
