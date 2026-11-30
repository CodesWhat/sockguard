package buildkitproxy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/caps"
	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/control"
	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/gateway"
	"google.golang.org/genproto/googleapis/rpc/status"
)

// A rewritten frame whose total size (header included) equals the budget must
// pass, and one byte under the budget must be refused with the size-cap
// reason. A zero budget disables the cap.
func TestRewrittenFrameBudgetExactBoundary(t *testing.T) {
	t.Parallel()
	dockerfile := mustMarshal(t, &gateway.SolveRequest{Frontend: "dockerfile.v0"})
	image := mustMarshal(t, &gateway.ReturnRequest{Result: &gateway.Result{Metadata: map[string][]byte{imageConfigKey: []byte(`{}`)}}})
	// Every capability survives filtering, so the output frame is the input
	// frame and only the output budget decides.
	pong := grpcFrame(mustMarshal(t, &gateway.PongResponse{FrontendAPICaps: []*caps.APICap{{ID: "solve.base", Enabled: true}}}))
	ref := mustMarshal(t, &control.SolveRequest{Ref: "client-ref", Session: "client-session"})
	imagePolicy := Policy{ImageOwnership: ImageOwnershipPolicy{sourcesAuthorized: true, Owner: "alice", LabelKey: "owner", RequireConfig: true}}

	for _, tt := range []struct {
		name    string
		rewrite func(limit int64) ([]byte, string)
	}{
		{"dockerfile", func(limit int64) ([]byte, string) {
			frame, d := rewriteGatewayDockerfile(dockerfile, Policy{}, limit)
			return frame, denialReason(d)
		}},
		{"owned image", func(limit int64) ([]byte, string) {
			frame, d := rewriteGatewayImageOwnership(image, imagePolicy, limit)
			return frame, denialReason(d)
		}},
		{"pong", func(limit int64) ([]byte, string) {
			frame, d := filterGatewayPong(bytes.NewReader(pong), limit, Policy{})
			return frame, denialReason(d)
		}},
		{"control ref", func(limit int64) ([]byte, string) {
			frame, err := controlRefFrame(ref, "scoped-build-reference", "scoped-build-session", limit)
			if err != nil {
				if errors.Is(err, errMessageTooLarge) {
					return nil, "buildkit_message_too_large"
				}
				return nil, err.Error()
			}
			return frame, ""
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			want, reason := tt.rewrite(0)
			if reason != "" || len(want) <= grpcMessageHeaderLen {
				t.Fatalf("unlimited rewrite: %d bytes, reason %q", len(want), reason)
			}
			size := int64(len(want))
			if got, reason := tt.rewrite(size); reason != "" || !bytes.Equal(got, want) {
				t.Fatalf("budget == size (%d): reason %q, frame equal=%v", size, reason, bytes.Equal(got, want))
			}
			got, reason := tt.rewrite(size - 1)
			if reason != "buildkit_message_too_large" || len(got) != 0 {
				t.Fatalf("budget == size-1 (%d): reason %q, %d bytes; want size-cap refusal", size-1, reason, len(got))
			}
		})
	}
}

func denialReason(d *mediationDenial) string {
	if d == nil {
		return ""
	}
	return d.reasonCode
}

// The filtered pong output may be smaller than its input, so the input read
// has its own exact boundary: a payload of exactly the budget is read, one
// byte more is refused.
func TestFilterGatewayPongInputPayloadBudget(t *testing.T) {
	t.Parallel()
	in := grpcFrame(mustMarshal(t, &gateway.PongResponse{FrontendAPICaps: []*caps.APICap{
		{ID: "solve.base", Enabled: true}, {ID: "dropped.cap.padding.one", Enabled: true}, {ID: "dropped.cap.padding.two", Enabled: true},
	}}))
	payload := int64(len(in) - grpcMessageHeaderLen)
	out, d := filterGatewayPong(bytes.NewReader(in), payload, Policy{})
	if d != nil || len(out) == 0 || len(out) >= len(in) {
		t.Fatalf("budget == input payload size: denial=%v, out=%d, in=%d", d, len(out), len(in))
	}
	if _, d := filterGatewayPong(bytes.NewReader(in), payload-1, Policy{}); d == nil || d.reasonCode != "buildkit_message_too_large" {
		t.Fatalf("budget == input payload size-1: denial=%v, want size-cap refusal", d)
	}
}

// limitedReadCloser buffers one byte past the cap. A read of exactly
// remaining+1 bytes must detect the overflow, a read of exactly remaining
// must not touch the sentinel path, and a body of exactly the cap ends in
// EOF rather than errMessageTooLarge.
func TestLimitedReadCloserExactBoundary(t *testing.T) {
	t.Parallel()
	const limit = 8
	body := func(n int) io.ReadCloser { return io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("x"), n))) }

	t.Run("read of remaining+1 over a longer body trips the cap", func(t *testing.T) {
		t.Parallel()
		r := newLimitedReadCloser(body(limit+5), limit)
		n, err := r.Read(make([]byte, limit+1))
		if n != limit || !errors.Is(err, errMessageTooLarge) {
			t.Fatalf("n=%d err=%v, want %d bytes and errMessageTooLarge", n, err, limit)
		}
	})
	t.Run("read of remaining+1 over an exact body does not", func(t *testing.T) {
		t.Parallel()
		r := newLimitedReadCloser(body(limit), limit)
		n, err := r.Read(make([]byte, limit+1))
		if n != limit || err != nil {
			t.Fatalf("n=%d err=%v, want %d bytes and no error", n, err, limit)
		}
		if n, err := r.Read(make([]byte, limit+1)); n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("follow-up read n=%d err=%v, want 0 and io.EOF", n, err)
		}
	})
	t.Run("read of exactly remaining over a longer body stays within the cap", func(t *testing.T) {
		t.Parallel()
		r := newLimitedReadCloser(body(limit+5), limit)
		n, err := r.Read(make([]byte, limit))
		if n != limit || err != nil {
			t.Fatalf("n=%d err=%v, want %d bytes and no error", n, err, limit)
		}
		if n, err := r.Read(make([]byte, 1)); n != 0 || !errors.Is(err, errMessageTooLarge) {
			t.Fatalf("read past the cap n=%d err=%v, want 0 and errMessageTooLarge", n, err)
		}
	})
}

// The retained-overhead cap is the message allowance plus the 5-byte gRPC
// header plus the per-frame bookkeeping allowance.
func TestFileSyncRetainedOverheadCapValue(t *testing.T) {
	t.Parallel()
	const header = 5
	want := uint64(DefaultLimits().MaxMessageBytes) + header + fileSyncFrameBookkeepingBytes
	if got := newFileSyncRespRelay(true, 1, 1, 1, 1).maxRetainedOverhead; got != want {
		t.Fatalf("constructor cap = %d, want %d", got, want)
	}
	for _, tc := range []struct {
		maxMessage int64
		want       uint64
	}{
		{256, 256 + header + 64},
		{1, 1 + header + 64},
		{0, want},
		{-1, want},
	} {
		t.Run(strconv.FormatInt(tc.maxMessage, 10), func(t *testing.T) {
			s := newFileSyncRespRelay(true, 1, 1, 1, 1)
			d, err := s.relay(httptest.NewRecorder(), bytes.NewReader(nil), tc.maxMessage)
			if d != nil || err != nil {
				t.Fatalf("empty relay: %v, %v", d, err)
			}
			if s.maxRetainedOverhead != tc.want {
				t.Fatalf("cap after relay(%d) = %d, want %d", tc.maxMessage, s.maxRetainedOverhead, tc.want)
			}
		})
	}
}

// A single held frame whose overhead lands exactly on the cap is admitted and
// one byte less of cap refuses it.
func TestFileSyncHandleDataOverheadEqualsCap(t *testing.T) {
	t.Parallel()
	frame := framedPackets(t, dataPacket(0, []byte("#")))
	overhead := uint64(len(frame)-1) + fileSyncFrameBookkeepingBytes
	for _, tc := range []struct {
		name   string
		cap    uint64
		denied bool
	}{
		{"cap equals overhead", overhead, false},
		{"cap one under overhead", overhead - 1, true},
		{"cap one over overhead", overhead + 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newFileSyncRespRelay(true, 10, 1024, 10, 10)
			s.nextStatIndex = 1
			s.maxRetainedOverhead = tc.cap
			d, _ := s.handleData(dataPacket(0, []byte("#")), frame)
			if tc.denied {
				if d == nil || d.reasonCode != "buildkit_file_limit_exceeded" || s.retainedOverhead != 0 {
					t.Fatalf("denial=%v retained=%d, want file limit refusal with nothing retained", d, s.retainedOverhead)
				}
			} else if d != nil || s.retainedOverhead != overhead {
				t.Fatalf("denial=%v retained=%d, want admitted with %d retained", d, s.retainedOverhead, overhead)
			}
		})
	}
}

// Frontend error statuses are canonical gRPC codes 1 through 16 inclusive.
func TestGatewayReturnErrorCodeBoundaries(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		code   int32
		denied bool
	}{
		{-1, true}, {0, true}, {1, false}, {2, false}, {15, false}, {16, false}, {17, true},
	} {
		t.Run(strconv.Itoa(int(tc.code)), func(t *testing.T) {
			t.Parallel()
			payload := mustMarshal(t, &gateway.ReturnRequest{Error: &status.Status{Code: tc.code}})
			d := evaluateGatewayRequest("Return", payload, allowAllPolicy)
			if tc.denied {
				if d == nil || d.reasonCode != "buildkit_policy_denied" || d.message != "invalid frontend error status" {
					t.Fatalf("code %d: denial=%v, want invalid error status", tc.code, d)
				}
			} else if d != nil {
				t.Fatalf("code %d: denial=%v, want admitted", tc.code, d)
			}
		})
	}
}

// A result may carry exactly maxGatewaySolvesPerBuild refs; one more is refused.
func TestGatewayResultRefCountBoundary(t *testing.T) {
	t.Parallel()
	build := func(n int, deprecated bool) *gateway.Result {
		if deprecated {
			refs := make(map[string]string, n)
			for i := range n {
				refs["k"+strconv.Itoa(i)] = "result"
			}
			return &gateway.Result{Result: &gateway.Result_RefsDeprecated{RefsDeprecated: &gateway.RefMapDeprecated{Refs: refs}}}
		}
		refs := make(map[string]*gateway.Ref, n)
		for i := range n {
			refs["k"+strconv.Itoa(i)] = &gateway.Ref{Id: "result"}
		}
		return &gateway.Result{Result: &gateway.Result_Refs{Refs: &gateway.RefMap{Refs: refs}}}
	}
	for _, deprecated := range []bool{false, true} {
		t.Run(fmt.Sprintf("deprecated=%v", deprecated), func(t *testing.T) {
			t.Parallel()
			if d := checkGatewayResult(build(maxGatewaySolvesPerBuild, deprecated), allowAllPolicy.Control.Solve); d != nil {
				t.Fatalf("exactly %d refs: denial=%v, want admitted", maxGatewaySolvesPerBuild, d)
			}
			d := checkGatewayResult(build(maxGatewaySolvesPerBuild+1, deprecated), allowAllPolicy.Control.Solve)
			if d == nil || d.message != "too many frontend result refs" {
				t.Fatalf("%d refs: denial=%v, want too many refs", maxGatewaySolvesPerBuild+1, d)
			}
		})
	}
}
