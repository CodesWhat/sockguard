package buildkitproxy

import (
	"bytes"
	"context"
	"fmt"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/caps"
	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/control"
	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/gateway"
	"google.golang.org/protobuf/proto"
)

// A refused frontend-gateway root build counts against the denied-stream
// budget unless the refusal is the per-principal quota, which is a resource
// condition rather than an abuse signal.
func TestGatewayRootBuildDenialAbuseBudget(t *testing.T) {
	for _, tc := range []struct {
		name       string
		saturate   bool
		wantStatus string
		wantOpen   bool
	}{
		{name: "active build quota does not count", saturate: true, wantStatus: "8", wantOpen: true},
		{name: "duplicate active ref counts", saturate: false, wantStatus: "7", wantOpen: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newUnitTestBridge(t, &fakeClientLeg{})
			b.policy.Control.Solve.AllowFrontendGateway = true
			b.guard = newStreamAbuseGuard(Limits{DeniedStreamBudget: 1, DeniedStreamWindow: time.Minute})
			t.Cleanup(func() { b.registry.Close(b.session.ID); b.closeAll(nil) })

			ref := "new-root"
			if tc.saturate {
				for i := range maxGatewayBuildsPerPrincipal {
					g, d := b.registry.beginGatewayBuild(context.Background(), b.session, fmt.Sprintf("active-%d", i), testBuildkitSessionID, b.policy)
					if d != nil {
						t.Fatal(d)
					}
					t.Cleanup(func() { b.registry.endGatewayBuild(g) })
				}
			} else {
				ref = "active-0"
				g, d := b.registry.beginGatewayBuild(context.Background(), b.session, ref, testBuildkitSessionID, b.policy)
				if d != nil {
					t.Fatal(d)
				}
				t.Cleanup(func() { b.registry.endGatewayBuild(g) })
			}

			for i := range 2 {
				req := newFramedGRPCRequest(t, "/moby.buildkit.v1.Control/Solve", &control.SolveRequest{Ref: ref, Session: testBuildkitSessionID})
				rec := httptest.NewRecorder()
				b.handleStream(rec, req)
				if got := rec.Header().Get("Grpc-Status"); got != tc.wantStatus {
					t.Fatalf("denial %d status = %q, want %q (message %q)", i+1, got, tc.wantStatus, rec.Header().Get("Grpc-Message"))
				}
				// The budget is one denial per window, so only the second
				// counted denial exceeds it.
				open := b.finalErr() == nil
				want := tc.wantOpen || i == 0
				if open != want {
					t.Fatalf("tunnel open = %v after denial %d, want %v", open, i+1, want)
				}
			}
		})
	}
}

// Capabilities on the LLB allow-list survive the Ping filter when remote
// contexts are refused; only the git and http sources (including BuildKit's
// own misspelled uidgid capability) are dropped.
func TestFilterGatewayPongLLBCapsRemoteContext(t *testing.T) {
	t.Parallel()
	ids := []string{"exec.meta.base", "source.image", "source.git", "source.git.keepgitdir", "source.http", "source.http.header", "soruce.http.uidgid"}
	var llb []*caps.APICap
	for _, id := range ids {
		llb = append(llb, &caps.APICap{ID: id, Enabled: true})
	}
	llb = append(llb, &caps.APICap{ID: "constraints", Enabled: false}, &caps.APICap{ID: "not.allowlisted", Enabled: true})
	in := grpcFrame(mustMarshal(t, &gateway.PongResponse{LLBCaps: llb}))

	for _, tc := range []struct {
		name        string
		allowRemote bool
		want        []string
	}{
		{name: "remote context refused", want: []string{"exec.meta.base", "source.image"}},
		{name: "remote context allowed", allowRemote: true, want: ids},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := allowAllPolicy
			policy.Control.Solve.AllowRemoteContext = tc.allowRemote
			frame, d := filterGatewayPong(bytes.NewReader(in), DefaultLimits().MaxMessageBytes, policy)
			if d != nil {
				t.Fatalf("filterGatewayPong() denied: %v", d)
			}
			_, payload, err := readGRPCFrame(bytes.NewReader(frame), DefaultLimits().MaxMessageBytes)
			if err != nil {
				t.Fatal(err)
			}
			var got gateway.PongResponse
			if err := proto.Unmarshal(payload, &got); err != nil {
				t.Fatal(err)
			}
			var gotIDs []string
			for _, c := range got.LLBCaps {
				gotIDs = append(gotIDs, c.ID)
			}
			slices.Sort(gotIDs)
			want := slices.Clone(tc.want)
			slices.Sort(want)
			if !slices.Equal(gotIDs, want) {
				t.Fatalf("LLB caps = %v, want %v", gotIDs, want)
			}
		})
	}
}

// A declared payload of exactly grpcFrameEagerAllocBytes is still allocated in
// one exact-size buffer. Growing it as bytes arrive costs extra allocations
// once the payload fills the pre-sized buffer.
func TestReadGRPCFrameBodyEagerThresholdAllocatesOnce(t *testing.T) {
	payload := bytes.Repeat([]byte{0x5A}, grpcFrameEagerAllocBytes)
	var header [grpcMessageHeaderLen]byte
	copy(header[:], grpcFrameHeader(grpcFrameEagerAllocBytes))
	rd := bytes.NewReader(payload)
	allocs := testing.AllocsPerRun(5, func() {
		rd.Reset(payload)
		frame, err := readGRPCFrameBody(rd, header, grpcFrameEagerAllocBytes)
		if err != nil || len(frame) != grpcMessageHeaderLen+grpcFrameEagerAllocBytes {
			t.Fatalf("frame len=%d err=%v", len(frame), err)
		}
	})
	if allocs > 1 {
		t.Fatalf("allocations at the eager threshold = %v, want a single exact-size buffer", allocs)
	}
}
