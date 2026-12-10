package buildkitproxy

import (
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/control"
	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/gateway"
	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/pb"
)

func execDefinition(t testing.TB, mode pb.NetMode) *pb.Definition {
	t.Helper()
	exec := &pb.ExecOp{
		Meta:    &pb.Meta{Args: []string{"/bin/true"}},
		Network: mode,
	}
	return &pb.Definition{Def: [][]byte{
		mustMarshal(t, &pb.Op{Op: &pb.Op_Source{Source: &pb.SourceOp{Identifier: "docker-image://busybox"}}}),
		mustMarshal(t, &pb.Op{Op: &pb.Op_Exec{Exec: exec}}),
	}}
}

// TestSolveRequireInternalNetworks pins the tunnel side of
// require_internal_networks: a Dockerfile solve has to carry
// force-network-mode=none, every ExecOp in raw LLB has to use NetMode NONE, and
// the network.host entitlement is refused even when allow_host_network is set.
func TestSolveRequireInternalNetworks(t *testing.T) {
	dockerfile := func(attrs map[string]string) *control.SolveRequest {
		return &control.SolveRequest{Ref: "r", Session: testBuildkitSessionID, Frontend: "dockerfile.v0", FrontendAttrs: attrs}
	}
	raw := func(mode pb.NetMode) *control.SolveRequest {
		return &control.SolveRequest{Ref: "r", Session: testBuildkitSessionID, Definition: execDefinition(t, mode)}
	}
	on := SolvePolicy{Allow: true, RequireInternalNetworks: true}
	onRun := SolvePolicy{Allow: true, RequireInternalNetworks: true, AllowRunInstructions: true}
	onHost := SolvePolicy{Allow: true, RequireInternalNetworks: true, AllowRunInstructions: true, AllowHostNetwork: true}
	off := SolvePolicy{Allow: true, AllowRunInstructions: true}

	cases := []struct {
		name       string
		req        *control.SolveRequest
		policy     SolvePolicy
		wantDenied bool
	}{
		{"dockerfile with force-network-mode none", dockerfile(map[string]string{"force-network-mode": "none"}), on, false},
		{"dockerfile with no force-network-mode", dockerfile(nil), on, true},
		{"dockerfile with other attrs only", dockerfile(map[string]string{"filename": "Dockerfile"}), on, true},
		{"dockerfile with an empty force-network-mode", dockerfile(map[string]string{"force-network-mode": ""}), on, true},
		{"dockerfile with sandbox", dockerfile(map[string]string{"force-network-mode": "sandbox"}), on, true},
		{"dockerfile with default", dockerfile(map[string]string{"force-network-mode": "default"}), on, true},
		{"dockerfile with host", dockerfile(map[string]string{"force-network-mode": "host"}), on, true},
		{"dockerfile with host and allow_host_network", dockerfile(map[string]string{"force-network-mode": "host"}), onHost, true},
		{"dockerfile with an odd-case none", dockerfile(map[string]string{"force-network-mode": "None"}), on, true},
		{"dockerfile with no attr, option off", dockerfile(nil), off, false},
		{"dockerfile with sandbox, option off", dockerfile(map[string]string{"force-network-mode": "sandbox"}), off, false},

		{"raw exec with NetMode NONE", raw(pb.NetMode_NONE), onRun, false},
		{"raw exec with NetMode UNSET (sandbox)", raw(pb.NetMode_UNSET), onRun, true},
		{"raw exec with NetMode HOST", raw(pb.NetMode_HOST), onRun, true},
		{"raw exec with NetMode HOST and allow_host_network", raw(pb.NetMode_HOST), onHost, true},
		{"raw exec with NetMode UNSET, option off", raw(pb.NetMode_UNSET), off, false},
		{"raw definition with no exec", &control.SolveRequest{Ref: "r", Session: testBuildkitSessionID, Definition: &pb.Definition{Def: [][]byte{mustMarshal(t, &pb.Op{Op: &pb.Op_Source{Source: &pb.SourceOp{Identifier: "docker-image://busybox"}}})}}}, onRun, false},

		{"network.host entitlement", &control.SolveRequest{Ref: "r", Session: testBuildkitSessionID, Frontend: "dockerfile.v0", FrontendAttrs: map[string]string{"force-network-mode": "none"}, Entitlements: []string{"network.host"}}, on, true},
		{"network.host entitlement with allow_host_network", &control.SolveRequest{Ref: "r", Session: testBuildkitSessionID, Frontend: "dockerfile.v0", FrontendAttrs: map[string]string{"force-network-mode": "none"}, Entitlements: []string{"network.host"}}, onHost, true},
		{"network.host entitlement, option off, allow_host_network", &control.SolveRequest{Ref: "r", Session: testBuildkitSessionID, Frontend: "dockerfile.v0", Entitlements: []string{"network.host"}}, SolvePolicy{Allow: true, AllowHostNetwork: true}, false},
		{"network.host entitlement, option off, no allow_host_network", &control.SolveRequest{Ref: "r", Session: testBuildkitSessionID, Frontend: "dockerfile.v0", Entitlements: []string{"network.host"}}, SolvePolicy{Allow: true}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, d := evaluateSolveRequest(mustMarshal(t, tc.req), Policy{Control: ControlPolicy{Solve: tc.policy}})
			if (d != nil) != tc.wantDenied {
				t.Fatalf("denial = %+v, wantDenied = %v", d, tc.wantDenied)
			}
			if d != nil && (d.reasonCode != "buildkit_policy_denied" || d.code != grpcCodePermissionDenied) {
				t.Fatalf("denial = %+v, want a buildkit_policy_denied permission denial", d)
			}
		})
	}
}

// TestGatewayRequireInternalNetworks holds the frontend gateway to the same
// rule: a Dockerfile solve it asks for needs force-network-mode=none, and a
// definition it solves or returns can only carry ExecOps with NetMode NONE.
func TestGatewayRequireInternalNetworks(t *testing.T) {
	policy := func(on bool) Policy {
		return Policy{Control: ControlPolicy{Solve: SolvePolicy{Allow: true, AllowRunInstructions: true, RequireInternalNetworks: on}}}
	}
	dockerfile := func(attrs map[string]string) *gateway.SolveRequest {
		opts := map[string]string{"filename": "Dockerfile"}
		for k, v := range attrs {
			opts[k] = v
		}
		return &gateway.SolveRequest{Frontend: "dockerfile.v0", FrontendOpt: opts, AllowResultReturn: true, AllowResultArrayRef: true}
	}
	definition := func(mode pb.NetMode) *gateway.SolveRequest {
		return &gateway.SolveRequest{Definition: execDefinition(t, mode), AllowResultReturn: true, AllowResultArrayRef: true}
	}
	cases := []struct {
		name       string
		req        *gateway.SolveRequest
		on         bool
		wantDenied bool
	}{
		{"dockerfile with force-network-mode none", dockerfile(map[string]string{"force-network-mode": "none"}), true, false},
		{"dockerfile with no force-network-mode", dockerfile(nil), true, true},
		{"dockerfile with sandbox", dockerfile(map[string]string{"force-network-mode": "sandbox"}), true, true},
		{"dockerfile with no force-network-mode, option off", dockerfile(nil), false, false},
		{"definition with NetMode NONE", definition(pb.NetMode_NONE), true, false},
		{"definition with NetMode UNSET", definition(pb.NetMode_UNSET), true, true},
		{"definition with NetMode HOST", definition(pb.NetMode_HOST), true, true},
		{"definition with NetMode UNSET, option off", definition(pb.NetMode_UNSET), false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := evaluateGatewayRequest("Solve", mustMarshal(t, tc.req), policy(tc.on))
			if (d != nil) != tc.wantDenied {
				t.Fatalf("denial = %+v, wantDenied = %v", d, tc.wantDenied)
			}
		})
	}
}

func TestDefinitionNetworkIsolated(t *testing.T) {
	cases := []struct {
		name string
		def  *pb.Definition
		want bool
	}{
		{"nil definition", nil, true},
		{"NetMode NONE", execDefinition(t, pb.NetMode_NONE), true},
		{"NetMode UNSET", execDefinition(t, pb.NetMode_UNSET), false},
		{"NetMode HOST", execDefinition(t, pb.NetMode_HOST), false},
		{"unreadable operation", &pb.Definition{Def: [][]byte{malformedPayload}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := definitionNetworkIsolated(tc.def); got != tc.want {
				t.Fatalf("definitionNetworkIsolated() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestRequireInternalNetworksRefusesRemoteLLBSources pins that a raw LLB
// SourceOp fetching over the network is refused with the option on, even when
// allow_remote_context would otherwise admit it, in both the Solve and the
// frontend gateway paths. Image and local sources, and the option off, pass.
func TestRequireInternalNetworksRefusesRemoteLLBSources(t *testing.T) {
	definition := func(identifier string) *pb.Definition {
		return &pb.Definition{Def: [][]byte{mustMarshal(t, &pb.Op{Op: &pb.Op_Source{Source: &pb.SourceOp{Identifier: identifier}}})}}
	}
	cases := []struct {
		name       string
		identifier string
		on         bool
		wantDenied bool
	}{
		{"http source", "http://example.com/a", true, true},
		{"https source", "https://example.com/a", true, true},
		{"git source", "git://example.com/r.git", true, true},
		{"ssh source", "ssh://git@example.com/r.git", true, true},
		{"scp-style git source", "git@example.com:o/r.git", true, true},
		{"docker-image source", "docker-image://busybox", true, false},
		{"local source", "local://context", true, false},
		{"https source, option off", "https://example.com/a", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			solve := SolvePolicy{Allow: true, AllowRunInstructions: true, AllowRemoteContext: true, RequireInternalNetworks: tc.on}
			req := &control.SolveRequest{Ref: "r", Session: testBuildkitSessionID, Definition: definition(tc.identifier)}
			if d := checkSolveDefinitionSources(req.GetDefinition(), solve); (d != nil) != tc.wantDenied {
				t.Fatalf("solve denial = %+v, wantDenied = %v", d, tc.wantDenied)
			}
			if d := checkGatewayDefinition(definition(tc.identifier), solve); (d != nil) != tc.wantDenied {
				t.Fatalf("gateway denial = %+v, wantDenied = %v", d, tc.wantDenied)
			}
		})
	}
}
