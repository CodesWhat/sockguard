package buildkitproxy

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/control"
)

// TestSolveRequireInternalNetworksRefusesSyntaxFrontend pins the Solve side of
// the syntax-frontend rule. A frontend named by BUILDKIT_SYNTAX or a cmdline
// builds its own graph inside the daemon and can ignore force-network-mode, so
// with the option on it is refused even when allow_run_instructions is set. A
// remote context is refused too, since its Dockerfile can't be scanned for a
// directive. With the option off nothing changes.
func TestSolveRequireInternalNetworksRefusesSyntaxFrontend(t *testing.T) {
	with := func(extra map[string]string) map[string]string {
		attrs := map[string]string{"force-network-mode": "none"}
		for k, v := range extra {
			attrs[k] = v
		}
		return attrs
	}
	on := SolvePolicy{Allow: true, AllowRunInstructions: true, RequireInternalNetworks: true}
	onRemote := SolvePolicy{Allow: true, AllowRunInstructions: true, AllowRemoteContext: true, RequireInternalNetworks: true}
	onRestricted := SolvePolicy{Allow: true, RequireInternalNetworks: true}
	off := SolvePolicy{Allow: true, AllowRunInstructions: true, AllowRemoteContext: true}

	cases := []struct {
		name       string
		attrs      map[string]string
		policy     SolvePolicy
		wantDenied bool
	}{
		{"BUILDKIT_SYNTAX build arg, option on", with(map[string]string{"build-arg:BUILDKIT_SYNTAX": "attacker/fe"}), on, true},
		{"BUILDKIT_SYNTAX build arg, run instructions restricted", with(map[string]string{"build-arg:BUILDKIT_SYNTAX": "attacker/fe"}), onRestricted, true},
		{"BUILDKIT_SYNTAX build arg, option off keeps today's behavior", with(map[string]string{"build-arg:BUILDKIT_SYNTAX": "attacker/fe"}), off, false},
		{"cmdline frontend, option on", with(map[string]string{"cmdline": "attacker/fe"}), on, true},
		{"empty cmdline, option on", with(map[string]string{"cmdline": ""}), on, false},
		{"cmdline frontend, option off keeps today's behavior", with(map[string]string{"cmdline": "attacker/fe"}), off, false},
		{"remote context, option on", with(map[string]string{"context": "https://example.com/ctx.git"}), onRemote, true},
		{"remote context, option off keeps today's behavior", with(map[string]string{"context": "https://example.com/ctx.git"}), off, false},
		{"local context, option on", with(map[string]string{"context": "."}), on, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := &control.SolveRequest{Ref: "r", Session: testBuildkitSessionID, Frontend: "dockerfile.v0", FrontendAttrs: tc.attrs}
			_, d := evaluateSolveRequest(mustMarshal(t, req), Policy{Control: ControlPolicy{Solve: tc.policy}})
			if (d != nil) != tc.wantDenied {
				t.Fatalf("denial = %+v, wantDenied = %v", d, tc.wantDenied)
			}
			if d != nil && !strings.Contains(d.message, "can't be held to no network") {
				t.Fatalf("message = %q, want it to say the frontend can't be held to no network", d.message)
			}
		})
	}
}

// TestFileSyncRequireInternalNetworksRefusesSyntaxDirective pins the FileSync
// side: with the option on the Dockerfile is held and scanned for a `# syntax`
// directive even when RUN instructions are allowed, and RUN itself stays
// allowed. With the option off the allowed-RUN stream isn't held at all.
func TestFileSyncRequireInternalNetworksRefusesSyntaxDirective(t *testing.T) {
	tests := []struct {
		name       string
		dockerfile string
		runAllowed bool
		on         bool
		wantDenied bool
		wantMsg    string
	}{
		{"directive, run allowed, option on", "# syntax=attacker/fe\nFROM busybox\nRUN echo hi\n", true, true, true, "can't be held to no network"},
		{"directive, run restricted, option on", "# syntax=attacker/fe\nFROM busybox\n", false, true, true, "can't be held to no network"},
		{"JSON directive, run allowed, option on", `{"syntax":"attacker/fe"}`, true, true, true, "can't be held to no network"},
		{"directive, run allowed, option off keeps today's behavior", "# syntax=attacker/fe\nFROM busybox\nRUN echo hi\n", true, false, false, ""},
		{"directive, run restricted, option off", "# syntax=attacker/fe\nFROM busybox\n", false, false, true, "cannot be inspected while RUN instructions are restricted"},
		{"RUN without a directive, run allowed, option on", "FROM busybox\nRUN echo hi\n", true, true, false, ""},
		{"ADD url, run allowed, option on", "FROM busybox\nADD https://example.com/a.tgz /a\n", true, true, true, "fetches from the network"},
		{"ADD git ref, run restricted, option on", "FROM busybox\nADD git@github.com:o/r.git /a\n", false, true, true, "fetches from the network"},
		{"unreadable heredoc hides an ADD, run allowed, option on", "FROM busybox\nCOPY <<'E\\' /x\npayload\nE\\\nADD https://example.com/a /a\n", true, true, true, "heredoc sockguard can't read"},
		{"unreadable heredoc hides an ADD, option off", "FROM busybox\nCOPY <<'E\\' /x\npayload\nE\\\nADD https://example.com/a /a\n", true, false, false, ""},
		{"ADD with quotes in the scheme, option on", "FROM busybox\nADD h\"ttps\"://example.com/a /a\n", true, true, true, "can't be shown to be local"},
		{"ADD JSON form url, option on", "FROM busybox\nADD [\"https://example.com/a\", \"/a\"]\n", true, true, true, "fetches from the network"},
		{"ADD JSON form later source remote, option on", "FROM busybox\nADD [\"a.txt\",\"https://x/y\",\"/a\"]\n", true, true, true, "fetches from the network"},
		{"ADD url ending in a variable, option on", "FROM busybox\nARG F=a\nADD https://example.com/$F /a\n", true, true, true, "fetches from the network"},
		{"ADD local path with a variable is refused by default-deny, option on", "FROM busybox\nARG F=a\nADD ./src/$F /a\n", true, true, true, "can't be shown to be local"},
		{"local ADD glob, JSON form and heredoc, option on", "FROM busybox\nADD src/*.txt /a\nADD [\"a.txt\",\"/b\"]\nADD <<EOF /c\nx\nEOF\n", true, true, false, ""},
		{"ADD url, option off keeps today's behavior", "FROM busybox\nADD https://example.com/a.tgz /a\n", true, false, false, ""},
		{"local ADD and COPY, option on", "FROM busybox\nADD a.tgz /a\nCOPY b /b\n", true, true, false, ""},
		{"RUN without a directive, run restricted, option on", "FROM busybox\nRUN echo hi\n", false, true, true, "RUN instructions are not allowed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := allowAllPolicy
			policy.Control.Solve.AllowRunInstructions = tt.runAllowed
			policy.Control.Solve.RequireInternalNetworks = tt.on
			// These cases are about require_internal_networks alone.
			policy.Control.Solve.AllowRemoteContext = true
			respBody := framedPackets(t,
				statPacket("Dockerfile"),
				statTerminatorPacket(),
				dataPacket(0, []byte(tt.dockerfile)),
				dataEOFPacket(0),
				finPacket(),
			)
			tb := newTestBridge(t, EndpointSession, policy, DefaultLimits(), fileSyncDaemonHandler(respBody))

			resp, err := tb.driver.RoundTrip(newFileSyncGRPCRequest(t, fsutilDirNameDockerfile, framedPackets(t, reqPacket(0), finPacket())))
			if err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			body, _ := io.ReadAll(resp.Body)
			code, message := grpcStatusOf(t, resp)
			if !tt.wantDenied {
				if code != 0 || !bytes.Equal(body, respBody) {
					t.Fatalf("Grpc-Status = %d, body = %v, want OK and the original frames", code, body)
				}
				return
			}
			if code != grpcCodePermissionDenied {
				t.Fatalf("Grpc-Status = %d, want %d (PermissionDenied)", code, grpcCodePermissionDenied)
			}
			if !strings.Contains(message, tt.wantMsg) {
				t.Fatalf("message = %q, want it to contain %q", message, tt.wantMsg)
			}
			if bytes.Contains(body, []byte("attacker/fe")) {
				t.Fatal("held Dockerfile content leaked to the client despite being denied")
			}
		})
	}
}

// TestFileSyncRemoteContextOffRefusesRemoteAdd pins that with
// allow_remote_context off the Dockerfile is held and scanned for ADD sources
// the daemon would fetch, even when RUN instructions are allowed.
func TestFileSyncRemoteContextOffRefusesRemoteAdd(t *testing.T) {
	tests := []struct {
		name          string
		dockerfile    string
		runAllowed    bool
		remoteAllowed bool
		wantDenied    bool
		wantMsg       string
	}{
		{"ADD url, run allowed, remote off", "FROM busybox\nADD http://127.0.0.1:9100/metrics /out\n", true, false, true, "allow_remote_context"},
		{"ADD url, run restricted, remote off", "FROM busybox\nADD https://example.com/a.tgz /a\n", false, false, true, "allow_remote_context"},
		{"ADD url, run allowed, remote on", "FROM busybox\nADD https://example.com/a.tgz /a\n", true, true, false, ""},
		{"local ADD and RUN, run allowed, remote off", "FROM busybox\nADD a.tgz /a\nRUN echo hi\n", true, false, false, ""},
		{"RUN, run restricted, remote off", "FROM busybox\nRUN echo hi\n", false, false, true, "RUN instructions are not allowed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := allowAllPolicy
			policy.Control.Solve.AllowRunInstructions = tt.runAllowed
			policy.Control.Solve.AllowRemoteContext = tt.remoteAllowed
			policy.Control.Solve.RequireInternalNetworks = false
			respBody := framedPackets(t,
				statPacket("Dockerfile"),
				statTerminatorPacket(),
				dataPacket(0, []byte(tt.dockerfile)),
				dataEOFPacket(0),
				finPacket(),
			)
			tb := newTestBridge(t, EndpointSession, policy, DefaultLimits(), fileSyncDaemonHandler(respBody))

			resp, err := tb.driver.RoundTrip(newFileSyncGRPCRequest(t, fsutilDirNameDockerfile, framedPackets(t, reqPacket(0), finPacket())))
			if err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			body, _ := io.ReadAll(resp.Body)
			code, message := grpcStatusOf(t, resp)
			if !tt.wantDenied {
				if code != 0 || !bytes.Equal(body, respBody) {
					t.Fatalf("Grpc-Status = %d, body = %v, want OK and the original frames", code, body)
				}
				return
			}
			if code != grpcCodePermissionDenied {
				t.Fatalf("Grpc-Status = %d, want %d (PermissionDenied)", code, grpcCodePermissionDenied)
			}
			if !strings.Contains(message, tt.wantMsg) {
				t.Fatalf("message = %q, want it to contain %q", message, tt.wantMsg)
			}
		})
	}
}
