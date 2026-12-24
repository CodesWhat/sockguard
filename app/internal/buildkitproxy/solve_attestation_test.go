package buildkitproxy

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/control"
	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/gateway"
)

// TestAttestationRequestsAreRefused covers both spellings BuildKit reads as an
// attestation request, on both mediated solve messages. The build-arg spelling
// used to pass the "build-arg:" allowlist, and an SBOM attestation runs the
// image its value names inside the daemon.
func TestAttestationRequestsAreRefused(t *testing.T) {
	t.Parallel()

	const secret = "registry.invalid/do-not-echo:latest"
	policy := allowAllPolicy
	policy.Control.Solve.AllowRunInstructions = true

	for _, tc := range []struct {
		name    string
		key     string
		value   string
		refused bool
	}{
		{name: "sbom build argument", key: "build-arg:BUILDKIT_ATTEST_SBOM", value: "generator=" + secret, refused: true},
		{name: "sbom build argument lower case type", key: "build-arg:BUILDKIT_ATTEST_sbom", value: "generator=" + secret, refused: true},
		{name: "sbom build argument empty value", key: "build-arg:BUILDKIT_ATTEST_SBOM", refused: true},
		{name: "provenance build argument max", key: "build-arg:BUILDKIT_ATTEST_PROVENANCE", value: "mode=max,builder-id=" + secret, refused: true},
		{name: "provenance build argument min", key: "build-arg:BUILDKIT_ATTEST_PROVENANCE", value: "mode=min", refused: true},
		{name: "unknown build argument type", key: "build-arg:BUILDKIT_ATTEST_", value: secret, refused: true},
		{name: "sbom attribute", key: "attest:sbom", value: "generator=" + secret, refused: true},
		{name: "provenance attribute", key: "attest:provenance", value: "mode=min,inline-only=true", refused: true},
		{name: "attribute upper case type", key: "attest:SBOM", value: "generator=" + secret, refused: true},
		{name: "ordinary build argument", key: "build-arg:VERSION", value: "1"},
		{name: "other BuildKit build argument", key: "build-arg:BUILDKIT_INLINE_CACHE", value: "1"},
		// BuildKit matches the prefix exactly, so these are ordinary arguments.
		{name: "lower case prefix", key: "build-arg:buildkit_attest_sbom", value: "generator=x"},
		{name: "prefix later in the name", key: "build-arg:MY_BUILDKIT_ATTEST_SBOM", value: "generator=x"},
	} {
		attrs := map[string]string{tc.key: tc.value}
		check := func(t *testing.T, d *mediationDenial) {
			t.Helper()
			if !tc.refused {
				if d != nil {
					t.Fatalf("denied: %s", d.message)
				}
				return
			}
			if d == nil {
				t.Fatal("admitted, want denial")
			}
			if d.code != grpcCodePermissionDenied || d.reasonCode != "buildkit_policy_denied" || !strings.Contains(d.message, "remove --provenance, --sbom, --attest") {
				t.Fatalf("denial = code %d reason %q message %q", d.code, d.reasonCode, d.message)
			}
			if strings.Contains(d.message, secret) {
				t.Fatalf("denial message echoes the value: %q", d.message)
			}
		}
		for _, frontend := range []string{"", "dockerfile.v0"} {
			t.Run("control/"+frontend+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				_, d := evaluateSolveRequest(mustMarshal(t, &control.SolveRequest{Ref: "r", Session: "session-1", Frontend: frontend, FrontendAttrs: attrs}), policy)
				check(t, d)
			})
		}
		t.Run("gateway/"+tc.name, func(t *testing.T) {
			t.Parallel()
			var message proto.Message = &gateway.SolveRequest{Frontend: "dockerfile.v0", FrontendOpt: attrs}
			check(t, evaluateGatewayRequest("Solve", mustMarshal(t, message), policy))
		})
	}
}
