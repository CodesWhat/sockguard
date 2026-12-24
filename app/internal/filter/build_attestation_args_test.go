package filter

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
)

// With version=2, dockerd hands buildargs to BuildKit, which reads a
// BUILDKIT_ATTEST_ name as an attestation request. An SBOM attestation runs the
// image its value names, so it follows the RUN, network and base image gates.
func TestBuildAttestationArguments(t *testing.T) {
	const secret = "registry.invalid/do-not-echo:latest"
	args := func(json string) string { return "version=2&buildargs=" + url.QueryEscape(json) }
	sbom := args(`{"BUILDKIT_ATTEST_SBOM":"generator=` + secret + `"}`)
	for _, tc := range []struct {
		name, query string
		build       BuildOptions
		internal    bool
		denied      bool
	}{
		{name: "sbom", query: sbom, denied: true},
		{name: "provenance", query: args(`{"BUILDKIT_ATTEST_PROVENANCE":"mode=max"}`), denied: true},
		{name: "lower case type", query: args(`{"BUILDKIT_ATTEST_sbom":""}`), denied: true},
		{name: "null value", query: args(`{"BUILDKIT_ATTEST_SBOM":null}`), denied: true},
		{name: "beside an ordinary argument", query: args(`{"VERSION":"1","BUILDKIT_ATTEST_SBOM":""}`), denied: true},
		{name: "internal networks with RUN allowed", query: sbom, build: BuildOptions{AllowRunInstructions: true}, internal: true, denied: true},
		{name: "restricted base images with RUN allowed", query: sbom, build: BuildOptions{AllowRunInstructions: true, RestrictBaseImagesToImagePull: true}, denied: true},
		{name: "RUN allowed", query: sbom, build: BuildOptions{AllowRunInstructions: true}},
		{name: "ordinary argument", query: args(`{"VERSION":"1"}`)},
		{name: "lower case prefix", query: args(`{"buildkit_attest_sbom":"x"}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := tc.build
			build.requireInternalNetworks = tc.internal
			build.AllowHostNetwork = true
			query := tc.query
			if tc.internal {
				query += "&networkmode=none"
			}
			body := mustBuildContextTar(t, "Dockerfile", "FROM scratch\n")
			reason, err := newBuildPolicy(build).inspect(testLogger(), boundedRequest(t, "POST", "/build?"+query, bytes.NewReader(body)), "/build")
			if err != nil {
				t.Fatal(err)
			}
			if !tc.denied {
				if reason != "" {
					t.Fatalf("denied: %s", reason)
				}
				return
			}
			if !strings.Contains(reason, "remove the BUILDKIT_ATTEST_ build arguments") || strings.Contains(reason, secret) {
				t.Fatalf("unexpected reason: %q", reason)
			}
		})
	}
}
