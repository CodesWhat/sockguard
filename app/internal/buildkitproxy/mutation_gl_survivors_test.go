package buildkitproxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"maps"
	"strconv"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/control"
)

// lengthPrefixedIdentity re-derives the namespaced identifier the way the
// proxy documents it, independently of daemonBuildRef and daemonSessionID, so
// the test pins the on-the-wire value and not just its stability.
func lengthPrefixedIdentity(h interface {
	Write([]byte) (int, error)
	Sum([]byte) []byte
}, domain string, key SessionKey, id string) string {
	_, _ = h.Write([]byte(domain))
	var size [8]byte
	for _, component := range []string{key.ClientIdentity, key.Profile, id} {
		binary.BigEndian.PutUint64(size[:], uint64(len(component)))
		_, _ = h.Write(size[:])
		_, _ = h.Write([]byte(component))
	}
	if key.UpstreamIndex != 0 {
		_, _ = h.Write([]byte(strconv.Itoa(key.UpstreamIndex)))
	}
	return "sg-" + hex.EncodeToString(h.Sum(nil))
}

// The primary endpoint (UpstreamIndex 0) keeps the namespace identifiers had
// before multiple upstreams existed, and every other endpoint folds its index
// in. Mutating the guard still gives distinct ids per endpoint, so only a
// pinned value notices that existing builds' refs and sessions were renamed.
// ref_isolation.go and session_isolation.go `UpstreamIndex != 0`.
func TestDaemonIdentifiersKeepPrimaryEndpointNamespace(t *testing.T) {
	t.Parallel()
	registry := NewSessionRegistry()
	for _, index := range []int{0, 1, 2, 17} {
		key := SessionKey{ClientIdentity: "alice", Profile: "ci", UpstreamIndex: index}

		wantRef := lengthPrefixedIdentity(sha256.New(), "sockguard-build-ref-v1", key, "build-1")
		if got := daemonBuildRef(key, "build-1"); got != wantRef {
			t.Errorf("daemonBuildRef(upstream %d) = %q, want %q", index, got, wantRef)
		}

		wantSession := lengthPrefixedIdentity(hmac.New(sha256.New, registry.sessionSecret[:]), "sockguard-build-session-v1", key, "sess-1")
		if got := registry.daemonSessionID(key, "sess-1"); got != wantSession {
			t.Errorf("daemonSessionID(upstream %d) = %q, want %q", index, got, wantSession)
		}
	}
}

// A legacy ExporterDeprecated with no Exporters entry has nothing to copy
// attrs from. It must pass through untouched instead of indexing an empty
// list. image_ownership.go `len(req.Exporters) > 0`.
func TestApplySolveImageOwnershipLegacyExporterNeedsAnExporterEntry(t *testing.T) {
	t.Parallel()
	policy := allowAllPolicy
	policy.ImageOwnership = ImageOwnershipPolicy{sourcesAuthorized: true, Owner: "team-a", LabelKey: "owner"}

	for _, tc := range []struct {
		name      string
		exporters []*control.Exporter
		wantAttrs map[string]string
	}{
		{name: "no exporters", exporters: nil, wantAttrs: nil},
		{
			name:      "first exporter's attrs are mirrored",
			exporters: []*control.Exporter{{Type: "local", Attrs: map[string]string{"dest": "out"}}},
			wantAttrs: map[string]string{"dest": "out"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := &control.SolveRequest{ExporterDeprecated: "local", Exporters: tc.exporters}
			if denial := applySolveImageOwnership(t.Context(), req, policy); denial != nil {
				t.Fatalf("applySolveImageOwnership() denied with %q, want no denial", denial.reasonCode)
			}
			if !maps.Equal(req.ExporterAttrsDeprecated, tc.wantAttrs) {
				t.Fatalf("ExporterAttrsDeprecated = %v, want %v", req.ExporterAttrsDeprecated, tc.wantAttrs)
			}
		})
	}
}
