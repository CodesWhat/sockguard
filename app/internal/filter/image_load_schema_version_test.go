package filter

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// wideSchemaVersionArchive is an archive with both halves: a manifest.json
// naming dockerName over dockerConfig, and an OCI layout naming ociName over
// ociConfig whose index carries a schemaVersion past the 32-bit range. A 64-bit
// daemon decodes that index.
func wideSchemaVersionArchive(t *testing.T, dockerName, dockerConfig, ociName, ociConfig string) []byte {
	t.Helper()
	configDigest, configPath := ownerLabelDigest(ociConfig)
	manifest := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},"layers":[]}`, configDigest, len(ociConfig))
	manifestDigest, manifestPath := ownerLabelDigest(manifest)
	index := fmt.Sprintf(`{"schemaVersion":4294967298,"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":%q,"size":%d,"annotations":{"io.containerd.image.name":%q}}]}`, manifestDigest, len(manifest), ociName)
	return ownerLabelTar(t,
		ownerLabelTarEntry{"oci-layout", `{"imageLayoutVersion":"1.0.0"}`},
		ownerLabelTarEntry{"index.json", index},
		ownerLabelTarEntry{manifestPath, manifest},
		ownerLabelTarEntry{configPath, ociConfig},
		ownerLabelTarEntry{"docker.json", dockerConfig},
		ownerLabelTarEntry{"manifest.json", fmt.Sprintf(`[{"Config":"docker.json","RepoTags":[%q],"Layers":[]}]`, dockerName)},
	)
}

func TestImageLoadChecksOCIHalfWithWideSchemaVersion(t *testing.T) {
	body := wideSchemaVersionArchive(t,
		"ghcr.io/acme/app:v1", ownerLabelConfig(map[string]string{ownerLabelTestKey: "mine"}),
		"registry.example.com/acme/app:v1", ownerLabelConfig(map[string]string{ownerLabelTestKey: "victim"}))

	for _, path := range []string{"/images/load", "/v5.0.0/libpod/images/load"} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
			reason, err := newImageLoadPolicy(ImageLoadOptions{AllowedRegistries: []string{"ghcr.io"}}).inspect(nil, req, NormalizePath(path))
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if want := `image load denied: registry "registry.example.com" is not allowlisted`; reason != want {
				t.Errorf("reason = %q, want %q", reason, want)
			}

			meta := &logging.RequestMeta{}
			req = httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
			req = req.WithContext(logging.WithMeta(req.Context(), meta))
			policy := newImageLoadPolicy(ImageLoadOptions{AllowAllRegistries: true, OwnerLabelKey: ownerLabelTestKey})
			if reason, err := policy.inspect(nil, req, NormalizePath(path)); err != nil || reason != "" {
				t.Fatalf("inspect() = %q, %v", reason, err)
			}
			if meta.ImageLoad == nil {
				t.Fatal("no record")
			}
			labels := slices.Sorted(slices.Values(meta.ImageLoad.OwnerLabels))
			if want := []string{"mine", "victim"}; !slices.Equal(labels, want) || meta.ImageLoad.ConfigsUnreadable {
				t.Fatalf("record = %+v, want labels %v", meta.ImageLoad, want)
			}
		})
	}
}
