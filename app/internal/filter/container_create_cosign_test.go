package filter

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/codeswhat/sockguard/v3/app/internal/imagefetch"
)

// Cosign 3.1.7 signed empty.Image with a disposable key, an offline signing
// config and -a docker-reference=registry.example.com/demo/app. Replay its
// original OCI manifest and bundle so CI needs neither Cosign nor a live log.
func TestContainerCreateCosignBundle(t *testing.T) {
	read := func(file string) []byte {
		t.Helper()
		b, err := os.ReadFile("testdata/cosign3/" + file)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	const repository = "registry.example.com/demo/app"
	reg := registry.New(registry.WithReferrersSupport(true))
	srv := httptest.NewServer(reg)
	defer srv.Close()
	ref, err := name.NewTag(strings.TrimPrefix(srv.URL, "http://") + "/demo/app:v1")
	if err != nil {
		t.Fatal(err)
	}
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		reg.ServeHTTP(w, r)
		resp := w.Result()
		resp.Request = r
		return resp, nil
	})

	if err := remote.Write(ref, empty.Image); err != nil {
		t.Fatal(err)
	}
	raw := read("manifest.oci")
	var manifest v1.Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	layer := static.NewLayer(read("bundle.sigstore"), manifest.Layers[0].MediaType)
	if err := remote.WriteLayer(ref.Context(), layer); err != nil {
		t.Fatal(err)
	}
	desc := &remote.Descriptor{Descriptor: v1.Descriptor{MediaType: types.OCIManifestSchema1}, Manifest: raw}
	if err := remote.Put(ref.Context().Digest(fmt.Sprintf("sha256:%x", sha256.Sum256(raw))), desc); err != nil {
		t.Fatal(err)
	}
	policy := newContainerCreatePolicy(ContainerCreateOptions{ImageTrust: ImageTrustOptions{
		Mode:               "enforce",
		AllowedRegistries:  []string{"registry.example.com"},
		AllowedSigningKeys: []SigningKeyOptions{{PEM: string(read("cosign.pub"))}},
	}})
	policy.imageFetcher = imagefetch.NewFetcherWith(imagefetch.WithRegistryTransport(transport))
	req := makeInspectRequest(t, `{"Image":"registry.example.com/demo/app:v1"}`)
	reason, err := policy.inspect(nil, req, "/containers/create")
	if err != nil || reason != "" {
		t.Fatalf("create: %q, %v", reason, err)
	}
	var body struct{ Image string }
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if want := repository + "@" + manifest.Subject.Digest.String(); body.Image != want {
		t.Fatalf("forwarded %q, want %q", body.Image, want)
	}
}
