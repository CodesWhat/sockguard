package imagefetch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	sigsig "github.com/sigstore/sigstore/pkg/signature"
	"github.com/sigstore/sigstore/pkg/signature/dsse"

	"github.com/codeswhat/sockguard/v3/app/internal/imagetrust"
)

func signBundleStatement(t *testing.T, signer sigsig.Signer, predicate string, subjects ...map[string]any) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"predicateType": predicate,
		"predicate":     map[string]any{},
		"subject":       subjects,
	})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := dsse.WrapSigner(signer, bundle.IntotoMediaType).SignMessage(bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(map[string]any{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{
			"publicKey": map[string]string{"hint": "test-key"},
		},
		"dsseEnvelope": json.RawMessage(envelope),
	})
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestFetchCandidatesSigstoreBundleVerifiesWithConfiguredKey(t *testing.T) {
	ctx := context.Background()
	ref, desc := pushSubjectImage(t, testRegistry(t), "bundle-signature")
	signer, pubPEM := signingKeyPair(t)
	payload := signBundleStatement(t, signer, "https://sigstore.dev/cosign/sign/v1", map[string]any{
		"digest":      map[string]string{"sha256": desc.Digest.Hex},
		"annotations": map[string]string{"docker-reference": ref.Context().Name()},
	})
	img, err := mutate.AppendLayers(mutate.MediaType(empty.Image, types.OCIManifestSchema1),
		static.NewLayer(payload, types.MediaType("application/vnd.dev.sigstore.bundle.v0.3+json")))
	if err != nil {
		t.Fatal(err)
	}
	pushReferrerImage(t, ref, *desc, "application/vnd.dev.sigstore.bundle.v0.3+json", img)
	annotated := mutate.Annotations(img, map[string]string{
		"dev.sigstore.bundle.content":       "dsse-envelope",
		"dev.sigstore.bundle.predicateType": "https://sigstore.dev/cosign/sign/v1",
	}).(v1.Image)
	pushReferrerImage(t, ref, *desc, "application/vnd.oci.empty.v1+json", annotated)

	candidates, err := NewFetcher().FetchCandidates(ctx, nil, ref.Name())
	if err != nil || len(candidates) != 2 {
		t.Fatalf("FetchCandidates() = %d candidates, %v, want two candidates", len(candidates), err)
	}
	verifier, cfg := keyedVerifier(t, pubPEM)
	for _, candidate := range candidates {
		outcome := imagetrust.VerifyCandidatesWithMode(ctx, verifier, cfg, nil, ref.Name(), []imagetrust.Candidate{candidate}, nil)
		if !outcome.Allowed || outcome.VerifiedDigest != desc.Digest.String() {
			t.Fatalf("verification outcome = %+v, want allow pinned to %s", outcome, desc.Digest)
		}
	}
}

func TestSigstoreBundleRequiresSignedDigestAndRepository(t *testing.T) {
	repo, err := name.NewRepository("example.com/owned/image")
	if err != nil {
		t.Fatal(err)
	}
	digest := v1.Hash{Algorithm: "sha256", Hex: strings.Repeat("a", 64)}
	signer, _ := signingKeyPair(t)
	const otherRepo = "example.com/different/image"
	const signPredicate = "https://sigstore.dev/cosign/sign/v1"
	tests := []struct {
		name      string
		predicate string
		subjects  []map[string]any
		wantErr   string
	}{
		{
			name:      "signed subject name",
			predicate: signPredicate,
			subjects:  []map[string]any{{"name": repo.Name(), "digest": map[string]string{"sha256": digest.Hex}}},
		},
		{
			name:      "missing repository",
			predicate: signPredicate,
			subjects:  []map[string]any{{"digest": map[string]string{"sha256": digest.Hex}}},
			wantErr:   "matching signed repository claim",
		},
		{
			name:      "mismatched signed annotation",
			predicate: signPredicate,
			subjects: []map[string]any{{
				"name": repo.Name(), "digest": map[string]string{"sha256": digest.Hex},
				"annotations": map[string]string{"docker-reference": otherRepo},
			}},
			wantErr: "matching signed repository claim",
		},
		{
			name:      "mismatched signed name",
			predicate: signPredicate,
			subjects: []map[string]any{{
				"name": otherRepo, "digest": map[string]string{"sha256": digest.Hex},
				"annotations": map[string]string{"docker-reference": repo.Name()},
			}},
			wantErr: "matching signed repository claim",
		},
		{
			name:      "mismatched signed digest",
			predicate: signPredicate,
			subjects:  []map[string]any{{"name": repo.Name(), "digest": map[string]string{"sha256": strings.Repeat("b", 64)}}},
			wantErr:   "does not match the image digest",
		},
		{
			name:      "different predicate",
			predicate: "https://example.com/attestation",
			subjects:  []map[string]any{{"name": repo.Name(), "digest": map[string]string{"sha256": digest.Hex}}},
			wantErr:   "does not carry a cosign image signature statement",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			payload := signBundleStatement(t, signer, test.predicate, test.subjects...)
			candidate, err := candidateFromBundle(payload, digest, repo)
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) || candidate.Entity != nil {
					t.Fatalf("candidateFromBundle() = %+v, %v, want error containing %q", candidate, err, test.wantErr)
				}
				return
			}
			if err != nil || candidate.DigestHex != digest.Hex || candidate.ImageDigest != digest.String() {
				t.Fatalf("candidateFromBundle() = %+v, %v, want image digest %s", candidate, err, digest)
			}
		})
	}
}

func TestSigstoreBundleLayerSharesPayloadLimit(t *testing.T) {
	repo, err := name.NewRepository("example.com/owned/image")
	if err != nil {
		t.Fatal(err)
	}
	digest := v1.Hash{Algorithm: "sha256", Hex: strings.Repeat("a", 64)}
	img, err := mutate.AppendLayers(empty.Image,
		static.NewLayer(make([]byte, maxPayloadBytes+1), types.MediaType(bundleMediaTypeV03)))
	if err != nil {
		t.Fatal(err)
	}
	img = mutate.Subject(img, v1.Descriptor{Digest: digest}).(v1.Image)
	candidates, err := candidatesFromSigImage(img, digest, repo)
	if !errors.Is(err, errRegistryInputLimit) || len(candidates) != 0 {
		t.Fatalf("candidatesFromSigImage() = %d candidates, %v, want input limit error", len(candidates), err)
	}
}

func TestSigstoreBundleLayerRequiresSubjectAndReadableBundle(t *testing.T) {
	repo, err := name.NewRepository("example.com/owned/image")
	if err != nil {
		t.Fatal(err)
	}
	digest := v1.Hash{Algorithm: "sha256", Hex: strings.Repeat("a", 64)}
	img, err := mutate.AppendLayers(empty.Image, static.NewLayer([]byte("invalid"), types.MediaType(bundleMediaTypeV03)))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		image v1.Image
		want  string
	}{
		{"no manifest subject", img, "manifest subject"},
		{"invalid bundle", mutate.Subject(img, v1.Descriptor{Digest: digest}).(v1.Image), "parse Sigstore bundle"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidates, err := candidatesFromSigImage(tc.image, digest, repo)
			if err == nil || !strings.Contains(err.Error(), tc.want) || len(candidates) != 0 {
				t.Fatalf("got %d candidates and error %v, want none and %q", len(candidates), err, tc.want)
			}
		})
	}
}
