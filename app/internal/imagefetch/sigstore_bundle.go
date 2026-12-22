package imagefetch

import (
	"errors"
	"fmt"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"

	"github.com/codeswhat/sockguard/v3/app/internal/imagetrust"
)

const (
	bundleMediaTypeV03    = "application/vnd.dev.sigstore.bundle.v0.3+json"
	cosignSignPredicate   = "https://sigstore.dev/cosign/sign/v1"
	inTotoStatementV1     = "https://in-toto.io/Statement/v1"
	bundleRepositoryClaim = "docker-reference"
	bundleContentKey      = "dev.sigstore.bundle.content"
	bundlePredicateKey    = "dev.sigstore.bundle.predicateType"
	ociEmptyArtifactType  = "application/vnd.oci.empty.v1+json"
)

func isBundleReferrer(descriptor v1.Descriptor) bool {
	// Some registries report the empty config media type in the referrers
	// index instead of the manifest's artifact type. Use Cosign's annotations
	// to discover those manifests. The signed statement is still required.
	return descriptor.ArtifactType == bundleMediaTypeV03 ||
		(descriptor.ArtifactType == ociEmptyArtifactType &&
			descriptor.Annotations[bundleContentKey] == "dsse-envelope" &&
			descriptor.Annotations[bundlePredicateKey] == cosignSignPredicate)
}

// candidateFromBundle checks the claims inside the DSSE envelope. The OCI
// referrers index and manifest are supplied by the registry and can't stand in
// for the signer if the envelope omits the repository.
func candidateFromBundle(payload []byte, imageDigest v1.Hash, wantRepo name.Repository) (imagetrust.Candidate, error) {
	var signed bundle.Bundle
	if err := signed.UnmarshalJSON(payload); err != nil {
		return imagetrust.Candidate{}, fmt.Errorf("parse Sigstore bundle: %w", err)
	}
	if !signed.MinVersion("v0.3") {
		return imagetrust.Candidate{}, errors.New("cosign image signature requires a Sigstore v0.3 bundle")
	}
	content, err := signed.SignatureContent()
	if err != nil {
		return imagetrust.Candidate{}, fmt.Errorf("read Sigstore signature: %w", err)
	}
	envelope := content.EnvelopeContent()
	if envelope == nil {
		return imagetrust.Candidate{}, errors.New("cosign image signature bundle lacks a DSSE envelope")
	}
	statement, err := envelope.Statement()
	if err != nil {
		return imagetrust.Candidate{}, fmt.Errorf("read cosign image signature statement: %w", err)
	}
	if statement.GetType() != inTotoStatementV1 || statement.GetPredicateType() != cosignSignPredicate {
		return imagetrust.Candidate{}, errors.New("bundle does not carry a cosign image signature statement")
	}
	subjects := statement.GetSubject()
	if len(subjects) != 1 || imageDigest.Algorithm != "sha256" ||
		!strings.EqualFold(subjects[0].GetDigest()["sha256"], imageDigest.Hex) {
		return imagetrust.Candidate{}, errors.New("cosign image signature statement subject does not match the image digest")
	}
	subject := subjects[0]
	subjectName := subject.GetName()
	repository, annotated := subject.GetAnnotations().GetFields()[bundleRepositoryClaim]
	if (subjectName == "" && !annotated) ||
		(subjectName != "" && !payloadRepositoryMatches(subjectName, wantRepo)) ||
		(annotated && !payloadRepositoryMatches(repository.GetStringValue(), wantRepo)) {
		return imagetrust.Candidate{}, errors.New("cosign image signature statement lacks a matching signed repository claim")
	}

	// Sigstore verifies a DSSE signature against the artifact digest in the
	// signed statement. For this statement the artifact is the image manifest.
	return imagetrust.Candidate{
		DigestHex:   imageDigest.Hex,
		Entity:      &signed,
		ImageDigest: imageDigest.String(),
	}, nil
}
