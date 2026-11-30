package sigverify

import (
	"context"
	"crypto/sha256"
	"regexp"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/testing/ca"
)

// VerifyKeylessIdentity needs both an exact issuer and a subject pattern.
// Supplying only one, or neither, is refused up front, and a full identity
// that does not match the signed certificate is refused too.
func TestVerifyKeylessIdentityRequiredMatrix(t *testing.T) {
	t.Parallel()
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatalf("NewVirtualSigstore: %v", err)
	}
	const (
		issuer  = "https://github.com/login/oauth"
		subject = "ops@example.com"
	)
	artifact := []byte("manifest contents for identity matrix test")
	digest := sha256.Sum256(artifact)
	entity, err := vs.Sign(subject, issuer, artifact)
	if err != nil {
		t.Fatalf("vs.Sign: %v", err)
	}
	matching := regexp.MustCompile(`^ops@example\.com$`)

	for _, tc := range []struct {
		name    string
		issuer  string
		pattern *regexp.Regexp
		wantSAN string
		wantErr string
	}{
		{name: "issuer only", issuer: issuer, wantErr: "requires both an exact issuer and a compiled subject pattern"},
		{name: "pattern only", pattern: matching, wantErr: "requires both an exact issuer and a compiled subject pattern"},
		{name: "neither", wantErr: "requires both an exact issuer and a compiled subject pattern"},
		{name: "wrong issuer with matching pattern", issuer: "https://accounts.google.com", pattern: matching, wantErr: "expected issuer value"},
		{name: "right issuer with non-matching pattern", issuer: issuer, pattern: regexp.MustCompile(`^someone-else@example\.com$`), wantErr: "expected SAN value to match regex"},
		{name: "matching identity", issuer: issuer, pattern: matching, wantSAN: subject},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			san, err := VerifyKeylessIdentity(context.Background(), entity, digest[:], vs, tc.issuer, tc.pattern, false)
			if tc.wantErr == "" {
				if err != nil || san != tc.wantSAN {
					t.Fatalf("san=%q err=%v, want %q and no error", san, err, tc.wantSAN)
				}
				return
			}
			if err == nil || san != "" {
				t.Fatalf("san=%q err=%v, want empty SAN and an error", san, err)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err=%v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}
