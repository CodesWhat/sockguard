package cmd

import (
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/policybundle"
)

func TestBuildInitialPolicySnapshotBundleFields(t *testing.T) {
	tests := []struct {
		name       string
		bundle     *policybundle.VerifyResult
		wantSource string
		wantSigner string
		wantDigest string
	}{
		{name: "no bundle leaves bundle fields empty"},
		{
			name:       "verified bundle reports basename, signer and digest",
			bundle:     &policybundle.VerifyResult{Signer: "keyed:abc123", DigestHex: "deadbeef"},
			wantSource: "policy.sigstore.json",
			wantSigner: "keyed:abc123",
			wantDigest: "deadbeef",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.PolicyBundle.SignaturePath = "/etc/sockguard/secret-dir/policy.sigstore.json"

			snap := buildInitialPolicySnapshot(newServeTestDeps(), &cfg, nil, true, tt.bundle)

			if snap.Source != "startup" {
				t.Errorf("Source = %q, want startup", snap.Source)
			}
			if !snap.CompatActive {
				t.Error("CompatActive = false, want true")
			}
			if snap.BundleSource != tt.wantSource || snap.BundleSigner != tt.wantSigner || snap.BundleDigest != tt.wantDigest {
				t.Errorf("bundle fields = (%q, %q, %q), want (%q, %q, %q)",
					snap.BundleSource, snap.BundleSigner, snap.BundleDigest,
					tt.wantSource, tt.wantSigner, tt.wantDigest)
			}
		})
	}
}
