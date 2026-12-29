package config

import (
	"strings"
	"testing"
)

// Validation has to agree with sigverify.CompileKeyless, which both image trust
// and the policy bundle use at runtime: it trims the pattern and anchors it.
func TestValidateKeylessSubjectPattern(t *testing.T) {
	t.Parallel()

	surfaces := []struct {
		name  string
		path  string
		apply func(*Config, KeylessConfig)
	}{
		{"container_create", "request_body.container_create.image_trust", func(c *Config, kl KeylessConfig) {
			c.RequestBody.ContainerCreate.ImageTrust = ImageTrustConfig{Mode: "enforce", AllowedRegistries: []string{"ghcr.io"}, AllowedKeyless: []KeylessConfig{kl}}
		}},
		{"libpod_container_create", "request_body.libpod_container_create.image_trust", func(c *Config, kl KeylessConfig) {
			c.RequestBody.LibpodContainerCreate.ImageTrust = ImageTrustConfig{Mode: "enforce", AllowedRegistries: []string{"ghcr.io"}, AllowedKeyless: []KeylessConfig{kl}}
		}},
		{"service", "request_body.service.image_trust", func(c *Config, kl KeylessConfig) {
			c.RequestBody.Service.ImageTrust = ImageTrustConfig{Mode: "enforce", AllowedKeyless: []KeylessConfig{kl}}
		}},
		{"policy_bundle", "policy_bundle", func(c *Config, kl KeylessConfig) {
			c.PolicyBundle.Enabled = true
			c.PolicyBundle.SignaturePath = "/etc/sockguard/sockguard.yaml.bundle"
			c.PolicyBundle.AllowedKeyless = []PolicyBundleKeyless{PolicyBundleKeyless(kl)}
		}},
	}
	patterns := []struct {
		name    string
		pattern string
		bad     bool
	}{
		{name: "unterminated quote", pattern: `\Qci@acme.com`, bad: true},
		{name: "escaped trailing space", pattern: `ci@acme\ `, bad: true},
		{name: "literal", pattern: "ci@acme.com"},
		{name: "anchored", pattern: `^ci@acme\.com$`},
		{name: "trailing anchor", pattern: ".*@example.com$"},
		{name: "alternation", pattern: "a@acme.com|b@acme.com"},
		{name: "terminated quote", pattern: `\Qci@acme.com\E`},
		{name: "surrounding whitespace", pattern: "  https://github.com/acme/app/.*  "},
	}

	for _, surface := range surfaces {
		for _, tt := range patterns {
			t.Run(surface.name+"/"+tt.name, func(t *testing.T) {
				t.Parallel()
				cfg := Defaults()
				surface.apply(&cfg, KeylessConfig{Issuer: "https://accounts.google.com", SubjectPattern: tt.pattern})

				err := Validate(&cfg)
				if !tt.bad {
					if err != nil {
						t.Fatalf("unexpected error: %v", err)
					}
					return
				}
				want := surface.path + ".allowed_keyless[0].subject_pattern: "
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("error = %v, want substring %q", err, want)
				}
			})
		}
	}
}
