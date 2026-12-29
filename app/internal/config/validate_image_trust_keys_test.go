package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

func testPublicKeyPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestValidateImageTrustSigningKeys(t *testing.T) {
	t.Parallel()

	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	validKey := testPublicKeyPEM(der)
	// SubjectPublicKeyInfo for the Ed25519 identity point, which has order 1.
	smallOrder := append([]byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x01}, make([]byte, 31)...)
	smallOrderKey := testPublicKeyPEM(smallOrder)
	const malformedKey = "-----BEGIN PUBLIC KEY-----\nbm90LWEta2V5\n-----END PUBLIC KEY-----\n"

	surfaces := []struct {
		name string
		set  func(*RequestBodyConfig, ImageTrustConfig)
	}{
		{"container_create", func(b *RequestBodyConfig, trust ImageTrustConfig) { b.ContainerCreate.ImageTrust = trust }},
		{"libpod_container_create", func(b *RequestBodyConfig, trust ImageTrustConfig) { b.LibpodContainerCreate.ImageTrust = trust }},
		{"service", func(b *RequestBodyConfig, trust ImageTrustConfig) { b.Service.ImageTrust = trust }},
	}
	scopes := []struct {
		name string
		path string
		body func(*Config) *RequestBodyConfig
	}{
		{"global", "request_body", func(c *Config) *RequestBodyConfig { return &c.RequestBody }},
		{"profile", "clients.profiles[ci].request_body", func(c *Config) *RequestBodyConfig {
			c.Clients.Profiles = []ClientProfileConfig{{
				Name:  "ci",
				Rules: []RuleConfig{{Match: MatchConfig{Method: "GET", Path: "/_ping"}, Action: "allow"}},
			}}
			return &c.Clients.Profiles[0].RequestBody
		}},
	}
	tests := []struct {
		name string
		mode string
		keys []string
		// wantSuffix is what follows "allowed_signing_keys" in the error, empty
		// when the config must load.
		wantSuffix string
	}{
		{name: "valid key", mode: "enforce", keys: []string{validKey}},
		{name: "malformed PEM", mode: "enforce", keys: []string{malformedKey}, wantSuffix: "[0]: pem: "},
		{name: "not PEM at all", mode: "warn", keys: []string{"hunter2"}, wantSuffix: "[0]: pem: "},
		{name: "small-order Ed25519 key", mode: "enforce", keys: []string{smallOrderKey}, wantSuffix: "[0]: pem: invalid ED25519 public key: small-order point"},
		{name: "second key is bad", mode: "warn", keys: []string{validKey, malformedKey}, wantSuffix: "[1]: pem: "},
		{name: "blank key", mode: "enforce", keys: []string{" "}, wantSuffix: "[0].pem is required"},
		{name: "mode off with a bad key", mode: "off", keys: []string{malformedKey}},
		{name: "empty mode with a bad key", mode: "", keys: []string{smallOrderKey}},
	}

	for _, scope := range scopes {
		for _, surface := range surfaces {
			for _, tt := range tests {
				t.Run(scope.name+"/"+surface.name+"/"+tt.name, func(t *testing.T) {
					t.Parallel()
					cfg := Defaults()
					trust := ImageTrustConfig{Mode: tt.mode, AllowedRegistries: []string{"ghcr.io"}}
					for _, key := range tt.keys {
						trust.AllowedSigningKeys = append(trust.AllowedSigningKeys, SigningKeyConfig{PEM: key})
					}
					body := scope.body(&cfg)
					surface.set(body, trust)
					// Service image trust takes its registry scope from here.
					body.Service.AllowedRegistries = []string{"ghcr.io"}

					for mode, validate := range map[string]func(*Config) error{"full": Validate, "structural": ValidateStructural} {
						err := validate(&cfg)
						if tt.wantSuffix == "" {
							if err != nil {
								t.Fatalf("%s: unexpected error: %v", mode, err)
							}
							continue
						}
						if err == nil {
							t.Fatalf("%s: expected an error", mode)
						}
						got := err.Error()
						// A profile's blank pem keeps the index path of the
						// existing required-field check.
						path := scope.path
						if tt.name == "blank key" && scope.name == "profile" {
							path = "clients.profiles[0].request_body"
						}
						want := path + "." + surface.name + ".image_trust.allowed_signing_keys" + tt.wantSuffix
						if !strings.Contains(got, want) {
							t.Fatalf("%s: error = %q, want substring %q", mode, got, want)
						}
						for _, key := range tt.keys {
							lines := strings.Split(strings.TrimSpace(key), "\n")
							if len(lines) > 1 && strings.Contains(got, lines[1]) {
								t.Fatalf("%s: error carries key material: %q", mode, got)
							}
						}
					}
				})
			}
		}
	}
}
