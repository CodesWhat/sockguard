package config

import (
	"strings"
	"testing"
)

func TestValidateServiceImageTrust(t *testing.T) {
	t.Parallel()

	const needScope = ".service: allow_all_registries, allow_official, or allowed_registries is required"
	valid := func() ServiceRequestBodyConfig {
		return ServiceRequestBodyConfig{
			AllowedRegistries: []string{"ghcr.io"},
			ImageTrust:        ImageTrustConfig{Mode: "enforce", AllowedSigningKeys: []SigningKeyConfig{{PEM: dummyECDSAPEM}}},
		}
	}
	keyless := func(c *ServiceRequestBodyConfig, issuer, pattern string) {
		c.ImageTrust.AllowedSigningKeys = nil
		c.ImageTrust.AllowedKeyless = []KeylessConfig{{Issuer: issuer, SubjectPattern: pattern}}
	}
	tests := []struct {
		name   string
		mutate func(*ServiceRequestBodyConfig)
		// want follows the request_body path, empty when the config must load.
		want string
	}{
		{name: "valid keyed", mutate: func(*ServiceRequestBodyConfig) {}},
		{name: "valid keyless", mutate: func(c *ServiceRequestBodyConfig) { keyless(c, "https://accounts.google.com", ".*@example.com") }},
		{name: "bad mode", mutate: func(c *ServiceRequestBodyConfig) { c.ImageTrust.Mode = "Enforce" }, want: ".service.image_trust.mode"},
		{name: "empty trust list", mutate: func(c *ServiceRequestBodyConfig) { c.ImageTrust.AllowedSigningKeys = nil }, want: ".service.image_trust: at least one"},
		{name: "blank issuer", mutate: func(c *ServiceRequestBodyConfig) { keyless(c, " ", ".*") }, want: ".service.image_trust.allowed_keyless[0].issuer is required"},
		{name: "blank subject pattern", mutate: func(c *ServiceRequestBodyConfig) { keyless(c, "https://accounts.google.com", "") }, want: ".service.image_trust.allowed_keyless[0].subject_pattern is required"},
		{name: "bad subject pattern", mutate: func(c *ServiceRequestBodyConfig) { keyless(c, "https://accounts.google.com", "a)|(b") }, want: ".service.image_trust.allowed_keyless[0].subject_pattern: "},
		{name: "unparseable verify_timeout", mutate: func(c *ServiceRequestBodyConfig) { c.ImageTrust.VerifyTimeout = "soon" }, want: ".service.image_trust.verify_timeout must be a positive duration"},
		{name: "zero verify_timeout", mutate: func(c *ServiceRequestBodyConfig) { c.ImageTrust.VerifyTimeout = "0s" }, want: ".service.image_trust.verify_timeout must be a positive duration"},
		{name: "blank pem", mutate: func(c *ServiceRequestBodyConfig) { c.ImageTrust.AllowedSigningKeys = []SigningKeyConfig{{PEM: " "}} }, want: ".service.image_trust.allowed_signing_keys[0].pem is required"},
		{name: "no registry scope", mutate: func(c *ServiceRequestBodyConfig) { c.AllowedRegistries = nil }, want: needScope},
		{name: "allowed_images is not a scope", mutate: func(c *ServiceRequestBodyConfig) {
			c.AllowedRegistries = nil
			c.AllowedImages = []string{"ghcr.io/org/app:1.0"}
		}, want: needScope},
		{name: "image_trust fields are not a scope", mutate: func(c *ServiceRequestBodyConfig) {
			c.AllowedRegistries = nil
			c.ImageTrust.AllowedRegistries = []string{"ghcr.io"}
		}, want: needScope},
		{name: "allow_official is a scope", mutate: func(c *ServiceRequestBodyConfig) {
			c.AllowedRegistries = nil
			c.AllowOfficial = true
		}},
		{name: "allow_all_registries is a scope", mutate: func(c *ServiceRequestBodyConfig) {
			c.AllowedRegistries = nil
			c.AllowAllRegistries = true
		}},
		// The service policy never reads these, so a bad entry changes nothing.
		{name: "ignored image_trust registries are not checked", mutate: func(c *ServiceRequestBodyConfig) {
			c.ImageTrust.AllowedRegistries = []string{"https://ghcr.io/org"}
		}},
		{name: "mode off skips every check", mutate: func(c *ServiceRequestBodyConfig) {
			*c = ServiceRequestBodyConfig{ImageTrust: ImageTrustConfig{Mode: "off", VerifyTimeout: "soon", AllowedSigningKeys: []SigningKeyConfig{{}}}}
		}},
	}

	for _, scope := range []string{"global", "profile"} {
		for _, tt := range tests {
			t.Run(scope+"/"+tt.name, func(t *testing.T) {
				t.Parallel()
				service := valid()
				tt.mutate(&service)

				cfg := Defaults()
				path := "request_body"
				if scope == "global" {
					cfg.RequestBody.Service = service
				} else {
					path = "clients.profiles[0].request_body"
					cfg.Clients.Profiles = []ClientProfileConfig{{
						Name:        "ci",
						Rules:       []RuleConfig{{Match: MatchConfig{Method: "GET", Path: "/_ping"}, Action: "allow"}},
						RequestBody: RequestBodyConfig{Service: service},
					}}
				}

				err := Validate(&cfg)
				if tt.want == "" {
					if err != nil {
						t.Fatalf("unexpected error: %v", err)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), path+tt.want) {
					t.Fatalf("error = %v, want substring %q", err, path+tt.want)
				}
			})
		}
	}
}
