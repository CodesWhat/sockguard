package config

import (
	"strings"
	"testing"
)

// imageRefOfLength returns a fully qualified, strictly valid reference that is
// exactly n bytes long, padding the registry host.
func imageRefOfLength(t *testing.T, n int) string {
	t.Helper()
	const suffix = ".io/app:1"
	if n <= len(suffix) {
		t.Fatalf("length %d is too short for a reference", n)
	}
	return strings.Repeat("a", n-len(suffix)) + suffix
}

func TestValidateCreateImageAllowlistLengthBoundary(t *testing.T) {
	t.Parallel()

	atLimit := imageRefOfLength(t, maxMutationImageFieldBytes)
	overLimit := imageRefOfLength(t, maxMutationImageFieldBytes+1)
	if len(atLimit) != maxMutationImageFieldBytes || len(overLimit) != maxMutationImageFieldBytes+1 {
		t.Fatalf("fixture lengths = %d and %d", len(atLimit), len(overLimit))
	}

	tests := []struct {
		name    string
		entry   string
		wantErr bool
	}{
		{"valid reference", "docker.io/library/alpine:3.22", false},
		{"exactly the byte limit", atLimit, false},
		{"one byte over the limit", overLimit, true},
		{"empty", "", true},
		{"single space", " ", true},
		{"leading space", " docker.io/library/alpine:3.22", true},
		{"trailing space", "docker.io/library/alpine:3.22 ", true},
		{"leading tab", "\tdocker.io/library/alpine:3.22", true},
		{"trailing newline", "docker.io/library/alpine:3.22\n", true},
		{"embedded NUL", "docker.io/library/alp\x00ine:3.22", true},
		{"embedded control byte", "docker.io/library/alp\x1fine:3.22", true},
		{"short name without a registry", "alpine:3.22", true},
		{"missing tag", "docker.io/library/alpine", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			errs := validateCreateImageAllowlist("field", []string{tt.entry})
			if (len(errs) != 0) != tt.wantErr {
				t.Fatalf("validateCreateImageAllowlist(%.40q) = %v, wantErr %v", tt.entry, errs, tt.wantErr)
			}
		})
	}

	t.Run("each bad entry is reported at its own index", func(t *testing.T) {
		t.Parallel()
		errs := validateCreateImageAllowlist("field", []string{"docker.io/library/alpine:3.22", "", atLimit, " x"})
		if len(errs) != 2 || !strings.HasPrefix(errs[0], "field[1] ") || !strings.HasPrefix(errs[1], "field[3] ") {
			t.Fatalf("errs = %v, want entries 1 and 3 refused", errs)
		}
	})
}

// TestLoadBytesReadersExplicitFlagsFollowTheDocument pins the "was anything
// explicitly set" flags against bodies that carry nothing, carry something,
// or don't parse, so a flag can't be left true by an input that set no key.
func TestLoadBytesReadersExplicitFlagsFollowTheDocument(t *testing.T) {
	t.Parallel()

	const explicitListen = "listen:\n  socket: /tmp/sockguard.sock\n"
	const explicitEndpoint = "request_body:\n  network:\n    endpoint_config:\n      allow_aliases: true\n"

	tests := []struct {
		name         string
		data         []byte
		wantListen   bool
		wantEndpoint bool
	}{
		{name: "nil", data: nil},
		{name: "empty", data: []byte{}},
		{name: "whitespace only", data: []byte(" \n\n")},
		{name: "comment only", data: []byte("# nothing set\n")},
		{name: "empty mapping", data: []byte("{}\n")},
		{name: "unrelated key", data: []byte("log:\n  level: debug\n")},
		{name: "explicit legacy listen", data: []byte(explicitListen), wantListen: true},
		{name: "explicit endpoint config", data: []byte(explicitEndpoint), wantEndpoint: true},
		{name: "unparseable", data: []byte("listen: [unterminated\n")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := explicitLegacyListenBytes(tt.data); got != tt.wantListen {
				t.Fatalf("explicitLegacyListenBytes() = %v, want %v", got, tt.wantListen)
			}
			endpoint, err := explicitEndpointConfigBytes(tt.data)
			if tt.name == "unparseable" {
				// An unreadable document is an error, never the zero provenance:
				// that would read as "nothing written" and flip allow_aliases.
				if err == nil {
					t.Fatal("explicitEndpointConfigBytes() error = nil for an unparseable document")
				}
			} else if err != nil {
				t.Fatalf("explicitEndpointConfigBytes() error = %v", err)
			}
			if endpoint.network != tt.wantEndpoint || endpoint.libpodNetwork {
				t.Fatalf("explicitEndpointConfigBytes() = %+v, want network=%v and libpodNetwork=false", endpoint, tt.wantEndpoint)
			}
			if len(endpoint.profiles) != 0 {
				t.Fatalf("explicitEndpointConfigBytes() profiles = %v, want none", endpoint.profiles)
			}

			cfg, err := LoadBytes(tt.data)
			if tt.name == "unparseable" {
				if err == nil {
					t.Fatal("LoadBytes() error = nil for an unparseable document")
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadBytes() error = %v", err)
			}
			if cfg.explicitLegacyListen != tt.wantListen {
				t.Fatalf("LoadBytes() explicitLegacyListen = %v, want %v", cfg.explicitLegacyListen, tt.wantListen)
			}
			if cfg.explicitNetworkEndpointConfig != tt.wantEndpoint || cfg.explicitLibpodNetworkEndpointConfig {
				t.Fatalf("LoadBytes() explicit endpoint flags = %v, %v; want %v, false",
					cfg.explicitNetworkEndpointConfig, cfg.explicitLibpodNetworkEndpointConfig, tt.wantEndpoint)
			}
		})
	}
}
