package cmd

import (
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

func TestEndStreamsOnCredentialExpiryReachesClientACL(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		cfg := config.Defaults()
		cfg.Clients.EndStreamsOnCredentialExpiry = enabled
		if got := clientHeaderCredentialOptions(&cfg).EndStreamsOnExpiry; got != enabled {
			t.Fatalf("EndStreamsOnExpiry = %v, want %v", got, enabled)
		}
	}
}

func TestEndStreamsOnCredentialExpiryLoadsFromTheEnvironment(t *testing.T) {
	t.Setenv("SOCKGUARD_CLIENTS_END_STREAMS_ON_CREDENTIAL_EXPIRY", "true")
	cfg, err := config.Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Clients.EndStreamsOnCredentialExpiry {
		t.Fatal("the environment variable did not set the option")
	}
}
