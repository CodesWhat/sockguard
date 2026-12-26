package cmd

import (
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

func TestEndStreamsWithCredentialReachesClientACL(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		cfg := config.Defaults()
		cfg.Clients.EndStreamsWithCredential = enabled
		if got := clientHeaderCredentialOptions(&cfg).EndStreams; got != enabled {
			t.Fatalf("EndStreams = %v, want %v", got, enabled)
		}
	}
}

func TestEndStreamsWithCredentialLoadsFromTheEnvironment(t *testing.T) {
	t.Setenv("SOCKGUARD_CLIENTS_END_STREAMS_WITH_CREDENTIAL", "true")
	cfg, err := config.Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Clients.EndStreamsWithCredential {
		t.Fatal("the environment variable did not set the option")
	}
}
