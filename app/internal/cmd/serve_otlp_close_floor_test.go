package cmd

import (
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

func TestCloseOTLPGraceBounds(t *testing.T) {
	var nilRuntime *serveRuntime
	nilRuntime.closeOTLP(time.Second) // nil receiver: no-op, must not panic

	tests := []struct {
		name  string
		grace time.Duration
	}{
		{"positive grace flushes within the bound", 2 * time.Second},
		{"zero grace gives the exporter no time", 0},
		{"negative grace is clamped to zero", -time.Second},
		{"grace above the 5s cap is capped", time.Minute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			collector, _ := newOTLPTestCollector(t)
			cfg := config.Defaults()
			cfg.Upstream.Socket = shortSocketPath(t, "otlp-close")
			cfg.Log.AccessLog = false
			cfg.OTLP.Enabled = true
			cfg.OTLP.Endpoint = collector.URL + "/v1/traces"
			cfg.OTLP.FlushInterval = "10ms"

			runtime, err := newServeRuntime(&cfg, newDiscardLogger(), newServeTestDeps())
			if err != nil {
				t.Fatalf("newServeRuntime: %v", err)
			}
			if runtime.otlp == nil {
				t.Fatal("otlp.enabled did not create an exporter")
			}

			done := make(chan struct{})
			go func() {
				defer close(done)
				runtime.closeOTLP(tt.grace)
			}()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("closeOTLP did not return within its bound")
			}
		})
	}
}
