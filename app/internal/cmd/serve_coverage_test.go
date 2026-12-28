package cmd

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

func TestEffectiveShutdownGracePeriod(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		grace string
		want  time.Duration
	}{
		{"45s", 45 * time.Second},
		{"0s", 0},
		{"not-a-duration", 30 * time.Second},
		{"", 30 * time.Second},
	} {
		cfg := config.Defaults()
		cfg.Server.ShutdownGrace = tc.grace
		if got := effectiveShutdownGracePeriod(&cfg); got != tc.want {
			t.Errorf("grace %q = %v, want %v", tc.grace, got, tc.want)
		}
	}
}

func TestWarnUnknownConfigKeysIgnoresUnusableInput(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	warnUnknownConfigKeys(nil, "c.yaml", []byte("bogus: 1\n"))
	warnUnknownConfigKeys(logger, "c.yaml", nil)
	if buf.Len() != 0 {
		t.Fatalf("logged %q, want silence for a nil logger and an empty body", buf.String())
	}

	// A check that didn't run mustn't read as a clean one.
	warnUnknownConfigKeys(logger, "c.yaml", []byte("log: [unterminated\n"))
	if !strings.Contains(buf.String(), "could not check for unrecognized configuration keys") {
		t.Fatalf("logged %q, want a warning for an unparsable body", buf.String())
	}

	warnUnknownConfigKeys(logger, "c.yaml", []byte("definitely_not_a_key: 1\n"))
	if !strings.Contains(buf.String(), "definitely_not_a_key") {
		t.Fatalf("logged %q, want the unknown key named", buf.String())
	}
}

func TestWarnIfMainListenerPlaintextNilInputs(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	warnIfMainListenerPlaintext(nil, logger)
	cfg := config.Defaults()
	cfg.Listen = config.ListenConfig{Address: "0.0.0.0:2375"}
	warnIfMainListenerPlaintext(&cfg, nil)
	if buf.Len() != 0 {
		t.Fatalf("logged %q, want nothing for nil inputs", buf.String())
	}

	warnIfMainListenerPlaintext(&cfg, logger)
	if !strings.Contains(buf.String(), "non-loopback plaintext TCP") {
		t.Fatalf("logged %q, want the plaintext warning", buf.String())
	}
}

func TestNewOTLPExporterRejectsBadDurations(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, timeout, flush, want string
	}{
		{"timeout", "soon", "1s", "invalid otlp.timeout"},
		{"flush interval", "1s", "later", "invalid otlp.flush_interval"},
	} {
		exp, err := newOTLPExporter(config.OTLPConfig{Endpoint: "http://127.0.0.1:1/v1/traces", Timeout: tc.timeout, FlushInterval: tc.flush})
		if err == nil || err.Error() != tc.want || exp != nil {
			t.Errorf("%s: exporter = %v err = %v, want %q", tc.name, exp, err, tc.want)
		}
	}
}

func TestCloseOTLPStopsExporter(t *testing.T) {
	t.Parallel()
	var nilRuntime *serveRuntime
	nilRuntime.closeOTLP(time.Second) // nil receiver: no-op

	cfg := config.Defaults()
	cfg.OTLP.Endpoint = "http://127.0.0.1:1/v1/traces"
	exporter, err := newOTLPExporter(cfg.OTLP)
	if err != nil {
		t.Fatalf("newOTLPExporter: %v", err)
	}
	done := make(chan struct{})
	go func() {
		(&serveRuntime{otlp: exporter}).closeOTLP(-time.Second) // negative grace clamps to zero
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("closeOTLP did not return within its bounded grace")
	}
}
