package cmd

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/health"
	"github.com/codeswhat/sockguard/v3/app/internal/upstream"
	"github.com/spf13/cobra"
)

// TestEffectiveUpstreamRequestTimeoutSmallestPositive pins that the smallest
// positive duration is kept while zero stays disabled.
func TestEffectiveUpstreamRequestTimeoutSmallestPositive(t *testing.T) {
	t.Parallel()
	tests := []struct {
		timeout string
		want    time.Duration
	}{
		{"0s", 0},
		{"0", 0},
		{"1ns", time.Nanosecond},
		{"1s", time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.timeout, func(t *testing.T) {
			t.Parallel()
			cfg := &config.Config{}
			cfg.Upstream.RequestTimeout = tt.timeout
			if got := effectiveUpstreamRequestTimeout(cfg); got != tt.want {
				t.Fatalf("effectiveUpstreamRequestTimeout(%q) = %v, want %v", tt.timeout, got, tt.want)
			}
			wantLog := "off"
			if tt.want > 0 {
				wantLog = tt.timeout
			}
			if got := upstreamRequestTimeoutLogValue(cfg); got != wantLog {
				t.Fatalf("upstreamRequestTimeoutLogValue(%q) = %q, want %q", tt.timeout, got, wantLog)
			}
		})
	}
}

// TestStartWatchdogPositiveIntervalStarts pins that a positive interval does
// start the probe loop while a zero interval leaves the monitor untouched.
func TestStartWatchdogPositiveIntervalStarts(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name     string
		interval string
		wantRun  bool
	}{
		{"zero is disabled", "0s", false},
		{"positive runs", "1h", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			monitor := health.NewMonitor("/nonexistent/sockguard-watchdog-mutation.sock", time.Now(), newDiscardLogger())
			rt := &serveRuntime{health: monitor}
			cfg := &config.Config{}
			cfg.Health.Watchdog.Enabled = true
			cfg.Health.Watchdog.Interval = tt.interval

			stop := rt.startWatchdog(context.Background(), cfg)
			defer stop()

			deadline := time.Now().Add(2 * time.Second)
			if tt.wantRun {
				for time.Now().Before(deadline) {
					if _, ok := monitor.State(); ok {
						return
					}
					time.Sleep(5 * time.Millisecond)
				}
				t.Fatal("watchdog never recorded a state for a positive interval")
			}
			time.Sleep(50 * time.Millisecond)
			if _, ok := monitor.State(); ok {
				t.Fatal("watchdog ran for a zero interval")
			}
		})
	}
}

// TestStartReadinessZeroIntervalIsDisabled pins that a zero readiness interval
// never starts the loop, and that the smallest hour-scale interval does.
func TestStartReadinessZeroIntervalIsDisabled(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name     string
		interval string
		wantRun  bool
	}{
		{"zero is disabled", "0s", false},
		{"positive runs", "1h", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			monitor := health.NewMonitor("/nonexistent/sockguard-readiness-mutation.sock", time.Now(), newDiscardLogger())
			rt := &serveRuntime{readiness: monitor}
			cfg := &config.Config{}
			cfg.Health.Readiness.Enabled = true
			cfg.Health.Readiness.Interval = tt.interval

			stop := rt.startReadiness(context.Background(), cfg)
			defer stop()

			deadline := time.Now().Add(2 * time.Second)
			if tt.wantRun {
				for time.Now().Before(deadline) {
					if _, ok := monitor.State(); ok {
						return
					}
					time.Sleep(5 * time.Millisecond)
				}
				t.Fatal("readiness never recorded a state for a positive interval")
			}
			time.Sleep(50 * time.Millisecond)
			if _, ok := monitor.State(); ok {
				t.Fatal("readiness ran for a zero interval")
			}
		})
	}
}

// TestWriteVerifyTextNameExactlyColumnWidth pins that a name equal to the
// widest name gets no padding and its neighbors line up to it.
func TestWriteVerifyTextNameExactlyColumnWidth(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	writeVerifyText(&out, verifyReport{
		Config:  "c",
		Version: "v",
		Status:  verifyStatusOK,
		Checks: []verifyCheck{
			{Name: "abcd", Status: verifyStatusOK, Detail: "first"},
			{Name: "wxyz", Status: verifyStatusOK, Detail: "second"},
		},
	})
	got := out.String()
	for _, want := range []string{"abcd  first", "wxyz  second"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
}

// TestRunValidateEmptyLoadedBytes pins that an empty byte slice skips unknown
// key detection and validation still passes.
func TestRunValidateEmptyLoadedBytes(t *testing.T) {
	clearSockguardEnv(t)
	oldCfg, oldLoad, oldStrict := cfgFile, validateLoadConfig, validateStrict
	cfgFile, validateStrict = filepath.Join(t.TempDir(), "sockguard.yaml"), false
	if err := os.WriteFile(cfgFile, []byte("rules: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cfgFile, validateLoadConfig, validateStrict = oldCfg, oldLoad, oldStrict })

	validateLoadConfig = func(string) (*config.Config, []byte, error) {
		cfg, err := config.Load("")
		return cfg, []byte{}, err
	}
	var out, errOut bytes.Buffer
	command := &cobra.Command{Use: "validate"}
	command.SetOut(&out)
	command.SetErr(&errOut)
	if err := runValidate(command, nil); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if strings.Contains(errOut.String(), "unrecognized configuration key") {
		t.Fatalf("empty loaded bytes produced unknown-key warnings:\n%s", errOut.String())
	}
	if !strings.Contains(out.String(), "validation passed") {
		t.Fatalf("expected validation passed:\n%s", out.String())
	}
}

// TestCgroupV1TrackerRefreshWithZeroEndpoints pins that a resolver with no
// endpoints cannot leave the gate open: there is nothing proven to be v1.
func TestCgroupV1TrackerRefreshWithZeroEndpoints(t *testing.T) {
	t.Parallel()
	logger, _ := flavorTestLogger()
	tracker := newCgroupV1Tracker(newServeDeps(), &upstream.Resolver{}, logger)
	tracker.seed(true, true)
	if !tracker.isV1() {
		t.Fatal("seeded v1 result should start open")
	}
	if retry := tracker.refresh(t.Context()); retry {
		t.Fatal("zero endpoints is a clean answer, not a probe failure to retry")
	}
	if tracker.isV1() {
		t.Fatal("zero endpoints must close the v1 gate")
	}
	if !tracker.isWanted() {
		t.Fatal("refresh must not clear the wanted bit")
	}
}
