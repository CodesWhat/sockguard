package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestExecSessionsDefaults(t *testing.T) {
	got := Defaults().ExecSessions
	want := ExecSessionsConfig{Enabled: false, TTL: "1h", MaxEntries: 4096}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ExecSessions defaults = %+v, want %+v", got, want)
	}
	cfg := Defaults()
	if err := Validate(&cfg); err != nil {
		t.Fatalf("default config must validate: %v", err)
	}
}

func TestValidateExecSessions(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*ExecSessionsConfig)
		want   string // substring; empty means valid
	}{
		{"enabled defaults", func(c *ExecSessionsConfig) { c.Enabled = true }, ""},
		{"custom ttl and size", func(c *ExecSessionsConfig) { c.Enabled = true; c.TTL = "30m"; c.MaxEntries = 10 }, ""},
		{"max size boundary", func(c *ExecSessionsConfig) { c.Enabled = true; c.MaxEntries = maxExecSessionEntries }, ""},
		{"disabled skips checks", func(c *ExecSessionsConfig) { c.TTL = "soon"; c.MaxEntries = -1 }, ""},
		{"bad ttl", func(c *ExecSessionsConfig) { c.Enabled = true; c.TTL = "soon" }, "exec_sessions.ttl must be a positive duration"},
		{"empty ttl", func(c *ExecSessionsConfig) { c.Enabled = true; c.TTL = "" }, "exec_sessions.ttl must be a positive duration"},
		{"zero ttl", func(c *ExecSessionsConfig) { c.Enabled = true; c.TTL = "0s" }, "exec_sessions.ttl must be a positive duration"},
		{"negative ttl", func(c *ExecSessionsConfig) { c.Enabled = true; c.TTL = "-1m" }, "exec_sessions.ttl must be a positive duration"},
		{"zero entries", func(c *ExecSessionsConfig) { c.Enabled = true; c.MaxEntries = 0 }, "exec_sessions.max_entries must be between 1 and"},
		{"negative entries", func(c *ExecSessionsConfig) { c.Enabled = true; c.MaxEntries = -5 }, "exec_sessions.max_entries must be between 1 and"},
		{"too many entries", func(c *ExecSessionsConfig) { c.Enabled = true; c.MaxEntries = maxExecSessionEntries + 1 }, "exec_sessions.max_entries must be between 1 and"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Defaults()
			tt.mutate(&cfg.ExecSessions)
			err := Validate(&cfg)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate() = %v, want error containing %q", err, tt.want)
			}
		})
	}
}

func TestExecSessionsEnvAndYAMLLoad(t *testing.T) {
	t.Setenv("SOCKGUARD_EXEC_SESSIONS_ENABLED", "true")
	t.Setenv("SOCKGUARD_EXEC_SESSIONS_TTL", "15m")
	t.Setenv("SOCKGUARD_EXEC_SESSIONS_MAX_ENTRIES", "128")
	cfg, err := Load("/nonexistent-so-defaults-only.yaml")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := ExecSessionsConfig{Enabled: true, TTL: "15m", MaxEntries: 128}
	if cfg.ExecSessions != want {
		t.Fatalf("env overrides = %+v, want %+v", cfg.ExecSessions, want)
	}
}

func TestExecSessionsYAMLLoad(t *testing.T) {
	cfg, err := LoadBytes([]byte("exec_sessions:\n  enabled: true\n  ttl: 5m\n"))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	want := ExecSessionsConfig{Enabled: true, TTL: "5m", MaxEntries: 4096}
	if cfg.ExecSessions != want {
		t.Fatalf("ExecSessions = %+v, want %+v", cfg.ExecSessions, want)
	}
}
