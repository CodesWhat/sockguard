package config

import (
	"strconv"
	"testing"
)

// mapstructure truncates a number into a narrower int without an error, so on a
// 32-bit build these loaded as 1.
func TestLoadRefusesNumbersTooLargeForInt(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		yaml  string
		value func(*Config) int
	}{
		{
			name:  "int",
			yaml:  "approvals:\n  max_pending: 4294967297\n",
			value: func(c *Config) int { return c.Approvals.MaxPending },
		},
		{
			name:  "int pointer",
			yaml:  "listen:\n  socket_uid: 4294967297\n",
			value: func(c *Config) int { return *c.Listen.SocketUID },
		},
		{
			name: "pointer in a list",
			yaml: "request_body:\n  container_create:\n    allowed_device_requests:\n      - driver: nvidia\n        max_count: 4294967297\n",
			value: func(c *Config) int {
				return *c.RequestBody.ContainerCreate.AllowedDeviceRequests[0].MaxCount
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := LoadBytes([]byte(tt.yaml))
			if strconv.IntSize == 32 {
				if err == nil {
					t.Fatalf("LoadBytes() loaded %d, want an out of range error", tt.value(cfg))
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadBytes() error = %v", err)
			}
			if got := int64(tt.value(cfg)); got != 4294967297 {
				t.Fatalf("loaded %d, want 4294967297", got)
			}
		})
	}
}

// A float is truncated the same way, and a value past the signed 64-bit range
// wrapped negative on every build.
func TestLoadRefusesUnsignedAndFloatOverflow(t *testing.T) {
	t.Parallel()
	for name, yaml := range map[string]string{
		"unsigned": "listen:\n  socket_uid: 18446744073709551615\n",
		"float":    "listen:\n  socket_uid: 1e30\n",
	} {
		if _, err := LoadBytes([]byte(yaml)); err == nil {
			t.Errorf("%s: LoadBytes() error = nil, want an out of range error", name)
		}
	}
}
