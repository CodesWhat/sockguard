package filter

import "testing"

func TestDenyLocalVolumeBindDeviceReasonAmbiguousOptions(t *testing.T) {
	t.Parallel()

	allowed := []string{"/srv/project"}
	const want = "volume create denied: ambiguous local volume mount options"
	tests := []struct {
		name    string
		options map[string]string
	}{
		{"type spelled with different case or padding", map[string]string{"type": " Bind ", "device": "/srv/project"}},
		{"escaped comma in the o list", map[string]string{"type": "none", "o": `bind,device=/srv/project\,/etc`, "device": "/srv/project"}},
		{"NUL byte in the o list", map[string]string{"type": "none", "o": "bind\x00,rw", "device": "/srv/project"}},
		{"overlay layer path ends in a lone backslash", map[string]string{"type": "overlay", "o": `lowerdir=/srv/project\`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := denyLocalVolumeBindDeviceReason("local", tt.options, allowed, "volume create"); got != want {
				t.Fatalf("reason = %q, want %q", got, want)
			}
		})
	}
}

func TestDenyLocalVolumeBindDeviceReasonLeavesPlainOptionsAlone(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		driver string
		opts   map[string]string
	}{
		{"canonical lowercase type with an allowlisted device", "local", map[string]string{"type": "none", "o": "bind", "device": "/srv/project"}},
		{"third-party driver is not interpreted", "acme", map[string]string{"type": " Bind ", "o": `x\,y`}},
		{"empty options ask for nothing", "local", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := denyLocalVolumeBindDeviceReason(tt.driver, tt.opts, []string{"/srv/project"}, "volume create"); got != "" {
				t.Fatalf("reason = %q, want allow", got)
			}
		})
	}
}
