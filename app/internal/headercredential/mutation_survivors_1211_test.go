package headercredential

import (
	"errors"
	"strings"
	"testing"
)

// Kills the `len(raw) > MaxRawLen` boundary in Parse. The longest legal
// credential is 102 bytes, so a 128-byte value is malformed rather than too
// long, and only 129 bytes trips the length guard.
func TestParseRawLengthBoundary(t *testing.T) {
	body := strings.Repeat("0123456789abcdef", 4)
	pad := func(total int) string {
		base := "sgc1_a_" + body
		return base + strings.Repeat("0", total-len(base))
	}
	tests := []struct {
		name    string
		wantLen int
		want    error
	}{
		{"127 bytes", 127, ErrMalformed},
		{"128 bytes", 128, ErrMalformed},
		{"129 bytes", 129, ErrTooLong},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := pad(tt.wantLen)
			_, err := Parse(raw)
			if !errors.Is(err, tt.want) {
				t.Fatalf("Parse(%d bytes) error = %v, want %v", len(raw), err, tt.want)
			}
		})
	}
}
