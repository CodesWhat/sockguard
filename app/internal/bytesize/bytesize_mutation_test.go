package bytesize

import (
	"math"
	"testing"
)

func TestFormatUnitBoundaries(t *testing.T) {
	t.Parallel()
	tests := []struct {
		n    int64
		want string
	}{
		{1, "1B"},
		{1023, "1023B"},
		{1 << 10, "1KiB"},
		{1<<10 + 1, "1025B"},
		{2<<10 - 1, "2047B"},
		{2 << 10, "2KiB"},
		{1<<20 - 1<<10, "1023KiB"},
		{1 << 20, "1MiB"},
		{1<<20 + 1<<10, "1025KiB"},
		{1<<20 + 1, "1048577B"},
		{1<<30 - 1<<20, "1023MiB"},
		{1 << 30, "1GiB"},
		{1<<30 + 1<<20, "1025MiB"},
		{1<<30 + 1<<10, "1048577KiB"},
		{1<<30 + 1, "1073741825B"},
		{3 << 30, "3GiB"},
		{0, "0B"},
		{-1, "-1B"},
		{-(1 << 10), "-1024B"},
		{-(1 << 30), "-1073741824B"},
		{math.MaxInt64, "9223372036854775807B"},
	}
	for _, tt := range tests {
		if got := Format(tt.n); got != tt.want {
			t.Errorf("Format(%d) = %q, want %q", tt.n, got, tt.want)
		}
	}
}

func TestFormatParseRoundTripAtBoundaries(t *testing.T) {
	t.Parallel()
	for _, n := range []int64{1, 1023, 1 << 10, 1<<10 + 1, 1 << 20, 1<<20 + 1<<10, 1 << 30, 1<<30 + 1, math.MaxInt64} {
		got, err := Parse(Format(n))
		if err != nil || got != n {
			t.Errorf("Parse(Format(%d)) = %d, %v", n, got, err)
		}
	}
}
