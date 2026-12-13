package apipath

import "testing"

// TestIsVersionSegmentAcceptsEveryClassBoundary pins each end of the
// [0-9A-Za-z.-] class the Podman VersionedPath mirror accepts (moved from metrics, which now shares this parser), one row per
// boundary character, plus one character just outside the class. Asserting
// only on "v1.45" leaves every boundary free to move a byte in either
// direction without a test noticing.
func TestIsVersionSegmentAcceptsEveryClassBoundary(t *testing.T) {
	tests := []struct {
		name    string
		segment string
		want    bool
	}{
		{name: "leading digit zero", segment: "v0", want: true},
		{name: "leading digit nine", segment: "v9", want: true},
		{name: "tail digit zero", segment: "v10", want: true},
		{name: "tail digit nine", segment: "v19", want: true},
		{name: "tail lowercase a", segment: "v1a", want: true},
		{name: "tail lowercase z", segment: "v1z", want: true},
		{name: "tail uppercase A", segment: "v1A", want: true},
		{name: "tail uppercase Z", segment: "v1Z", want: true},
		{name: "tail dot", segment: "v1.45", want: true},
		{name: "tail hyphen", segment: "v5.8.1-dev", want: true},
		{name: "tail underscore is outside the class", segment: "v1_", want: false},
		{name: "tail slash is outside the class", segment: "v1/", want: false},
		{name: "tail at sign is outside the class", segment: "v1@", want: false},
		{name: "second byte must be a digit", segment: "vx", want: false},
		{name: "second byte punctuation", segment: "v.", want: false},
		{name: "too short", segment: "v", want: false},
		{name: "no v prefix", segment: "1.45", want: false},
		{name: "empty", segment: "", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsVersionSegment(tt.segment); got != tt.want {
				t.Fatalf("IsVersionSegment(%q) = %v, want %v", tt.segment, got, tt.want)
			}
		})
	}
}

// TestIsVersionSegmentLengthAndDigitBoundaries pins the shortest segment the
// parser must accept ("v1", two characters) and the largest valid first digit
// ("v9"), so neither boundary can move without a test noticing.
func TestIsVersionSegmentLengthAndDigitBoundaries(t *testing.T) {
	t.Parallel()

	if !IsVersionSegment("v1") {
		t.Fatal(`IsVersionSegment("v1") = false, want true (2-char segment is the minimum valid length)`)
	}
	if !IsVersionSegment("v9") {
		t.Fatal(`IsVersionSegment("v9") = false, want true ('9' is the largest valid digit)`)
	}
}
