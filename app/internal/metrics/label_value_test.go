package metrics

import "testing"

func TestLabelValueReplacesInvalidUTF8(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  string
	}{
		{"plain", "ci", `"ci"`},
		{"valid multibyte", "café", "\"café\""},
		{"lone continuation byte", "a\x80b", "\"a�b\""},
		{"truncated sequence", "a\xe2\x82", "\"a�\""},
		{"invalid byte next to an escape", "a\xff\"b", "\"a�\\\"b\""},
		{"only invalid bytes", "\xff\xfe", "\"�\""},
	}
	for _, tc := range tests {
		if got := labelValue(tc.value); got != tc.want {
			t.Errorf("%s: labelValue(%q) = %q, want %q", tc.name, tc.value, got, tc.want)
		}
	}
}
