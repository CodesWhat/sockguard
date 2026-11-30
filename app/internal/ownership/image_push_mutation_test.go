package ownership

import (
	"strings"
	"testing"
)

func TestIsImagePushTagBoundaries(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		tag  string
		want bool
	}{
		{"empty", "", false},
		{"single letter", "a", true},
		{"single digit", "0", true},
		{"underscore first", "_a", true},
		{"dot first", ".a", false},
		{"dash first", "-a", false},
		{"dot inside", "a.b", true},
		{"dash inside", "a-b", true},
		{"dot last", "a.", true},
		{"dash last", "a-", true},
		{"lower a", "a", true},
		{"lower z", "z", true},
		{"upper A", "A", true},
		{"upper Z", "Z", true},
		{"digit 9", "9", true},
		{"char before a", "`", false},
		{"char after z", "{", false},
		{"char before A", "@", false},
		{"char after Z", "[", false},
		{"char before 0", "/", false},
		{"char after 9", ":", false},
		{"digest", "v1@sha256:abc", false},
		{"colon inside", "a:b", false},
		{"slash inside", "a/b", false},
		{"space inside", "a b", false},
		{"plus", "a+b", false},
		{"newline", "a\nb", false},
		{"nul", "a\x00", false},
		{"high byte", "a\x80", false},
		{"utf8", "é", false},
		{"len max", strings.Repeat("a", imagePushTagMaxLen), true},
		{"len max plus one", strings.Repeat("a", imagePushTagMaxLen+1), false},
		{"len max with trailing dot", strings.Repeat("a", imagePushTagMaxLen-1) + ".", true},
		{"len max plus one with trailing dot", strings.Repeat("a", imagePushTagMaxLen) + ".", false},
		{"max length bad last byte", strings.Repeat("a", imagePushTagMaxLen-1) + "/", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := isImagePushTag(tt.tag); got != tt.want {
				t.Fatalf("isImagePushTag(%q) = %v, want %v", tt.tag, got, tt.want)
			}
		})
	}
}
