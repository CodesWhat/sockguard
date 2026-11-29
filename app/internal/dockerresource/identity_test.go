package dockerresource

import (
	"strings"
	"testing"
)

func TestDecodeID(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		kind Kind
		body string
		want string
	}{
		{"container", KindContainer, `{"Id":"abc123","Config":{}}`, "abc123"},
		{"image", KindImage, `{"Id":"sha256:abc"}`, "sha256:abc"},
		{"secret upper ID", KindSecret, `{"ID":"s3cr3t","Spec":{}}`, "s3cr3t"},
		{"missing", KindContainer, `{}`, ""},
		{"unpinned kind", KindNetwork, `{"Id":"net1"}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := DecodeID(strings.NewReader(tt.body), tt.kind)
			if err != nil || got != tt.want {
				t.Fatalf("DecodeID = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
	if _, err := DecodeID(strings.NewReader(`not json`), KindContainer); err == nil {
		t.Fatal("malformed body decoded without error")
	}
}

func TestValidID(t *testing.T) {
	t.Parallel()
	tests := []struct {
		id   string
		want bool
	}{
		{strings.Repeat("a", 64), true},
		{"sha256:" + strings.Repeat("0", 64), true},
		{"abc_DEF-1.2", true},
		{"", false},
		{".", false},
		{"..", false},
		{"a/b", false},
		{"a b", false},
		{"a?b", false},
		{"a%2fb", false},
		{"é", false},
		{strings.Repeat("a", 129), false},
	}
	for _, tt := range tests {
		if got := ValidID(tt.id); got != tt.want {
			t.Errorf("ValidID(%q) = %v, want %v", tt.id, got, tt.want)
		}
	}
}
