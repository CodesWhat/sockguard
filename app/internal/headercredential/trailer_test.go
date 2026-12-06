package headercredential

import (
	"net/http"
	"testing"
)

func TestStripTrailer(t *testing.T) {
	tests := []struct {
		name string
		in   http.Header
		want int
	}{
		{"nil map", nil, 0},
		{"canonical key", http.Header{HeaderName: {"v"}}, 0},
		{"lowercase key", http.Header{"x-sockguard-credential": {"v"}}, 0},
		{"declared with no value", http.Header{HeaderName: nil, "X-Keep": nil}, 1},
		{"unrelated keys stay", http.Header{"X-Keep": {"a"}, "X-Other": {"b"}}, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			StripTrailer(tt.in)
			if len(tt.in) != tt.want {
				t.Fatalf("trailer after strip = %v, want %d keys", tt.in, tt.want)
			}
			for k := range tt.in {
				if k != "X-Keep" && k != "X-Other" {
					t.Fatalf("credential key %q survived", k)
				}
			}
		})
	}
}
