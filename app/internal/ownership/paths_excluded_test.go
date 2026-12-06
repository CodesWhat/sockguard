package ownership

import (
	"net/http"
	"testing"
)

// A bare action word is not a resource id for the methods that exclude it, but
// is for every other method, and a tail past the id always names the resource.
func TestResourceIdentifierExclusionsPerMethod(t *testing.T) {
	t.Parallel()
	post := []string{"create"}
	get := []string{"json"}
	tests := []struct {
		name   string
		method string
		path   string
		want   string
		wantOK bool
	}{
		{"POST excluded", http.MethodPost, "/things/create", "", false},
		{"GET excluded", http.MethodGet, "/things/json", "", false},
		{"HEAD excluded", http.MethodHead, "/things/json", "", false},
		{"GET not excluded by the POST list", http.MethodGet, "/things/create", "create", true},
		{"POST not excluded by the GET list", http.MethodPost, "/things/json", "json", true},
		{"DELETE never excluded", http.MethodDelete, "/things/json", "json", true},
		{"DELETE never excluded by POST list", http.MethodDelete, "/things/create", "create", true},
		{"tail keeps an excluded word as an id", http.MethodGet, "/things/json/x", "json", true},
		{"plain id", http.MethodGet, "/things/abc", "abc", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := resourceIdentifier(tt.method, tt.path, "/things/", post, get)
			if got != tt.want || ok != tt.wantOK {
				t.Fatalf("resourceIdentifier(%s %s) = %q, %v, want %q, %v", tt.method, tt.path, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}
