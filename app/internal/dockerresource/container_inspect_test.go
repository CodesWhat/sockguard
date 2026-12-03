package dockerresource

import (
	"slices"
	"strings"
	"testing"
)

func TestDecodeContainerInspect(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		body     string
		id       string
		names    []string
		image    string
		networks []string
	}{
		{
			name:     "docker shape",
			body:     `{"Id":"abc","Name":"/web","Image":"sha256:1","Config":{"Image":"app:1","Labels":{"a":"b"}},"NetworkSettings":{"Networks":{"front":{}}}}`,
			id:       "abc",
			names:    []string{"/web"},
			image:    "app:1",
			networks: []string{"front"},
		},
		{
			name:  "Names beats Name",
			body:  `{"Id":"abc","Name":"/one","Names":["/two"]}`,
			id:    "abc",
			names: []string{"/two"},
		},
		{
			name:  "image falls back to ImageName",
			body:  `{"ImageName":"lib:2","Image":"sha256:1"}`,
			image: "lib:2",
		},
		{
			name:  "image falls back to Image",
			body:  `{"Image":"sha256:1"}`,
			image: "sha256:1",
		},
		{
			name: "null networks",
			body: `{"NetworkSettings":{"Networks":null}}`,
		},
		{
			name: "empty networks",
			body: `{"NetworkSettings":{"Networks":{}}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := DecodeContainerInspect(strings.NewReader(tt.body))
			if err != nil {
				t.Fatalf("DecodeContainerInspect() error = %v", err)
			}
			if got.ID != tt.id || got.Image != tt.image || !slices.Equal(got.Names, tt.names) {
				t.Fatalf("got %+v", got)
			}
			if tt.networks == nil && got.Networks != nil {
				t.Fatalf("Networks = %v, want nil", got.Networks)
			}
			if !slices.Equal(got.Networks, tt.networks) {
				t.Fatalf("Networks = %v, want %v", got.Networks, tt.networks)
			}

			labels, err := DecodeLabels(strings.NewReader(tt.body), KindContainer)
			if err != nil {
				t.Fatalf("DecodeLabels() error = %v", err)
			}
			if len(labels) != len(got.Labels) {
				t.Fatalf("Labels = %v, DecodeLabels = %v", got.Labels, labels)
			}
			for k, v := range labels {
				if got.Labels[k] != v {
					t.Fatalf("Labels = %v, DecodeLabels = %v", got.Labels, labels)
				}
			}
			id, err := DecodeID(strings.NewReader(tt.body), KindContainer)
			if err != nil {
				t.Fatalf("DecodeID() error = %v", err)
			}
			if id != got.ID {
				t.Fatalf("ID = %q, DecodeID = %q", got.ID, id)
			}
		})
	}
}

func TestDecodeContainerInspectMalformed(t *testing.T) {
	t.Parallel()
	for _, body := range []string{`not-json`, `{"Names":"x"}`} {
		if _, err := DecodeContainerInspect(strings.NewReader(body)); err == nil {
			t.Fatalf("DecodeContainerInspect(%q) succeeded, want an error", body)
		}
	}
}
