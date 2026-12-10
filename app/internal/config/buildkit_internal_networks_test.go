package config

import "testing"

func TestRequestBodyRequiresInternalNetworks(t *testing.T) {
	for _, tt := range []struct {
		name string
		body RequestBodyConfig
		want bool
	}{
		{"default", RequestBodyConfig{}, false},
		{"container_create", RequestBodyConfig{ContainerCreate: ContainerCreateRequestBodyConfig{RequireInternalNetworks: true}}, true},
		{"network", RequestBodyConfig{Network: NetworkRequestBodyConfig{RequireInternalNetworks: true}}, true},
		{"build flags alone don't count", RequestBodyConfig{Build: BuildRequestBodyConfig{AllowHostNetwork: true}}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.body.RequiresInternalNetworks(); got != tt.want {
				t.Fatalf("RequiresInternalNetworks() = %v, want %v", got, tt.want)
			}
			// The option alone must not read as configured BuildKit mediation,
			// or it would trip the opaque-tunnel mutual exclusion.
			if tt.body.Buildkit.ToPolicy(tt.body.Build).Configured() {
				t.Fatal("BuildKit policy reads as configured")
			}
		})
	}
}
