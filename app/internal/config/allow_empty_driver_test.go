package config

import (
	"strings"
	"testing"
)

func TestAllowEmptyDriverLoadAndMap(t *testing.T) {
	cfg := loadDeviceOptionsYAML(t, `request_body:
  container_create:
    allowed_device_requests:
      - driver: nvidia
        allow_empty_driver: true
        allowed_capabilities: [["gpu"]]
      - driver: amd
        allow_empty_driver: false
      - driver: other
clients:
  profiles:
    - name: updater
      rules:
        - match: { method: POST, path: "/containers/create" }
          action: allow
      request_body:
        container_create:
          allowed_device_requests:
            - driver: nvidia
              allow_empty_driver: true
              allowed_capabilities: [["gpu"]]
`)
	root := cfg.RequestBody.ToFilterOptions().ContainerCreate.AllowedDeviceRequests
	if len(root) != 3 || !root[0].AllowEmptyDriver || root[1].AllowEmptyDriver || root[2].AllowEmptyDriver {
		t.Errorf("root device requests = %+v", root)
	}
	if len(cfg.Clients.Profiles) != 1 {
		t.Fatalf("profiles = %d, want 1", len(cfg.Clients.Profiles))
	}
	profile := cfg.Clients.Profiles[0].RequestBody.ToFilterOptions().ContainerCreate.AllowedDeviceRequests
	if len(profile) != 1 || !profile[0].AllowEmptyDriver {
		t.Errorf("profile device requests = %+v", profile)
	}
}

func TestAllowEmptyDriverValidation(t *testing.T) {
	gpu := [][]string{{"gpu"}}
	tests := []struct {
		name  string
		entry AllowedDeviceRequest
		want  string // empty means the entry validates
	}{
		{"with capabilities", AllowedDeviceRequest{Driver: "nvidia", AllowEmptyDriver: true, AllowedCapabilities: gpu}, ""},
		{"no capabilities", AllowedDeviceRequest{Driver: "nvidia", AllowEmptyDriver: true}, "allowed_device_requests[0].allow_empty_driver requires allowed_capabilities"},
		{"empty capabilities list", AllowedDeviceRequest{Driver: "nvidia", AllowEmptyDriver: true, AllowedCapabilities: [][]string{}}, "allow_empty_driver requires allowed_capabilities"},
		{"cdi", AllowedDeviceRequest{Driver: "cdi", AllowEmptyDriver: true, AllowedCapabilities: gpu}, "allowed_device_requests[0].allow_empty_driver cannot be set with driver cdi"},
		{"padded cased cdi", AllowedDeviceRequest{Driver: " CDI ", AllowEmptyDriver: true, AllowedCapabilities: gpu}, "allow_empty_driver cannot be set with driver cdi"},
		{"off without capabilities", AllowedDeviceRequest{Driver: "nvidia"}, ""},
		{"off with cdi", AllowedDeviceRequest{Driver: "cdi", AllowEmptyDriver: false}, ""},
		{"driver still required", AllowedDeviceRequest{AllowEmptyDriver: true, AllowedCapabilities: gpu}, "allowed_device_requests[0].driver is required"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Defaults()
			cfg.RequestBody.ContainerCreate.AllowedDeviceRequests = []AllowedDeviceRequest{tc.entry}
			err := Validate(&cfg)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want error containing %q", err, tc.want)
			}
		})
	}
}
