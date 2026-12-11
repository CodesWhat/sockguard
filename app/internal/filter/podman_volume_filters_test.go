package filter

import (
	"strings"
	"testing"
)

func TestIsPodmanVolumeListAndPrunePaths(t *testing.T) {
	tests := []struct {
		path      string
		wantList  bool
		wantPrune bool
	}{
		{"/volumes", true, false},
		{"/libpod/volumes/json", true, false},
		{"/volumes/prune", false, true},
		{"/libpod/volumes/prune", false, true},
		{"/volumes/", false, false},
		{"/volumes/myvol", false, false},
		{"/v1.47/volumes", false, false},
		{"/libpod/volumes/json/extra", false, false},
		{"/libpod/volumes", false, false},
		{"", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			if got := IsPodmanVolumeListPath(tt.path); got != tt.wantList {
				t.Errorf("IsPodmanVolumeListPath(%q) = %v, want %v", tt.path, got, tt.wantList)
			}
			if got := IsPodmanVolumePrunePath(tt.path); got != tt.wantPrune {
				t.Errorf("IsPodmanVolumePrunePath(%q) = %v, want %v", tt.path, got, tt.wantPrune)
			}
		})
	}
}

func TestPodmanVolumeFilterDenyReason(t *testing.T) {
	tests := []struct {
		name       string
		filters    map[string][]string
		wantDeny   bool
		wantInText string
	}{
		{"nil filters", nil, false, ""},
		{"empty filters", map[string][]string{}, false, ""},
		{"label only", map[string][]string{"label": {"a=b", "c"}}, false, ""},
		{"driver widens", map[string][]string{"driver": {"local"}}, true, "(unsupported: driver)"},
		{"label plus name", map[string][]string{"label": {"a"}, "name": {"x"}}, true, "(unsupported: name)"},
		{"unsupported keys sorted", map[string][]string{"until": {"1"}, "dangling": {"true"}, "label": {"a"}, "driver": {"x"}}, true, "(unsupported: dangling, driver, until)"},
		{"key match is case sensitive", map[string][]string{"Label": {"a"}}, true, "(unsupported: Label)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reason, denied := PodmanVolumeFilterDenyReason(tt.filters)
			if denied != tt.wantDeny {
				t.Fatalf("denied = %v, want %v (reason %q)", denied, tt.wantDeny, reason)
			}
			if !tt.wantDeny {
				if reason != "" {
					t.Errorf("reason = %q, want empty when allowed", reason)
				}
				return
			}
			if !strings.HasPrefix(reason, "volume filter denied:") || !strings.Contains(reason, tt.wantInText) {
				t.Errorf("reason = %q, want volume filter denial containing %q", reason, tt.wantInText)
			}
		})
	}
}

func TestPodmanVolumeFilterDenyReasonIsDeterministic(t *testing.T) {
	filters := map[string][]string{"z": nil, "a": nil, "m": nil, "label": nil}
	first, _ := PodmanVolumeFilterDenyReason(filters)
	for range 20 {
		if got, _ := PodmanVolumeFilterDenyReason(filters); got != first {
			t.Fatalf("reason changed between calls: %q vs %q", got, first)
		}
	}
}

func TestIsQualifiedCDIDevice(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"nvidia.com/gpu=all", true},
		{"vendor.example/gpu=GPU-1:2", true},
		{"a/b=c", true},
		{"vendor_1/class-2=dev.0", true},
		{"", false},
		{"/dev/sda", false},
		{"nvidia.com/gpu", false},
		{"nvidia.com=all", false},
		{"1vendor/gpu=all", false},
		{"vendor-/gpu=all", false},
		{"vendor/-gpu=all", false},
		{"vendor/gpu=", false},
		{"vendor/gpu=-x", false},
		{"vendor/gpu=x-", false},
		{"vendor/gpu=../../dev/sda", false},
		{"vendor/gpu=all\n", false},
		{"vendor/gpu=a b", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsQualifiedCDIDevice(tt.name); got != tt.want {
				t.Errorf("IsQualifiedCDIDevice(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestKnownPodmanBuildControl(t *testing.T) {
	for _, name := range podmanRunControlNames {
		if !KnownPodmanBuildControl(name) {
			t.Errorf("KnownPodmanBuildControl(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"", "Isolation", "isolation ", "privileged", "unknown", "network"} {
		if KnownPodmanBuildControl(name) {
			t.Errorf("KnownPodmanBuildControl(%q) = true, want false", name)
		}
	}
}

func TestLogEndpointOptionKeys(t *testing.T) {
	keys := LogEndpointOptionKeys()
	if len(keys) != len(logEndpointOptionKeys) {
		t.Fatalf("len = %d, want %d", len(keys), len(logEndpointOptionKeys))
	}
	for i, key := range keys {
		if _, ok := logEndpointOptionKeys[key]; !ok {
			t.Errorf("unexpected key %q", key)
		}
		if i > 0 && keys[i-1] >= key {
			t.Errorf("keys not strictly sorted: %q before %q", keys[i-1], key)
		}
	}
	keys[0] = "mutated"
	if LogEndpointOptionKeys()[0] == "mutated" {
		t.Error("LogEndpointOptionKeys returned shared backing storage")
	}
}
