package config

import (
	"slices"
	"strings"
	"testing"
)

func TestImagePullAllowedPlatformsDefaultsEmptyAndThreadsThrough(t *testing.T) {
	t.Parallel()
	if got := Defaults().RequestBody.ImagePull.AllowedPlatforms; len(got) != 0 {
		t.Fatalf("default allowed_platforms = %q, want empty", got)
	}
	want := []string{"linux/amd64", "linux/arm64"}
	opts := RequestBodyConfig{ImagePull: ImagePullRequestBodyConfig{AllowedPlatforms: want}}.ToFilterOptions()
	if !slices.Equal(opts.ImagePull.AllowedPlatforms, want) {
		t.Fatalf("filter options allowed_platforms = %q, want %q", opts.ImagePull.AllowedPlatforms, want)
	}
}

func TestLoadHonorsImagePullAllowedPlatforms(t *testing.T) {
	t.Setenv("SOCKGUARD_REQUEST_BODY_IMAGE_PULL_ALLOWED_PLATFORMS", "linux/amd64,linux/arm64")
	cfg, err := Load("/nonexistent-so-defaults-and-env-only.yaml")
	if err != nil {
		t.Fatalf("Load() = %v", err)
	}
	got := cfg.RequestBody.ImagePull.AllowedPlatforms
	if !slices.Equal(got, []string{"linux/amd64", "linux/arm64"}) {
		t.Fatalf("allowed_platforms = %q", got)
	}
}

func TestLoadReadsImagePullAllowedPlatformsPerProfile(t *testing.T) {
	t.Parallel()
	cfg, err := LoadBytes([]byte(`
request_body:
  image_pull:
    allowed_platforms: [linux/amd64]
clients:
  profiles:
    - name: arm
      request_body:
        image_pull:
          allowed_platforms: [linux/arm64]
`))
	if err != nil {
		t.Fatalf("LoadBytes() = %v", err)
	}
	if got := cfg.RequestBody.ImagePull.AllowedPlatforms; !slices.Equal(got, []string{"linux/amd64"}) {
		t.Fatalf("default allowed_platforms = %q", got)
	}
	if got := cfg.Clients.Profiles[0].RequestBody.ImagePull.AllowedPlatforms; !slices.Equal(got, []string{"linux/arm64"}) {
		t.Fatalf("profile allowed_platforms = %q", got)
	}
}

func TestValidateImagePullAllowedPlatforms(t *testing.T) {
	t.Parallel()
	const field = "request_body.image_pull.allowed_platforms"
	tests := []struct {
		name    string
		entries []string
		want    string // "" means valid
	}{
		{name: "unset"},
		{name: "os and arch", entries: []string{"linux/amd64", "linux/arm64", "windows/amd64"}},
		{name: "variants", entries: []string{"linux/arm/v6", "linux/arm/v7", "linux/amd64/v3"}},
		{name: "empty", entries: []string{""}, want: "entry 1 is empty"},
		{name: "blank", entries: []string{"linux/amd64", "  "}, want: "entry 2 is empty"},
		{name: "arch alone", entries: []string{"arm64"}, want: `must be os/arch or os/arch/variant`},
		{name: "os alone", entries: []string{"linux"}, want: `must be os/arch or os/arch/variant`},
		{name: "four parts", entries: []string{"linux/arm/v7/x"}, want: `must be os/arch or os/arch/variant`},
		{name: "os option", entries: []string{"windows(10.0.17763)/amd64"}, want: `must be os/arch or os/arch/variant`},
		{name: "wildcard", entries: []string{"linux/*"}, want: "wildcards aren't supported"},
		{name: "duplicate", entries: []string{"linux/amd64", "linux/amd64"}, want: `entry 2 ("linux/amd64") names the same platform as an earlier entry`},
		{name: "duplicate by alias", entries: []string{"linux/arm64", "Linux/aarch64/v8"}, want: `entry 2 ("Linux/aarch64/v8") names the same platform`},
		{name: "duplicate by default variant", entries: []string{"linux/arm", "linux/arm/v7"}, want: `entry 2 ("linux/arm/v7") names the same platform`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := strings.Join(validateRequestBodyConfig("request_body", RequestBodyConfig{
				ImagePull: ImagePullRequestBodyConfig{AllowedPlatforms: tt.entries},
			}), "\n")
			if tt.want == "" {
				if strings.Contains(errs, field) {
					t.Fatalf("unexpected error %q", errs)
				}
				return
			}
			if !strings.Contains(errs, field) || !strings.Contains(errs, tt.want) {
				t.Fatalf("errors = %q, want %q naming %s", errs, tt.want, field)
			}
		})
	}
}

func TestValidateImagePullAllowedPlatformsPerProfile(t *testing.T) {
	t.Parallel()
	cfg := Defaults()
	cfg.Clients.Profiles = []ClientProfileConfig{{
		Name:        "arm",
		Rules:       cfg.Rules,
		RequestBody: RequestBodyConfig{ImagePull: ImagePullRequestBodyConfig{AllowedPlatforms: []string{"arm64"}}},
	}}
	err := Validate(&cfg)
	if err == nil || !strings.Contains(err.Error(), "image_pull.allowed_platforms") {
		t.Fatalf("Validate() = %v, want the profile's allowed_platforms error", err)
	}
}
