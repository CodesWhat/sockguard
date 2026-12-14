package config

import (
	"strings"
	"testing"
)

func TestBuildRestrictBaseImagesToImagePullDefaultsOffAndThreadsThrough(t *testing.T) {
	t.Parallel()
	if Defaults().RequestBody.Build.RestrictBaseImagesToImagePull {
		t.Fatal("restrict_base_images_to_image_pull must default to off")
	}
	off := RequestBodyConfig{}.ToFilterOptions()
	if off.Build.RestrictBaseImagesToImagePull || off.Buildkit.RestrictBaseImages {
		t.Fatalf("zero config turned the option on: %+v %+v", off.Build, off.Buildkit)
	}
	on := RequestBodyConfig{Build: BuildRequestBodyConfig{RestrictBaseImagesToImagePull: true}}.ToFilterOptions()
	if !on.Build.RestrictBaseImagesToImagePull || !on.Buildkit.RestrictBaseImages {
		t.Fatalf("option on did not reach the build and tunnel inspectors: %+v %+v", on.Build, on.Buildkit)
	}
}

func TestValidateRestrictBaseImagesNeedsARegistryAllowlist(t *testing.T) {
	t.Parallel()
	errs := strings.Join(validateRequestBodyConfig("request_body", RequestBodyConfig{
		Build:     BuildRequestBodyConfig{RestrictBaseImagesToImagePull: true},
		ImagePull: ImagePullRequestBodyConfig{AllowAllRegistries: true},
	}), "\n")
	if !strings.Contains(errs, "restrict_base_images_to_image_pull has no effect") {
		t.Fatalf("errors = %q, want the no-effect error", errs)
	}
	for name, cfg := range map[string]RequestBodyConfig{
		"option off":   {ImagePull: ImagePullRequestBodyConfig{AllowAllRegistries: true}},
		"option on":    {Build: BuildRequestBodyConfig{RestrictBaseImagesToImagePull: true}, ImagePull: ImagePullRequestBodyConfig{AllowedRegistries: []string{"ghcr.io"}}},
		"official set": {Build: BuildRequestBodyConfig{RestrictBaseImagesToImagePull: true}, ImagePull: ImagePullRequestBodyConfig{AllowOfficial: true}},
	} {
		if errs := strings.Join(validateRequestBodyConfig("request_body", cfg), "\n"); strings.Contains(errs, "restrict_base_images_to_image_pull") {
			t.Fatalf("%s: unexpected error %q", name, errs)
		}
	}
}
