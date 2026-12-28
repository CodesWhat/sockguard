package config

import (
	"slices"
	"strings"
	"testing"
)

func TestValidateImageLoadLimits(t *testing.T) {
	t.Parallel()
	const bodyRange = "max_body_bytes must be from 0 (use the default) to 3221225472, got "
	const decompressedRange = "max_decompressed_bytes must be from 0 (use the default) to 68719476736, got "
	const under = "max_decompressed_bytes is "
	tests := []struct {
		name               string
		body, decompressed int64
		want               string
	}{
		{name: "unset"},
		{name: "both at their ceilings", body: 3 << 30, decompressed: 64 << 30},
		{name: "equal", body: 1 << 30, decompressed: 1 << 30},
		{name: "body at the default decompressed limit", body: 2 << 30},
		{name: "decompressed at the default body limit", decompressed: 512 << 20},
		{name: "negative body", body: -1, want: bodyRange + "-1"},
		{name: "body over its ceiling", body: 3<<30 + 1, decompressed: 4 << 30, want: bodyRange + "3221225473"},
		{name: "negative decompressed", decompressed: -1, want: decompressedRange + "-1"},
		{name: "decompressed over its ceiling", decompressed: 64<<30 + 1, want: decompressedRange + "68719476737"},
		{name: "raised body over the default decompressed limit", body: 2<<30 + 1, want: under + "2147483648, under the 2147483649 of "},
		{name: "lowered decompressed under the default body limit", decompressed: 512<<20 - 1, want: under + "536870911, under the 536870912 of "},
		{name: "both set and crossed", body: 2 << 20, decompressed: 1 << 20, want: "raise max_decompressed_bytes to at least 2097152, or lower max_body_bytes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			for _, prefix := range []string{"request_body", "clients.profiles[0].request_body"} {
				cfg := Defaults()
				limits := ImageLoadRequestBodyConfig{MaxBodyBytes: tt.body, MaxDecompressedBytes: tt.decompressed}
				if prefix == "request_body" {
					cfg.RequestBody.ImageLoad = limits
				} else {
					cfg.Clients.Profiles = []ClientProfileConfig{{
						Name:        "loader",
						RequestBody: RequestBodyConfig{ImageLoad: limits},
						Rules:       []RuleConfig{{Match: MatchConfig{Method: "GET", Path: "/_ping"}, Action: "allow"}},
					}}
				}
				var got []string
				if err := Validate(&cfg); err != nil {
					got = strings.Split(err.Error(), "\n")
				}
				found := slices.ContainsFunc(got, func(line string) bool { return strings.Contains(line, "image_load.") })
				if tt.want == "" {
					if found {
						t.Errorf("%s: Validate() = %q, want no image_load error", prefix, got)
					}
					continue
				}
				if !slices.ContainsFunc(got, func(line string) bool {
					return strings.Contains(line, prefix+".image_load.") && strings.Contains(line, tt.want)
				}) {
					t.Errorf("%s: Validate() = %q, want %q", prefix, got, tt.want)
				}
			}
		})
	}
}

func TestImageLoadLimitsFromEnv(t *testing.T) {
	t.Setenv("SOCKGUARD_REQUEST_BODY_IMAGE_LOAD_MAX_BODY_BYTES", "3221225472")
	t.Setenv("SOCKGUARD_REQUEST_BODY_IMAGE_LOAD_MAX_DECOMPRESSED_BYTES", "68719476736")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	got := cfg.RequestBody.ImageLoad.ToFilterOptions()
	if got.MaxBodyBytes != 3<<30 || got.MaxDecompressedBytes != 64<<30 {
		t.Fatalf("limits = (%d, %d), want (3 GiB, 64 GiB)", got.MaxBodyBytes, got.MaxDecompressedBytes)
	}
}
