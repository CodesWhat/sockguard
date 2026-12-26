package filter

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestCanonicalImagePlatform is held to containerd's own tables:
// TestParseSelector and TestParseSelectorInvalid in containerd/platforms
// v1.0.0-rc.5, the version moby docker-v29.10.2 vendors. An input upstream
// completes from the host it runs on (a lone OS or architecture) has no
// canonical form here, and an entry may not carry OS options.
func TestCanonicalImagePlatform(t *testing.T) {
	tests := []struct {
		in   string
		want string // "" means refused
	}{
		{"linux/arm64", "linux/arm64"},
		{"linux/arm64/v8", "linux/arm64"},
		{"linux/aarch64", "linux/arm64"},
		{"linux/aarch64/v8", "linux/arm64"},
		{"linux/arm64/8", "linux/arm64"},
		{"linux/arm64/v8.0", "linux/arm64"},
		{"linux/arm64/v8.2", "linux/arm64/v8.2"},
		{"linux/arm64/9", "linux/arm64/v9"},
		{"linux/arm64/9.0", "linux/arm64/v9"},
		{"linux/arm64/v9.0", "linux/arm64/v9"},
		{"linux/arm", "linux/arm/v7"},
		{"linux/arm/v7", "linux/arm/v7"},
		{"linux/arm/7", "linux/arm/v7"},
		{"linux/armhf", "linux/arm/v7"},
		{"linux/armhf/v6", "linux/arm/v7"},
		{"linux/arm/v6", "linux/arm/v6"},
		{"linux/arm/6", "linux/arm/v6"},
		{"linux/armel", "linux/arm/v6"},
		{"linux/arm/5", "linux/arm/v5"},
		{"linux/arm/8", "linux/arm/v8"},
		{"linux/s390x", "linux/s390x"},
		{"linux/amd64", "linux/amd64"},
		{"linux/x86_64", "linux/amd64"},
		{"linux/x86-64", "linux/amd64"},
		{"linux/amd64/v1", "linux/amd64"},
		{"linux/amd64/v3", "linux/amd64/v3"},
		{"linux/i386", "linux/386"},
		{"linux/i386/v2", "linux/386"},
		{"linux/386", "linux/386"},
		{"Linux/x86_64", "linux/amd64"},
		{"LINUX/AARCH64/V8", "linux/arm64"},
		{"macOS/arm64", "darwin/arm64"},
		{"windows/amd64", "windows/amd64"},
		// An entry is trimmed, as a registry host is. A request value isn't.
		{" linux/arm64 ", "linux/arm64"},

		{"", ""},
		{"*", ""},
		{"linux/*", ""},
		{"*/arm64", ""},
		{"/linux/arm", ""},
		{"linux/arm/", ""},
		{"linux /arm", ""},
		{"linux/&arm", ""},
		{"linux/arm/foo/bar", ""},
		{"linux//arm64", ""},
		{"linux", ""},
		{"macOS", ""},
		{"arm64", ""},
		{"x86_64", ""},
		{"windows(10.0.17763)/amd64", ""},
		{"linux(+gpu)/amd64", ""},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, ok := CanonicalImagePlatform(tt.in)
			if got != tt.want || ok != (tt.want != "") {
				t.Fatalf("CanonicalImagePlatform(%q) = %q, %v, want %q", tt.in, got, ok, tt.want)
			}
		})
	}
}

// platformVerdict runs query through the inspector for path and checks the
// verdict. An empty wantReason means the pull has to be allowed.
func platformVerdict(t *testing.T, opts ImagePullOptions, path, query, wantReason string) {
	t.Helper()
	policy := newImagePullPolicy(opts)
	req := httptest.NewRequest(http.MethodPost, "/v1.52"+path+"?"+query, nil)
	normalized := NormalizePath(req.URL.Path)
	inspect := policy.inspect
	if path == "/libpod/images/pull" {
		inspect = policy.inspectLibpod
	}
	reason, err := inspect(nil, req, normalized)
	if err != nil {
		t.Fatalf("inspect(%q): %v", query, err)
	}
	if wantReason == "" && reason != "" {
		t.Fatalf("query %q denied: %q", query, reason)
	}
	if wantReason != "" && !strings.Contains(reason, wantReason) {
		t.Fatalf("query %q reason = %q, want it to contain %q", query, reason, wantReason)
	}
}

func platformAllowlist(platforms ...string) ImagePullOptions {
	return ImagePullOptions{
		AllowedRegistries: []string{"ghcr.io"},
		AllowedPlatforms:  platforms,
	}
}

const (
	platformNotListed = "is not allowlisted"
	platformUnreadab  = "can't be checked against request_body.image_pull.allowed_platforms"
	platformPartial   = "names only part of a platform"
	platformAmbiguous = "ambiguous "
)

func TestImagePullAllowedPlatforms(t *testing.T) {
	both := platformAllowlist("linux/amd64", "linux/arm64")
	const from = "fromImage=ghcr.io/acme/app"

	tests := []struct {
		name  string
		opts  ImagePullOptions
		query string
		want  string
	}{
		{name: "allows a listed platform", opts: both, query: from + "&platform=linux/amd64"},
		{name: "allows the second entry", opts: both, query: from + "&platform=linux%2Farm64"},
		{name: "denies an unlisted architecture", opts: both, query: from + "&platform=linux/s390x", want: platformNotListed},
		{name: "denies an unlisted OS", opts: both, query: from + "&platform=windows/amd64", want: `"windows/amd64" is not allowlisted`},
		{name: "allows a request that names no platform", opts: both, query: from},
		{name: "allows an empty platform, which dockerd reads as none", opts: both, query: from + "&platform="},
		{name: "allows case and alias spellings", opts: both, query: from + "&platform=Linux/X86_64"},
		{name: "allows aarch64", opts: both, query: from + "&platform=linux/aarch64"},
		{name: "allows the default arm64 variant", opts: both, query: from + "&platform=linux/arm64/v8"},
		{name: "allows the default amd64 variant", opts: both, query: from + "&platform=linux/amd64/v1"},
		{name: "denies another amd64 variant", opts: both, query: from + "&platform=linux/amd64/v3", want: platformNotListed},
		{name: "denies another arm64 variant", opts: both, query: from + "&platform=linux/arm64/v9", want: platformNotListed},
		{name: "allows a listed variant", opts: platformAllowlist("linux/amd64/v3"), query: from + "&platform=linux/amd64/v3"},
		{name: "a variant entry doesn't allow the default", opts: platformAllowlist("linux/amd64/v3"), query: from + "&platform=linux/amd64", want: platformNotListed},
		{name: "allows arm/v7 under a bare arm entry", opts: platformAllowlist("linux/arm"), query: from + "&platform=linux/arm/v7"},
		{name: "allows bare arm under an arm/v7 entry", opts: platformAllowlist("linux/arm/v7"), query: from + "&platform=linux/arm"},
		{name: "denies arm/v6 under a bare arm entry", opts: platformAllowlist("linux/arm"), query: from + "&platform=linux/arm/v6", want: platformNotListed},
		{name: "reads a windows OS version off a listed platform", opts: platformAllowlist("windows/amd64"), query: from + "&platform=windows(10.0.17763)/amd64"},
		{name: "denies a windows OS version on an unlisted platform", opts: both, query: from + "&platform=windows(10.0.17763)/amd64", want: platformNotListed},
		{name: "denies a broken escape in an OS option", opts: platformAllowlist("windows/amd64"), query: from + "&platform=windows(1%25zz)/amd64", want: platformUnreadab},
		{name: "denies an architecture alone", opts: both, query: from + "&platform=arm64", want: platformUnreadab},
		{name: "denies an OS alone", opts: both, query: from + "&platform=linux", want: platformUnreadab},
		{name: "denies four components", opts: both, query: from + "&platform=linux/arm64/v8/x", want: platformUnreadab},
		{name: "denies a trailing slash", opts: both, query: from + "&platform=linux/amd64/", want: platformUnreadab},
		{name: "denies a padded value", opts: both, query: from + "&platform=%20linux/amd64", want: platformUnreadab},
		{name: "denies a wildcard", opts: both, query: from + "&platform=linux/*", want: platformUnreadab},
		{name: "denies a repeated platform", opts: both, query: from + "&platform=linux/amd64&platform=linux/s390x", want: platformAmbiguous + "platform"},
		{name: "denies an empty then a set platform", opts: both, query: from + "&platform=&platform=linux/s390x", want: platformAmbiguous + "platform"},
		{name: "denies another case of the key", opts: both, query: from + "&Platform=linux/amd64", want: platformAmbiguous + "platform"},
		{name: "denies both cases of the key", opts: both, query: from + "&platform=linux/amd64&PLATFORM=linux/s390x", want: platformAmbiguous + "platform"},
		{
			name:  "checks the platform when every registry is allowed",
			opts:  ImagePullOptions{AllowAllRegistries: true, AllowedPlatforms: []string{"linux/amd64"}},
			query: "fromImage=evil.example.com/app&platform=linux/s390x",
			want:  platformNotListed,
		},
		{
			name:  "allows a listed platform when every registry is allowed",
			opts:  ImagePullOptions{AllowAllRegistries: true, AllowedPlatforms: []string{"linux/amd64"}},
			query: "fromImage=evil.example.com/app&platform=linux/amd64",
		},
		{
			name:  "checks the platform of an import",
			opts:  ImagePullOptions{AllowImports: true, AllowedPlatforms: []string{"linux/amd64"}},
			query: "fromSrc=-&platform=linux/s390x",
			want:  platformNotListed,
		},
		{
			name:  "allows an import for a listed platform",
			opts:  ImagePullOptions{AllowImports: true, AllowedPlatforms: []string{"linux/amd64"}},
			query: "fromSrc=-&platform=linux/amd64",
		},
		{
			name:  "keeps the import denial ahead of the platform one",
			opts:  both,
			query: "fromSrc=-&platform=linux/s390x",
			want:  "importing images is not allowed",
		},
		{
			name:  "keeps the registry denial ahead of the platform one",
			opts:  both,
			query: "fromImage=evil.example.com/app&platform=linux/s390x",
			want:  `registry "evil.example.com" is not allowlisted`,
		},
		{name: "no list leaves the platform alone", opts: platformAllowlist(), query: from + "&platform=plan9/mips"},
		{name: "no list leaves a repeated platform alone", opts: platformAllowlist(), query: from + "&platform=a&Platform=b"},
		{name: "an empty list leaves the platform alone", opts: ImagePullOptions{AllowAllRegistries: true, AllowedPlatforms: []string{}}, query: "platform=nonsense"},
		{
			name:  "a list with no readable entry denies every named platform",
			opts:  platformAllowlist("arm64"),
			query: from + "&platform=linux/arm64",
			want:  platformNotListed,
		},
		{
			name:  "Podman puts an i386 variant back",
			opts:  ImagePullOptions{PodmanUpstream: true, AllowedRegistries: []string{"ghcr.io"}, AllowedPlatforms: []string{"linux/386"}},
			query: from + "&platform=linux/i386/v2",
			want:  `"linux/386/v2" is not allowlisted`,
		},
		{name: "dockerd drops an i386 variant", opts: platformAllowlist("linux/386"), query: from + "&platform=linux/i386/v2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			platformVerdict(t, tt.opts, "/images/create", tt.query, tt.want)
		})
	}
}

func TestLibpodImagePullAllowedPlatforms(t *testing.T) {
	both := platformAllowlist("linux/amd64", "linux/arm64")
	const ref = "reference=ghcr.io/acme/app"

	tests := []struct {
		name  string
		opts  ImagePullOptions
		query string
		want  string
	}{
		{name: "allows a listed platform", opts: both, query: ref + "&OS=linux&Arch=amd64"},
		{name: "allows the remote client spelling", opts: both, query: ref + "&os=linux&arch=arm64"},
		{name: "allows the remote client's empty parameters", opts: both, query: ref + "&os=&arch=&variant="},
		{name: "allows a request that names no platform", opts: both, query: ref},
		{name: "allows case and alias spellings", opts: both, query: ref + "&OS=Linux&Arch=AARCH64"},
		{name: "allows the default variant", opts: both, query: ref + "&OS=linux&Arch=arm64&Variant=v8"},
		{name: "denies an unlisted architecture", opts: both, query: ref + "&OS=linux&Arch=s390x", want: platformNotListed},
		{name: "denies an unlisted OS", opts: both, query: ref + "&os=freebsd&arch=amd64", want: platformNotListed},
		{name: "denies an unlisted variant", opts: both, query: ref + "&OS=linux&Arch=amd64&Variant=v3", want: platformNotListed},
		{name: "allows bare arm as v7", opts: platformAllowlist("linux/arm/v7"), query: ref + "&OS=linux&Arch=arm"},
		{name: "denies bare arm under an arm/v6 entry", opts: platformAllowlist("linux/arm/v6"), query: ref + "&OS=linux&Arch=arm", want: platformNotListed},
		{name: "allows a listed variant", opts: platformAllowlist("linux/arm/v6"), query: ref + "&OS=linux&Arch=arm&Variant=v6"},
		{name: "denies an OS alone", opts: both, query: ref + "&OS=linux", want: platformPartial},
		{name: "denies an architecture alone", opts: both, query: ref + "&Arch=amd64", want: platformPartial},
		{name: "denies a variant alone", opts: both, query: ref + "&Variant=v8", want: platformPartial},
		{name: "denies a missing OS", opts: both, query: ref + "&arch=arm64&variant=v8&os=", want: platformPartial},
		{name: "denies a missing architecture", opts: both, query: ref + "&OS=linux&Variant=v8", want: "name OS and Arch"},
		{name: "denies a slash in the OS", opts: both, query: ref + "&OS=linux/amd64&Arch=amd64", want: platformUnreadab},
		{name: "denies a slash in the architecture", opts: platformAllowlist("linux/arm"), query: ref + "&OS=linux&Arch=arm/v6", want: platformUnreadab},
		{name: "denies a slash in the variant", opts: both, query: ref + "&OS=linux&Arch=arm64&Variant=v8/x", want: platformUnreadab},
		{name: "denies an OS option", opts: both, query: ref + "&OS=linux(1)&Arch=amd64", want: platformUnreadab},
		{name: "denies a padded value", opts: both, query: ref + "&OS=linux&Arch=amd64%20", want: platformUnreadab},
		{name: "denies a repeated Arch", opts: both, query: ref + "&OS=linux&Arch=amd64&Arch=s390x", want: platformAmbiguous + "Arch"},
		{name: "denies both spellings of OS", opts: both, query: ref + "&OS=linux&os=windows&Arch=amd64", want: platformAmbiguous + "OS"},
		{name: "denies both spellings of Variant", opts: both, query: ref + "&OS=linux&Arch=amd64&variant=&Variant=v3", want: platformAmbiguous + "Variant"},
		{name: "denies an odd spelling", opts: both, query: ref + "&OS=linux&ARCH=amd64", want: platformAmbiguous + "Arch"},
		{name: "denies a folded spelling", opts: both, query: ref + "&o%C5%BF=linux&Arch=amd64", want: platformAmbiguous + "OS"},
		{
			name:  "checks the platform when every registry is allowed",
			opts:  ImagePullOptions{AllowAllRegistries: true, AllowedPlatforms: []string{"linux/amd64"}},
			query: "reference=busybox&OS=linux&Arch=s390x",
			want:  platformNotListed,
		},
		{
			name:  "keeps the registry denial ahead of the platform one",
			opts:  both,
			query: "reference=evil.example.com/app&OS=linux&Arch=s390x",
			want:  `registry "evil.example.com" is not allowlisted`,
		},
		{name: "keeps the missing reference denial", opts: both, query: "OS=linux&Arch=s390x", want: "no reference parameter"},
		{name: "no list leaves a partial platform alone", opts: platformAllowlist(), query: ref + "&Arch=s390x"},
		{name: "no list leaves a repeated platform alone", opts: platformAllowlist(), query: ref + "&OS=a&os=b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			platformVerdict(t, tt.opts, "/libpod/images/pull", tt.query, tt.want)
		})
	}
}

// A denial must not repeat a value of any length back to the client and into
// the audit log.
func TestImagePullPlatformDenialIsBounded(t *testing.T) {
	long := strings.Repeat("a", 4096)
	policy := newImagePullPolicy(platformAllowlist("linux/amd64"))
	for _, query := range []string{"platform=" + long, "platform=linux/" + long} {
		req := httptest.NewRequest(http.MethodPost, "/images/create?fromImage=ghcr.io/a/b&"+query, nil)
		reason, err := policy.inspect(nil, req, "/images/create")
		if err != nil || reason == "" || len(reason) > 256 {
			t.Fatalf("reason length = %d, err = %v", len(reason), err)
		}
	}
}
