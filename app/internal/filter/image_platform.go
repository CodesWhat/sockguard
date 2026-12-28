package filter

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/queryparam"
)

// request_body.image_pull.allowed_platforms is checked against what a pull
// request names. The engines read that differently:
//
//   - dockerd (postImagesCreate, daemon/server/router/image/image_routes.go,
//     moby docker-v29.10.2 and master at 3c8b0c1) reads the first `platform`
//     under the exact key from API 1.32, treats an empty one as none, and
//     parses it with containerd platforms.Parse (v1.0.0-rc.5). It does so
//     before it splits into pull and import, so both carry it. A lone OS or
//     architecture is completed from the daemon's host.
//   - Podman's compat handler (CreateImageFromImage and CreateImageFromSrc,
//     pkg/api/handlers/compat/images.go, v5.8.6 and v6.2.1) splits
//     `platform` on "/" into OS, architecture and variant, so `arm64` alone
//     is an OS there.
//   - Podman's native ImagesPull (pkg/api/handlers/libpod/images_pull.go,
//     v5.8.6 and v6.2.1) reads `OS`, `Arch` and `Variant` through
//     gorilla/schema, which takes any letter case and the last value. Its
//     remote client sends them lower-cased, and empty when unset
//     (pkg/bindings/images). Neither release has an all-platforms parameter.
//
// Podman then normalises all three with libimage's platform.Normalize
// (containers/common v0.67.1 and v0.70.0), which calls containerd's.

// containerd's osRe and specifierRe (platforms.go, v1.0.0-rc.5).
var (
	platformOSPattern        = regexp.MustCompile(`^([A-Za-z0-9_-]+)(?:\(([A-Za-z0-9_.%-]*)((?:\+[A-Za-z0-9_.%-]+)*)\))?$`)
	platformComponentPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
)

type imagePlatform struct {
	os, arch, variant string
}

func (p imagePlatform) String() string {
	return path.Join(p.os, p.arch, p.variant)
}

// splitImagePlatform reads an os/arch[/variant] specifier as containerd's
// Parse does, leaving the parts as written and the OS options dropped. The
// options (`windows(10.0.17763)`) pick a build of the same OS and
// architecture. A specifier Parse would complete from its host, a lone OS or
// architecture, is refused.
func splitImagePlatform(specifier string) (osName, arch, variant string, ok bool) {
	parts := strings.SplitN(specifier, "/", 4)
	if len(parts) != 2 && len(parts) != 3 {
		return "", "", "", false
	}
	match := platformOSPattern.FindStringSubmatch(parts[0])
	if match == nil {
		return "", "", "", false
	}
	// Parse percent-decodes the options and fails on a broken escape.
	if _, err := url.PathUnescape(match[2] + match[3]); err != nil {
		return "", "", "", false
	}
	for _, part := range parts[1:] {
		if !platformComponentPattern.MatchString(part) {
			return "", "", "", false
		}
	}
	if len(parts) == 3 {
		variant = parts[2]
	}
	return match[1], parts[1], variant, true
}

// normalizeImagePlatform is containerd's platforms.Normalize (database.go,
// normalizeOS and normalizeArch) for a platform with every part it needs: the
// arm default is spelled v7, and the arm64 and amd64 defaults are left empty.
func normalizeImagePlatform(osName, arch, variant string) imagePlatform {
	osName = strings.ToLower(osName)
	if osName == "macos" {
		osName = "darwin"
	}
	arch, variant = normalizeImageArch(arch, variant)
	return imagePlatform{os: osName, arch: arch, variant: variant}
}

func normalizeImageArch(arch, variant string) (string, string) {
	arch, variant = strings.ToLower(arch), strings.ToLower(variant)
	switch arch {
	case "i386":
		return "386", ""
	case "x86_64", "x86-64", "amd64":
		if variant == "v1" {
			variant = ""
		}
		return "amd64", variant
	case "aarch64", "arm64":
		switch variant {
		case "8", "v8", "v8.0":
			variant = ""
		case "9", "9.0", "v9.0":
			variant = "v9"
		}
		return "arm64", variant
	case "armhf":
		return "arm", "v7"
	case "armel":
		return "arm", "v6"
	case "arm":
		switch variant {
		case "", "7":
			variant = "v7"
		case "5", "6", "8":
			variant = "v" + variant
		}
	}
	return arch, variant
}

// parseAllowedPlatform reads one allowed_platforms entry. It has to name an
// OS and an architecture, and OS options are refused: they're dropped from a
// request, so an entry carrying one would allow more than it says.
func parseAllowedPlatform(entry string) (imagePlatform, bool) {
	osName, arch, variant, ok := splitImagePlatform(entry)
	if !ok || strings.Contains(entry, "(") {
		return imagePlatform{}, false
	}
	return normalizeImagePlatform(osName, arch, variant), true
}

// CanonicalImagePlatform returns the normalised os/arch[/variant] form of an
// allowed_platforms entry, and false when the entry isn't one.
func CanonicalImagePlatform(entry string) (string, bool) {
	platform, ok := parseAllowedPlatform(strings.TrimSpace(entry))
	if !ok {
		return "", false
	}
	return platform.String(), true
}

// denyReasonForPlatformParam checks the `platform` parameter of
// POST /images/create, pull or import.
func (p imagePullPolicy) denyReasonForPlatformParam(query url.Values, subject string) string {
	if !p.restrictPlatforms {
		return ""
	}
	raw, _, ok := queryparam.Scalar(query, "platform")
	if !ok {
		return ambiguousQueryReason(subject, "platform")
	}
	if raw == "" {
		return ""
	}
	osName, arch, variant, ok := splitImagePlatform(raw)
	if !ok {
		return fmt.Sprintf("%s denied: platform %q can't be checked against request_body.image_pull.allowed_platforms: name it as os/arch or os/arch/variant", subject, echoRefusedKey(raw))
	}
	return p.denyReasonForPlatform(osName, arch, variant, subject)
}

// libpodPlatformParam reads one of the native pull's platform parameters
// under the two spellings a real client sends: the documented one and the
// lower-cased one Podman's remote client uses.
func libpodPlatformParam(query url.Values, name string) (value string, ok bool) {
	if value, _, ok = queryparam.Scalar(query, name); ok {
		return value, true
	}
	value, _, ok = queryparam.Scalar(query, strings.ToLower(name))
	return value, ok
}

// denyReasonForLibpodPlatform checks `OS`, `Arch` and `Variant` of
// POST /libpod/images/pull.
//
// Podman fills an OS or architecture the request leaves out from its own
// host, which sockguard can't know, so naming only one of them, or a variant
// without both, is refused. Leaving out only the variant is allowed to the
// same extent `os/arch` is: libimage sets v7 for arm itself, and image/v5's
// WantedPlatforms (platform_matcher.go, v5.39.2 and v5.42.1) doesn't read the
// host's variant once the architecture is named.
func (p imagePullPolicy) denyReasonForLibpodPlatform(query url.Values) string {
	if !p.restrictPlatforms {
		return ""
	}
	osName, ok := libpodPlatformParam(query, "OS")
	if !ok {
		return ambiguousQueryReason(libpodImagePullSubject, "OS")
	}
	arch, ok := libpodPlatformParam(query, "Arch")
	if !ok {
		return ambiguousQueryReason(libpodImagePullSubject, "Arch")
	}
	variant, ok := libpodPlatformParam(query, "Variant")
	if !ok {
		return ambiguousQueryReason(libpodImagePullSubject, "Variant")
	}

	if osName == "" && arch == "" && variant == "" {
		return ""
	}
	if osName == "" || arch == "" {
		return libpodImagePullSubject + " denied: the request names only part of a platform and Podman fills in the rest from its host; name OS and Arch, and Variant when it isn't the architecture's default"
	}
	// libimage joins the three with "/" and parses the result, so a slash or
	// an OS option inside one of them would move the others.
	if !platformComponentPattern.MatchString(osName) || !platformComponentPattern.MatchString(arch) ||
		(variant != "" && !platformComponentPattern.MatchString(variant)) {
		return libpodImagePullSubject + " denied: OS, Arch and Variant can't be checked against request_body.image_pull.allowed_platforms: each has to be a plain name"
	}
	return p.denyReasonForPlatform(osName, arch, variant, libpodImagePullSubject)
}

func (p imagePullPolicy) denyReasonForPlatform(osName, arch, variant, subject string) string {
	// libimage puts the caller's variant back when normalising empties it,
	// then normalises again. It only changes the answer for i386.
	if p.podman && variant != "" {
		normalizedArch, normalizedVariant := normalizeImageArch(arch, variant)
		if normalizedVariant == "" {
			normalizedVariant = variant
		}
		arch, variant = normalizedArch, normalizedVariant
	}
	wanted := normalizeImagePlatform(osName, arch, variant)
	if slices.Contains(p.allowedPlatforms, wanted) {
		return ""
	}
	return fmt.Sprintf("%s denied: platform %q is not allowlisted", subject, echoRefusedKey(wanted.String()))
}
