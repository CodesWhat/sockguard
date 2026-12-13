package apipath

import (
	"path"
	"strings"
)

// NormalizePath canonicalizes a request path into the form policy rules are
// matched against: it resolves "." and ".." segments and collapses redundant
// slashes (path.Clean), then strips a leading Docker or Podman API version
// prefix.
//
// It deliberately does NOT percent-decode. The path it receives is r.URL.Path,
// which net/http's request parser has already decoded exactly once — the same
// single decode the Docker daemon's request parser applies. Decoding again
// would let sockguard resolve an escape the daemon leaves literal: a
// double-encoded "%252e", for instance, would become a "." segment that
// path.Clean collapses for sockguard while the daemon still routes it as a
// real path segment, so the two would disagree on which endpoint the request
// targets. internal/filter's evaluateRequestPolicy handles Podman's
// UseEncodedPath exception for the image-SCP route before policy matching.
func NormalizePath(p string) string {
	if p == "" {
		return ""
	}
	return StripVersionPrefix(CanonicalizePath(p))
}

// CanonicalizePath resolves "." / ".." segments and collapses redundant
// slashes via path.Clean, fronted by the allocation-free pathNeedsClean fast
// path. It does not percent-decode — see NormalizePath for why.
func CanonicalizePath(p string) string {
	if pathNeedsClean(p) {
		p = path.Clean(p)
	}
	return p
}

// pathNeedsClean is a zero-allocation fast path in front of path.Clean so
// the overwhelmingly common case — paths that are already clean, like
// `/containers/json` or `/v1.45/_ping` — skips Clean's string allocation
// entirely. `BenchmarkNormalizePath/bare` and `/clean` report 0 B/op when
// this guard returns false; calling path.Clean unconditionally made that
// ~200ns and added two heap allocations per request. We only return true
// when the path actually has a trailing slash, a doubled slash, or a `.`
// or `..` segment — exactly the cases Clean would change.
func pathNeedsClean(p string) bool {
	if p == "/" {
		return false
	}
	if len(p) > 1 && p[len(p)-1] == '/' {
		return true
	}

	absolutePath := strings.HasPrefix(p, "/")
	hasNormalSegment := false
	segmentStart := 0
	for i := 0; i < len(p); i++ {
		if p[i] != '/' {
			continue
		}

		needsClean, normalSegment := pathSegmentNeedsClean(p, segmentStart, i, absolutePath, hasNormalSegment, true)
		if needsClean {
			return true
		}
		hasNormalSegment = hasNormalSegment || normalSegment
		segmentStart = i + 1
	}

	needsClean, _ := pathSegmentNeedsClean(p, segmentStart, len(p), absolutePath, hasNormalSegment, false)
	return needsClean
}

func pathSegmentNeedsClean(p string, start, end int, absolutePath, hasNormalSegment, hasMoreSegments bool) (needsClean bool, normalSegment bool) {
	if end == start {
		return start != 0, false
	}

	segmentLen := end - start
	if segmentLen == 1 && p[start] == '.' {
		// WHY: A lone relative "." is already clean because path.Clean(".") == ".".
		// Only dotted segments that would collapse with surrounding path context
		// should take the allocation-heavy Clean path.
		if start == 0 && !absolutePath && !hasMoreSegments {
			return false, false
		}
		return true, false
	}
	if segmentLen == 2 && p[start] == '.' && p[start+1] == '.' {
		return absolutePath || hasNormalSegment, false
	}

	return false, true
}

// StripVersionPrefix removes a leading API version prefix, returning the
// path from the first slash after the version. Uses a hand-rolled byte loop
// so the common case (no prefix) avoids regexp overhead and allocation
// entirely.
//
// Docker's own router only accepts /vN or /vN.N (a single optional minor
// component, digits and a dot only). Podman's libpod bindings send the
// daemon's full three-part semver, e.g. /v5.0.0/libpod/containers/json
// (#148), and its API server registers versioned routes with the regex
// `[0-9][0-9A-Za-z.-]*` (see moby/moby vendor of containers/podman's
// pkg/api/server VersionedPath), which also admits prerelease/build
// suffixes like /v5.8.1-dev/ and /v5.8.1-rc1/. sockguard mirrors that exact
// character class — first char after "v" a digit, then any run of
// [0-9A-Za-z.-] — so its policy view of a path stays byte-identical to
// Podman's own routing view. A wider or narrower class would leave some
// versioned libpod paths unstripped, falling through to a catch-all rule
// with rule matching, body inspection, ownership, visibility and redaction
// all skipped.
func StripVersionPrefix(p string) string {
	// Minimum version prefix is /vN/ (4 chars). Docker and Podman both use
	// lowercase 'v' only.
	if len(p) < 4 || p[0] != '/' {
		return p
	}
	i := versionSegmentEnd(p, 1)
	// Must end with /
	if i < 0 || i >= len(p) || p[i] != '/' {
		return p
	}
	return p[i:]
}

// IsVersionSegment reports whether segment, one path segment with no slashes
// such as "v1.45" or "v5.8.1-dev", is a daemon API version prefix. It is the
// same class StripVersionPrefix strips, for callers that split a path into
// segments themselves.
func IsVersionSegment(segment string) bool {
	return versionSegmentEnd(segment, 0) == len(segment)
}

// versionSegmentEnd returns the index just past the version segment that
// starts at s[start] ("v", a digit, then [0-9A-Za-z.-]*), or -1 when none
// starts there.
func versionSegmentEnd(s string, start int) int {
	if start+1 >= len(s) || s[start] != 'v' {
		return -1
	}
	i := start + 1
	// First character after "v" must be a digit.
	if s[i] < '0' || s[i] > '9' {
		return -1
	}
	i++
	// Consume the rest of Podman's VersionedPath class: [0-9A-Za-z.-]*.
	for i < len(s) {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '.' || c == '-' {
			i++
			continue
		}
		break
	}
	return i
}

// HasVersionPrefix reports whether p begins with a daemon API version prefix
// (e.g. "/v1.45/") that NormalizePath strips before rule matching. A rule
// pattern carrying such a prefix can never match real traffic — the request
// path is normalized first — so it is almost always an authoring mistake worth
// flagging.
func HasVersionPrefix(p string) bool {
	return StripVersionPrefix(p) != p
}

// NormalizePodmanRoutePath keeps the trailing slash that gorilla/mux includes
// in route matching while applying the same API-version and clean-path rules
// used for policy paths. A trailing slash is security-significant for Podman's
// anchored push/tag/untag routes: .../push/ misses the earlier action route and
// falls through to the later image-SCP catch-all.
//
// internal/filter's rule evaluator and the ownership middleware both have to
// compute the same route view, so it is exported rather than kept private to
// either. NormalizePath is not a substitute: path.Clean strips the trailing
// slash, so a caller using it reads POST /libpod/images/scp/victim/push/ as a
// push of an image named "scp/victim" while the daemon routes it as an SCP of
// "victim/push/".
//
// This is the only path shape rule matching ever sees with a trailing slash,
// and every matcher kind treats that slash as a real, empty final segment.
// See internal/filter's matchGlobSegments for why the segment walker has to
// agree with the regex there rather than absorb the slash.
func NormalizePodmanRoutePath(p string) string {
	hasTrailingSlash := len(p) > 1 && strings.HasSuffix(p, "/")
	normalized := NormalizePath(p)
	if hasTrailingSlash && normalized != "/" && !strings.HasSuffix(normalized, "/") {
		normalized += "/"
	}
	return normalized
}

// PinIdentifier rewrites a request path so the segment that selects a resource
// carries id instead of the mutable name the client sent. prefix is the
// normalized route prefix that precedes the identifier ("/containers/") and
// identifier is the name extracted from the normalized path. Anything after the
// identifier (the action suffix) is kept. A leading API version prefix is kept
// too.
//
// The result is built from the canonical path, so a request that reached policy
// through dot segments or doubled slashes is forwarded in the form that was
// authorized. ok is false when the path does not have the expected shape, which
// callers treat as a refusal.
func PinIdentifier(p, prefix, identifier, id string) (string, bool) {
	if identifier == "" || id == "" || prefix == "" {
		return "", false
	}
	canonical := CanonicalizePath(p)
	norm := StripVersionPrefix(canonical)
	version := canonical[:len(canonical)-len(norm)]
	rest, found := strings.CutPrefix(norm, prefix)
	if !found {
		return "", false
	}
	tail, found := strings.CutPrefix(rest, identifier)
	if !found || (tail != "" && tail[0] != '/') {
		return "", false
	}
	return version + prefix + id + tail, true
}

// VersionPrefixMajorMinor reads the Docker API version prefix off a raw
// request path. It canonicalizes the path first, so the version it reports is
// the one StripVersionPrefix removes. present is false when the path carries no
// version prefix (the daemon then serves its own current version). ok is false
// when a prefix is present but is not a plain "vMAJOR", "vMAJOR.MINOR" or
// "vMAJOR.MINOR.PATCH" of digits, so callers can fail closed on a version they
// cannot compare. Docker accepts a numeric patch and compares 1.44.0 as equal
// to 1.44, so the patch is checked but not returned.
func VersionPrefixMajorMinor(rawPath string) (major, minor int, present, ok bool) {
	p := CanonicalizePath(rawPath)
	stripped := StripVersionPrefix(p)
	if stripped == p {
		return 0, 0, false, true
	}
	version := strings.TrimPrefix(p[:len(p)-len(stripped)], "/v")
	version = strings.TrimSuffix(version, "/")
	majorStr, minorStr, hasMinor := strings.Cut(version, ".")
	minorStr, patchStr, hasPatch := strings.Cut(minorStr, ".")
	major, ok = parseVersionPart(majorStr)
	if !ok {
		return 0, 0, true, false
	}
	if hasMinor {
		if minor, ok = parseVersionPart(minorStr); !ok {
			return 0, 0, true, false
		}
	}
	if hasPatch {
		if _, ok = parseVersionPart(patchStr); !ok {
			return 0, 0, true, false
		}
	}
	return major, minor, true, true
}

func parseVersionPart(s string) (int, bool) {
	if s == "" || len(s) > 4 {
		return 0, false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n, true
}
