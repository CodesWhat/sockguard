package route

import "strings"

// LibpodRoot is the path segment Podman prepends to its native API routes.
const LibpodRoot = "/libpod"

// LibpodPathPrefix is LibpodRoot with the trailing slash, so a bare "/libpod"
// and a "/libpodx/..." path never match it.
const LibpodPathPrefix = LibpodRoot + "/"

// IsLibpodPath reports whether a normalized path is under Podman's native
// libpod namespace. It is the one prefix check. For a path the table owns the
// answer is Entry.Flavor == FlavorLibpod, and this agrees with it for every row
// (TestIsLibpodPathMatchesFlavor); the function exists for the paths the table
// has no row for, which the fail-closed readings still have to place.
//
// It takes the canonical view (apipath.NormalizePath) and does no cleaning, so
// a literal "/libpod/../containers/create" must be normalized first.
func IsLibpodPath(normPath string) bool {
	return strings.HasPrefix(normPath, LibpodPathPrefix)
}

// PodmanNativeDecoder reports whether Podman reads a request as a native libpod
// one, whatever route it matches. It is the one copy of Podman's
// apiutil.IsLibpodRequest, which splits the request URL on "/" and compares the
// third piece with "libpod": the segment after the version in
// /v5.0.0/libpod/..., and the first segment of an image or container name in
// an unversioned /containers/libpod/.... The piece that decides the decoder is
// not always the libpod namespace, so this is not IsLibpodPath.
//
// escapedPath is URL.EscapedPath(), because that is the string Podman splits
// and its router matches: "%6Cibpod" is not "libpod" and "libpod%2Fapp" is one
// piece.
func PodmanNativeDecoder(escapedPath string) bool {
	_, rest, ok := strings.Cut(escapedPath, "/")
	if !ok {
		return false
	}
	_, rest, ok = strings.Cut(rest, "/")
	if !ok {
		return false
	}
	third, _, _ := strings.Cut(rest, "/")
	return third == "libpod"
}
