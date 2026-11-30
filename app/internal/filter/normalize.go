package filter

import (
	"path"
	"slices"
	"strings"
)

// normalizeBindMount cleans an absolute bind-mount source path. It returns the
// cleaned absolute path and true when the input is non-empty and rooted at
// "/"; otherwise it returns "", false. The helper is shared by the
// container/exec, service, and plugin inspectors because all three reject
// relative bind sources for the same reason — they would resolve against the
// proxy's filesystem, not the client's.
func normalizeBindMount(value string) (string, bool) {
	if value == "" || !strings.HasPrefix(value, "/") {
		return "", false
	}
	return path.Clean(value), true
}

// hostMountPathAllowed authorizes the exact path configured by the operator.
// The engine resolves it in its own filesystem, potentially after admission,
// so the configured path and its ancestors must remain under operator control.
func hostMountPathAllowed(source string, allowed []string) bool {
	return IsCanonicalHostMountPath(source) && slices.Contains(allowed, source)
}

// IsCanonicalHostMountPath reports whether a mount path is an absolute POSIX
// path in the exact form used by host mount authorization.
func IsCanonicalHostMountPath(source string) bool {
	return strings.HasPrefix(source, "/") && path.Clean(source) == source
}

func compileHostMountGrants(paths []string) []string {
	grants := make([]string, 0, len(paths))
	for _, source := range paths {
		if IsCanonicalHostMountPath(source) && !slices.Contains(grants, source) {
			grants = append(grants, source)
		}
	}
	return grants
}
