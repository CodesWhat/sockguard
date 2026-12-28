package filter

import (
	"archive/tar"
	"bufio"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/queryparam"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

const maxContainerArchiveBodyBytes = 512 << 20 // 512 MiB

// ContainerArchiveOptions configures request-body/query inspection for
// PUT /containers/{id}/archive.
type ContainerArchiveOptions struct {
	AllowedPaths       []string
	AllowSetID         bool
	AllowDeviceNodes   bool
	AllowEscapingLinks bool
}

type containerArchivePolicy struct {
	allowedPaths []string
	// restrictPaths records that the operator configured an allowed_paths
	// list at all. Entries that fail to normalize are dropped from
	// allowedPaths, so an all-invalid list leaves it empty; without this flag
	// that would read as "no restriction" and grant every destination.
	restrictPaths      bool
	allowSetID         bool
	allowDeviceNodes   bool
	allowEscapingLinks bool
	io                 ioDeps
}

func newContainerArchivePolicy(opts ContainerArchiveOptions) containerArchivePolicy {
	return containerArchivePolicy{
		allowedPaths:       normalizeContainerArchiveAllowedPaths(opts.AllowedPaths),
		restrictPaths:      len(opts.AllowedPaths) > 0,
		allowSetID:         opts.AllowSetID,
		allowDeviceNodes:   opts.AllowDeviceNodes,
		allowEscapingLinks: opts.AllowEscapingLinks,
		io:                 defaultIODeps(),
	}
}

func (p containerArchivePolicy) inspect(_ *slog.Logger, r *http.Request, normalizedPath string) (string, error) {
	if hookOf(http.MethodPut, normalizedPath) != route.HookContainerArchive || r.Body == nil {
		return "", nil
	}
	if p.io.CreateTempFile == nil {
		p.io = defaultIODeps()
	}

	// `path` and `rename` are read through queryparam. Moby reads the first
	// `path` under the exact key and has no `rename`, and Podman's
	// compat.Archive decodes both with gorilla/schema, which folds the key's
	// case and keeps the last value. Only one value under the documented
	// spelling reads the same to both.
	query := logging.RequestQuery(r)
	targetValue, targetFound, targetOK := queryparam.Scalar(query, "path")
	switch {
	case !targetOK:
		return ambiguousQueryReason("container archive", "path"), nil
	case !targetFound || targetValue == "":
		return "container archive denied: target path is required", nil
	}

	renameValue, _, renameOK := queryparam.Scalar(query, "rename")
	if !renameOK || renameValue != "" {
		// Podman passes rename through to Buildah, which rewrites tar header
		// names after this inspector would otherwise validate them. A rename
		// can therefore change a safe relative symlink into one that escapes
		// the approved target subtree. Refuse the transformation rather than
		// claiming the original-header inspection covers it.
		return "container archive denied: rename query is not allowed", nil
	}

	targetPath, ok := normalizeContainerArchiveTargetPath(targetValue)
	if !ok {
		return "container archive denied: target path must stay within the container path", nil
	}
	if p.restrictPaths && !strings.HasPrefix(targetValue, "/") {
		// Podman resolves a relative archive target against the container's
		// configured WorkingDir, not against the container root. Without a
		// daemon lookup there is no sound way to compare that effective path
		// with a root-relative allowed_paths entry, so treat it as
		// unallowlisted. Normalize first so traversal keeps its sharper denial.
		return fmt.Sprintf("container archive denied: target path %q is not allowlisted", targetPath), nil
	}
	if !p.targetPathAllowed(targetPath) {
		return fmt.Sprintf("container archive denied: target path %q is not allowlisted", targetPath), nil
	}

	spool, size, err := p.io.spoolRequestBodyForInspection(r, "sockguard-container-archive-", maxContainerArchiveBodyBytes)
	if err != nil {
		if isBodyTooLargeError(err) {
			return "", newRequestRejectionError(http.StatusRequestEntityTooLarge, fmt.Sprintf("container archive denied: request body exceeds %d byte limit", maxContainerArchiveBodyBytes))
		}
		return "", err
	}
	if spool == nil || size == 0 {
		return "", nil
	}

	denyReason, err := p.inspectContainerArchiveTar(spool.file)
	if err != nil {
		return "", fmt.Errorf("inspect archive body: %w", err)
	}
	return denyReason, nil
}

// isContainerArchivePath matches the copy-into-container route on BOTH of
// Podman's spellings — Docker-compat "/containers/{id}/archive" and
// libpod-native "/libpod/containers/{id}/archive". It is the one place in
// this package where a single predicate deliberately spans both API families,
// and that is safe here for a reason that does not generalize: Podman v5.8.1
// registers the two paths on the identical compat.Archive handler
// (pkg/api/server/register_archive.go lines 88 and 172, both
// `.Methods(http.MethodGet, http.MethodPut, http.MethodHead)`), so the `path`
// query parameter and the tar request body are not merely similar, they are
// the same code reading the same wire format. There is no second body shape
// for containerArchivePolicy to get wrong, so forking a libpod twin would
// have bought nothing but another list to forget to update.
func isContainerArchivePath(normalizedPath string) bool {
	_, ok := containerSubresourcePath(normalizedPath, "archive")
	return ok
}

func normalizeContainerArchiveTargetPath(value string) (string, bool) {
	if value == "" {
		return "", true
	}
	cleaned := path.Clean(strings.TrimLeft(value, "/"))
	if cleaned == "." || cleaned == "" {
		return ".", true
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", false
	}
	return cleaned, true
}

func normalizeContainerArchiveRelativePath(value string) (string, bool) {
	if strings.HasPrefix(value, "/") {
		return "", false
	}
	cleaned := path.Clean(value)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", false
	}
	return cleaned, true
}

func (p containerArchivePolicy) inspectContainerArchiveTar(reader io.Reader) (string, error) {
	br := bufio.NewReaderSize(reader, 512)
	// The daemon auto-detects and decompresses the archive, so a body that is
	// a valid tar and a valid compressed stream at once would be scanned as the
	// tar while the engine extracts the compressed payload. Refuse a compressed
	// body: the common PUT archive client (docker cp, podman cp) sends plain tar.
	if magic, err := br.Peek(8); err == nil && hasBuildContextCompressionMagic(magic) {
		return "container archive denied: the archive is compressed and cannot be inspected; send an uncompressed tar", nil
	}
	tr := tar.NewReader(br)
	links := containerArchiveLinks{seen: make(map[uint64]struct{})}
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return "", nil
		}
		if err != nil {
			return "", fmt.Errorf("read tar entry: %w", err)
		}

		denyReason := p.denyReasonForContainerArchiveEntry(header)
		if denyReason != "" {
			return denyReason, nil
		}
		if !p.allowEscapingLinks {
			if denyReason := links.denyReason(header); denyReason != "" {
				return denyReason, nil
			}
		}
	}
}

// containerArchiveLinks remembers the symlinks an archive has written so far.
// Whether a relative symlink stays inside the archive depends on the directory
// it lands in, so a link that ends up somewhere other than its entry name says
// can't be judged by that name. Two things move one: a hard link, which gives
// the same symlink a second place, and an entry written through a symlinked
// directory. seen holds buildContextPathHash values, and a collision can only
// add a refusal.
type containerArchiveLinks struct {
	seen map[uint64]struct{}
	full bool
}

func (l *containerArchiveLinks) has(hash uint64) bool {
	_, ok := l.seen[hash]
	return ok
}

func (l *containerArchiveLinks) denyReason(header *tar.Header) string {
	if header.Typeflag != tar.TypeSymlink && header.Typeflag != tar.TypeLink {
		return ""
	}
	// Spaces stay: the engines keep them, so "dir " and "dir" are two names.
	name := buildContextEntryName(header.Name)
	if header.Typeflag == tar.TypeLink {
		target := buildContextEntryName(header.Linkname)
		if l.has(buildContextPathHash(target)) || buildContextPathAncestors(target, l.has) {
			return fmt.Sprintf("container archive denied: hardlink %q points at or through a symlink", header.Name)
		}
		if l.full {
			return fmt.Sprintf("container archive denied: hardlink %q may point at one of more than %d symlinks", header.Name, maxTrackedBuildContextLinks)
		}
		return ""
	}
	if buildContextPathAncestors(name, l.has) {
		return fmt.Sprintf("container archive denied: symlink %q is written through a symlink", header.Name)
	}
	if l.full && strings.Contains(name, "/") {
		return fmt.Sprintf("container archive denied: symlink %q may be written through one of more than %d symlinks", header.Name, maxTrackedBuildContextLinks)
	}
	if climbsAfterName(header.Linkname) {
		return fmt.Sprintf("container archive denied: symlink %q has a target that goes up after naming a directory", header.Name)
	}
	if len(l.seen) >= maxTrackedBuildContextLinks {
		l.full = true
		return ""
	}
	l.seen[buildContextPathHash(name)] = struct{}{}
	return ""
}

// climbsAfterName reports whether target has a ".." after a named component,
// as in dir/../file. If dir is a symlink, that goes up from wherever it leads,
// which path.Clean can't see.
func climbsAfterName(target string) bool {
	named := false
	for _, component := range strings.Split(target, "/") {
		switch component {
		case "", ".":
		case "..":
			if named {
				return true
			}
		default:
			named = true
		}
	}
	return false
}

func (p containerArchivePolicy) denyReasonForContainerArchiveEntry(header *tar.Header) string {
	if header == nil {
		return ""
	}

	entryPath, ok := normalizeContainerArchiveEntryPath(header.Name)
	if !ok {
		return fmt.Sprintf("container archive denied: tar entry %q must be relative and stay within the archive", header.Name)
	}

	// An entry whose name cleans to the archive root ("." via ".", "./" or
	// "a/.."), if it isn't a directory, replaces the target directory with
	// whatever it is. Buildah's copier.Put follows a symlink there, so a
	// symlink named "." turns the target into a link out of the approved path.
	if entryPath == "." && header.Typeflag != tar.TypeDir {
		return fmt.Sprintf("container archive denied: tar entry %q replaces the target directory", header.Name)
	}

	if !p.allowSetID && header.Mode&0o6000 != 0 {
		return fmt.Sprintf("container archive denied: tar entry %q sets setuid/setgid bits", header.Name)
	}

	switch header.Typeflag {
	case tar.TypeChar, tar.TypeBlock:
		if !p.allowDeviceNodes {
			return fmt.Sprintf("container archive denied: tar entry %q is a device node", header.Name)
		}
	case tar.TypeSymlink:
		if !p.allowEscapingLinks && !containerArchiveSymlinkTargetIsSafe(entryPath, header.Linkname) {
			return fmt.Sprintf("container archive denied: symlink %q escapes the archive", header.Name)
		}
	case tar.TypeLink:
		if !p.allowEscapingLinks && !containerArchiveHardlinkTargetIsSafe(header.Linkname) {
			return fmt.Sprintf("container archive denied: hardlink %q escapes the archive", header.Name)
		}
	}

	return ""
}

func normalizeContainerArchiveEntryPath(value string) (string, bool) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || strings.HasPrefix(trimmed, "/") {
		return "", false
	}
	cleaned := path.Clean(trimmed)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", false
	}
	return cleaned, true
}

func normalizeContainerArchiveAllowedPaths(values []string) []string {
	allowed := make([]string, 0, len(values))
	for _, value := range values {
		normalized, ok := normalizeContainerArchiveAllowedPath(value)
		if !ok || containerArchivePathInList(normalized, allowed) {
			continue
		}
		allowed = append(allowed, normalized)
	}
	return allowed
}

func normalizeContainerArchiveAllowedPath(value string) (string, bool) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", false
	}
	trimmed = strings.TrimPrefix(path.Clean(trimmed), "/")
	return normalizeContainerArchiveRelativePath(trimmed)
}

// ValidContainerArchiveAllowedPath reports whether an
// request_body.container_archive.allowed_paths entry normalizes to a usable
// container path. Config validation uses it so an unusable entry is rejected
// at startup and reload instead of being silently dropped.
func ValidContainerArchiveAllowedPath(value string) bool {
	_, ok := normalizeContainerArchiveAllowedPath(value)
	return ok
}

func (p containerArchivePolicy) targetPathAllowed(targetPath string) bool {
	if !p.restrictPaths {
		return true
	}
	return containerArchivePathInList(targetPath, p.allowedPaths)
}

func containerArchivePathInList(targetPath string, allowedPaths []string) bool {
	for _, allowed := range allowedPaths {
		if allowed == "." || targetPath == allowed || strings.HasPrefix(targetPath, allowed+"/") {
			return true
		}
	}
	return false
}

func containerArchiveSymlinkTargetIsSafe(entryPath string, linkName string) bool {
	trimmed := strings.TrimSpace(linkName)
	if trimmed == "" || strings.HasPrefix(trimmed, "/") {
		return trimmed == ""
	}

	combined := trimmed
	if dir := path.Dir(entryPath); dir != "." {
		combined = path.Join(dir, trimmed)
	}
	_, ok := normalizeContainerArchiveEntryPath(combined)
	return ok
}

func containerArchiveHardlinkTargetIsSafe(linkName string) bool {
	trimmed := strings.TrimSpace(linkName)
	if trimmed == "" {
		return true
	}
	_, ok := normalizeContainerArchiveEntryPath(trimmed)
	return ok
}

func (io_ ioDeps) spoolRequestBodyForInspection(r *http.Request, prefix string, maxBytes int64) (*spooledRequestBody, int64, error) {
	if r == nil || r.Body == nil {
		return nil, 0, nil
	}
	// A body declared over the limit is refused unread and left open. Warn and
	// audit forward a refused request, so it still has to carry what the
	// client sent; see spoolRequestBodyToTempFile.
	if r.ContentLength > maxBytes {
		return nil, 0, &bodyTooLargeError{limit: maxBytes}
	}

	spool, size, err := io_.spoolRequestBodyToTempFile(r, prefix, maxBytes)
	if err != nil {
		return nil, 0, err
	}
	if spool.tooLarge {
		return nil, size, &bodyTooLargeError{limit: maxBytes}
	}
	return spool, size, nil
}
