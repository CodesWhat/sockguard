package filter

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestContainerArchiveDeniesUnsafeTargetPath(t *testing.T) {
	tests := []struct {
		name   string
		target string
	}{
		{name: "parent", target: "../etc"},
		{name: "parent after clean", target: "app/../../etc"},
		{name: "encoded parent", target: "%2e%2e%2fetc"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, "/containers/abc/archive?path="+tt.target, bytes.NewReader(mustContainerArchiveTar(t, containerArchiveTestEntry{name: "app/file.txt", body: "ok"})))

			reason, err := newContainerArchivePolicy(ContainerArchiveOptions{}).inspect(nil, req, NormalizePath(req.URL.Path))
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != "container archive denied: target path must stay within the container path" {
				t.Fatalf("reason = %q", reason)
			}
		})
	}
}

func TestContainerArchiveAllowsAbsoluteContainerTargetPath(t *testing.T) {
	payload := mustContainerArchiveTar(t, containerArchiveTestEntry{name: "file.txt", body: "ok"})
	req := httptest.NewRequest(http.MethodPut, "/containers/abc/archive?path=/app/uploads", bytes.NewReader(payload))

	reason, err := newContainerArchivePolicy(ContainerArchiveOptions{
		AllowedPaths: []string{"/app"},
	}).inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestContainerArchiveTargetQuerySemantics(t *testing.T) {
	payload := mustContainerArchiveTar(t, containerArchiveTestEntry{name: "file.txt", body: "ok"})
	tests := []struct {
		name       string
		query      string
		wantDeny   bool
		wantReason string
	}{
		{
			name:       "missing target",
			wantDeny:   true,
			wantReason: "target path is required",
		},
		{
			name:       "empty target",
			query:      "?path=",
			wantDeny:   true,
			wantReason: "target path is required",
		},
		{
			name:       "case folded unallowlisted target is ambiguous",
			query:      "?Path=/etc",
			wantDeny:   true,
			wantReason: "ambiguous path query",
		},
		{
			name:       "repeated target is ambiguous even when last is unallowlisted",
			query:      "?path=/app&path=/etc",
			wantDeny:   true,
			wantReason: "ambiguous path query",
		},
		{
			name:       "relative target cannot be resolved against an allowlist",
			query:      "?path=app",
			wantDeny:   true,
			wantReason: "is not allowlisted",
		},
		{
			name:       "case variant target keys are ambiguous",
			query:      "?path=/app&Path=/app",
			wantDeny:   true,
			wantReason: "ambiguous path query",
		},
		{
			name:       "trailing space remains part of the target",
			query:      "?path=/app%20",
			wantDeny:   true,
			wantReason: "is not allowlisted",
		},
		{
			name:       "trailing tab remains part of the target",
			query:      "?path=/app%09",
			wantDeny:   true,
			wantReason: "is not allowlisted",
		},
		{
			name:  "exact target is accepted",
			query: "?path=/app",
		},
		{
			// moby reads only the exact key, so it would see no target at all.
			name:       "single case folded target is ambiguous",
			query:      "?Path=/app",
			wantDeny:   true,
			wantReason: "ambiguous path query",
		},
		{
			name:       "repeated target is ambiguous even when last is allowlisted",
			query:      "?path=/etc&path=/app",
			wantDeny:   true,
			wantReason: "ambiguous path query",
		},
	}

	for _, surface := range []struct {
		name string
		path string
	}{
		{name: "docker", path: "/containers/abc/archive"},
		{name: "versioned docker", path: "/v1.45/containers/abc/archive"},
		{name: "libpod", path: "/libpod/containers/abc/archive"},
		{name: "versioned libpod", path: "/v5.0.0/libpod/containers/abc/archive"},
	} {
		for _, tt := range tests {
			t.Run(surface.name+"/"+tt.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPut, surface.path+tt.query, bytes.NewReader(payload))
				reason, err := newContainerArchivePolicy(ContainerArchiveOptions{AllowedPaths: []string{"/app"}}).inspect(nil, req, NormalizePath(req.URL.Path))
				if err != nil {
					t.Fatalf("inspect() error = %v", err)
				}
				if tt.wantDeny {
					if !strings.Contains(reason, tt.wantReason) {
						t.Fatalf("reason = %q, want it to mention %q", reason, tt.wantReason)
					}
					return
				}
				if reason != "" {
					t.Fatalf("reason = %q, want allow", reason)
				}
				forwarded, err := io.ReadAll(req.Body)
				if err != nil {
					t.Fatalf("read replayed body: %v", err)
				}
				if err := req.Body.Close(); err != nil {
					t.Fatalf("close replayed body: %v", err)
				}
				if !bytes.Equal(forwarded, payload) {
					t.Fatal("forwarded body changed after archive inspection")
				}
			})
		}
	}
}

func TestContainerArchiveRenameQueryFailsClosed(t *testing.T) {
	payload := mustContainerArchiveTar(t, containerArchiveTestEntry{
		name: "dir/link",
		link: "../file",
		typ:  tar.TypeSymlink,
	})
	tests := []struct {
		name     string
		rawQuery string
		wantDeny bool
	}{
		{
			name:     "effective rename moves a safe link outside the target subtree",
			rawQuery: "path=/app&rename=" + url.QueryEscape(`{"dir/link":"link"}`),
			wantDeny: true,
		},
		{
			name:     "case folded effective rename is denied",
			rawQuery: "path=/app&Rename=" + url.QueryEscape(`{"dir/link":"link"}`),
			wantDeny: true,
		},
		{
			name:     "repeated rename is ambiguous when last is nonempty",
			rawQuery: "path=/app&rename=&rename=" + url.QueryEscape(`{"dir/link":"link"}`),
			wantDeny: true,
		},
		{
			name:     "case variant rename keys are ambiguous",
			rawQuery: "path=/app&rename=&Rename=",
			wantDeny: true,
		},
		{
			name:     "repeated rename is ambiguous even when last is empty",
			rawQuery: "path=/app&rename=" + url.QueryEscape(`{"dir/link":"link"}`) + "&rename=",
			wantDeny: true,
		},
		{
			name:     "single empty rename is a no-op",
			rawQuery: "path=/app&rename=",
		},
	}

	for _, surface := range []struct {
		name string
		path string
	}{
		{name: "docker", path: "/containers/abc/archive"},
		{name: "versioned docker", path: "/v1.45/containers/abc/archive"},
		{name: "libpod", path: "/libpod/containers/abc/archive"},
		{name: "versioned libpod", path: "/v5.0.0/libpod/containers/abc/archive"},
	} {
		for _, tt := range tests {
			t.Run(surface.name+"/"+tt.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPut, surface.path+"?"+tt.rawQuery, bytes.NewReader(payload))
				reason, err := newContainerArchivePolicy(ContainerArchiveOptions{AllowedPaths: []string{"/app"}}).inspect(nil, req, NormalizePath(req.URL.Path))
				if err != nil {
					t.Fatalf("inspect() error = %v", err)
				}
				if tt.wantDeny {
					if !strings.Contains(reason, "rename query is not allowed") {
						t.Fatalf("reason = %q, want rename denial", reason)
					}
					return
				}
				if reason != "" {
					t.Fatalf("reason = %q, want allow", reason)
				}
				forwarded, err := io.ReadAll(req.Body)
				if err != nil {
					t.Fatalf("read replayed body: %v", err)
				}
				if err := req.Body.Close(); err != nil {
					t.Fatalf("close replayed body: %v", err)
				}
				if !bytes.Equal(forwarded, payload) {
					t.Fatal("forwarded body changed after empty effective rename")
				}
			})
		}
	}
}

// A symlink (or any non-directory entry) whose name is the target directory
// itself replaces that directory. Buildah's copier.Put follows it, so the
// approved path becomes a link out of the archive. A compressed body is
// refused because the engine decompresses it while this scan reads the raw
// bytes.
func TestContainerArchiveDeniesRootReplacementAndCompression(t *testing.T) {
	t.Parallel()
	gzipTar := func(t *testing.T, entries ...containerArchiveTestEntry) []byte {
		t.Helper()
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write(mustContainerArchiveTar(t, entries...)); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	for _, tc := range []struct {
		name string
		body []byte
		want string
	}{
		{name: "symlink named dot", body: mustContainerArchiveTar(t, containerArchiveTestEntry{name: ".", link: "etc", typ: tar.TypeSymlink}), want: `container archive denied: tar entry "." replaces the target directory`},
		{name: "symlink named dot slash", body: mustContainerArchiveTar(t, containerArchiveTestEntry{name: "./", link: "etc", typ: tar.TypeSymlink}), want: `container archive denied: tar entry "./" replaces the target directory`},
		{name: "file cleaning to root", body: mustContainerArchiveTar(t, containerArchiveTestEntry{name: "a/..", body: "x"}), want: `container archive denied: tar entry "a/.." replaces the target directory`},
		{name: "directory named dot is fine", body: mustContainerArchiveTar(t, containerArchiveTestEntry{name: ".", typ: tar.TypeDir}, containerArchiveTestEntry{name: "file", body: "x"}), want: ""},
		{name: "gzip body", body: gzipTar(t, containerArchiveTestEntry{name: "file", body: "x"}), want: "container archive denied: the archive is compressed and cannot be inspected; send an uncompressed tar"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodPut, "/containers/abc/archive?path=app", bytes.NewReader(tc.body))
			reason, err := newContainerArchivePolicy(ContainerArchiveOptions{}).inspect(nil, req, NormalizePath(req.URL.Path))
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tc.want {
				t.Fatalf("reason = %q, want %q", reason, tc.want)
			}
		})
	}
}

func TestContainerArchiveDeniesUnsafeTarEntries(t *testing.T) {
	tests := []struct {
		name       string
		entry      containerArchiveTestEntry
		wantReason string
	}{
		{
			name:       "absolute entry",
			entry:      containerArchiveTestEntry{name: "/etc/passwd", body: "root"},
			wantReason: `container archive denied: tar entry "/etc/passwd" must be relative and stay within the archive`,
		},
		{
			name:       "parent entry",
			entry:      containerArchiveTestEntry{name: "../etc/passwd", body: "root"},
			wantReason: `container archive denied: tar entry "../etc/passwd" must be relative and stay within the archive`,
		},
		{
			name:       "setuid entry",
			entry:      containerArchiveTestEntry{name: "bin/tool", body: "x", mode: 0o4755},
			wantReason: `container archive denied: tar entry "bin/tool" sets setuid/setgid bits`,
		},
		{
			name:       "device node",
			entry:      containerArchiveTestEntry{name: "dev/kvm", typ: tar.TypeChar, mode: 0o600},
			wantReason: `container archive denied: tar entry "dev/kvm" is a device node`,
		},
		{
			name:       "symlink escape",
			entry:      containerArchiveTestEntry{name: "link", link: "../etc/passwd", typ: tar.TypeSymlink},
			wantReason: `container archive denied: symlink "link" escapes the archive`,
		},
		{
			name:       "hardlink escape",
			entry:      containerArchiveTestEntry{name: "link", link: "../etc/passwd", typ: tar.TypeLink},
			wantReason: `container archive denied: hardlink "link" escapes the archive`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, "/containers/abc/archive?path=app", bytes.NewReader(mustContainerArchiveTar(t, tt.entry)))

			reason, err := newContainerArchivePolicy(ContainerArchiveOptions{}).inspect(nil, req, NormalizePath(req.URL.Path))
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.wantReason {
				t.Fatalf("reason = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

// Each link here is safe where its entry name says it is. What matters is where
// it ends up once the engine unpacks the archive.
func TestContainerArchiveFollowsWhereLinksLand(t *testing.T) {
	t.Parallel()
	symlink := func(name, target string) containerArchiveTestEntry {
		return containerArchiveTestEntry{name: name, link: target, typ: tar.TypeSymlink}
	}
	hardlink := func(name, target string) containerArchiveTestEntry {
		return containerArchiveTestEntry{name: name, link: target, typ: tar.TypeLink}
	}
	file := func(name string) containerArchiveTestEntry {
		return containerArchiveTestEntry{name: name, body: "x"}
	}
	for _, tt := range []struct {
		name, want string
		entries    []containerArchiveTestEntry
	}{
		{name: "hard link moves a symlink up", entries: []containerArchiveTestEntry{symlink("a/b/up", "../.."), hardlink("up", "a/b/up")}, want: `container archive denied: hardlink "up" points at or through a symlink`},
		{name: "hard link target spelled differently", entries: []containerArchiveTestEntry{symlink("a/b/up", "../.."), hardlink("up", "./a/x/../b/up")}, want: `container archive denied: hardlink "up" points at or through a symlink`},
		{name: "hard link target through a symlink", entries: []containerArchiveTestEntry{symlink("d", "a"), symlink("a/b/up", "../.."), hardlink("up", "d/b/up")}, want: `container archive denied: hardlink "up" points at or through a symlink`},
		{name: "symlink written through a symlink", entries: []containerArchiveTestEntry{symlink("a/b/top", "../.."), symlink("a/b/top/up", "../..")}, want: `container archive denied: symlink "a/b/top/up" is written through a symlink`},
		{name: "symlink written through a name ending in a space", entries: []containerArchiveTestEntry{symlink("a/b/top ", "../.."), symlink("a/b/top /up", "../..")}, want: `container archive denied: symlink "a/b/top /up" is written through a symlink`},
		{name: "symlink written through a name ending in a tab", entries: []containerArchiveTestEntry{symlink("a/b/top\t", "../.."), symlink("a/b/top\t/up", "../..")}, want: `container archive denied: symlink "a/b/top\t/up" is written through a symlink`},
		{name: "hard link to a name ending in a space", entries: []containerArchiveTestEntry{symlink("a/b/up ", "../.."), hardlink("up", "a/b/up /.")}, want: `container archive denied: hardlink "up" points at or through a symlink`},
		{name: "target goes up through a symlink", entries: []containerArchiveTestEntry{symlink("a/b/top", "../.."), symlink("up", "a/b/top/../..")}, want: `container archive denied: symlink "up" has a target that goes up after naming a directory`},
		{name: "ordinary links", entries: []containerArchiveTestEntry{file("lib/a.so.1"), symlink("lib/a.so", "a.so.1"), symlink("bin/a", "../lib/a.so"), hardlink("lib/b.so.1", "lib/a.so.1"), file("lib/a.so/x")}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			for _, allow := range []bool{false, true} {
				req := httptest.NewRequest(http.MethodPut, "/containers/abc/archive?path=app", bytes.NewReader(mustContainerArchiveTar(t, tt.entries...)))
				reason, err := newContainerArchivePolicy(ContainerArchiveOptions{AllowEscapingLinks: allow}).inspect(nil, req, NormalizePath(req.URL.Path))
				if err != nil {
					t.Fatal(err)
				}
				want := tt.want
				if allow {
					want = ""
				}
				if reason != want {
					t.Fatalf("allow=%v reason = %q, want %q", allow, reason, want)
				}
			}
		})
	}
}

func TestContainerArchiveLinksPastTheLimit(t *testing.T) {
	t.Parallel()
	links := containerArchiveLinks{seen: make(map[uint64]struct{})}
	for i := range maxTrackedBuildContextLinks + 1 {
		if reason := links.denyReason(&tar.Header{Name: fmt.Sprintf("l%d", i), Linkname: "x", Typeflag: tar.TypeSymlink}); reason != "" {
			t.Fatal(reason)
		}
	}
	for _, header := range []tar.Header{
		{Name: "dir/l", Linkname: "x", Typeflag: tar.TypeSymlink},
		{Name: "h", Linkname: "file", Typeflag: tar.TypeLink},
	} {
		if links.denyReason(&header) == "" {
			t.Fatalf("%s allowed past the limit", header.Name)
		}
	}
}

func TestContainerArchiveAllowsSafeTarAndPreservesBody(t *testing.T) {
	payload := mustContainerArchiveTar(t,
		containerArchiveTestEntry{name: "app/file.txt", body: "hello"},
		containerArchiveTestEntry{name: "app/current", link: "file.txt", typ: tar.TypeSymlink},
	)
	wantDigest := sha256.Sum256(payload)
	req := httptest.NewRequest(http.MethodPut, "/v1.45/containers/abc/archive?path=app", bytes.NewReader(payload))

	reason, err := newContainerArchivePolicy(ContainerArchiveOptions{}).inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}

	body, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if gotDigest := sha256.Sum256(body); gotDigest != wantDigest {
		t.Fatalf("body sha256 = %s, want %s", hex.EncodeToString(gotDigest[:]), hex.EncodeToString(wantDigest[:]))
	}
	if req.ContentLength != int64(len(payload)) {
		t.Fatalf("content length = %d, want %d", req.ContentLength, len(payload))
	}
}

func TestContainerArchiveOversizedBodyReturnsRequestEntityTooLarge(t *testing.T) {
	req := httptest.NewRequest(http.MethodPut, "/containers/abc/archive?path=app", nil)
	req.Body = &readErrorReadCloser{readErr: io.ErrUnexpectedEOF}
	req.ContentLength = maxContainerArchiveBodyBytes + 1

	_, err := newContainerArchivePolicy(ContainerArchiveOptions{}).inspect(nil, req, NormalizePath(req.URL.Path))
	rejection, ok := requestRejectionFromError(err)
	if !ok {
		t.Fatalf("inspect() error = %v, want request rejection", err)
	}
	if rejection.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", rejection.status, http.StatusRequestEntityTooLarge)
	}
	if !strings.HasPrefix(rejection.reason, "container archive denied: request body exceeds") {
		t.Fatalf("reason = %q", rejection.reason)
	}
}

func TestContainerArchiveInspectSkipsNonArchiveRequestsAndNilBody(t *testing.T) {
	policy := newContainerArchivePolicy(ContainerArchiveOptions{})

	tests := []struct {
		name           string
		req            *http.Request
		normalizedPath string
	}{
		{name: "wrong path", req: httptest.NewRequest(http.MethodPut, "/containers/abc/json", strings.NewReader("tar")), normalizedPath: "/containers/abc/json"},
		{name: "nil body", req: func() *http.Request {
			req := httptest.NewRequest(http.MethodPut, "/containers/abc/archive?path=app", nil)
			req.Body = nil
			return req
		}(), normalizedPath: "/containers/abc/archive"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reason, err := policy.inspect(nil, tt.req, tt.normalizedPath)
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != "" {
				t.Fatalf("reason = %q, want empty", reason)
			}
		})
	}
}

func TestContainerArchiveDeniesUnallowlistedTargetPath(t *testing.T) {
	payload := mustContainerArchiveTar(t, containerArchiveTestEntry{name: "file.txt", body: "ok"})
	req := httptest.NewRequest(http.MethodPut, "/containers/abc/archive?path=etc", bytes.NewReader(payload))

	reason, err := newContainerArchivePolicy(ContainerArchiveOptions{AllowedPaths: []string{"app"}}).inspect(nil, req, "/containers/abc/archive")
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != `container archive denied: target path "etc" is not allowlisted` {
		t.Fatalf("reason = %q", reason)
	}
}

func TestContainerArchiveConfiguredButUnusableAllowedPathsFailClosed(t *testing.T) {
	for _, allowed := range [][]string{{" "}, {"../etc"}, {"", "../etc", "\t"}} {
		for _, target := range []string{"/etc", "/", "relative"} {
			payload := mustContainerArchiveTar(t, containerArchiveTestEntry{name: "file.txt", body: "ok"})
			req := httptest.NewRequest(http.MethodPut, "/containers/abc/archive?path="+url.QueryEscape(target), bytes.NewReader(payload))
			reason, err := newContainerArchivePolicy(ContainerArchiveOptions{AllowedPaths: allowed}).inspect(nil, req, "/containers/abc/archive")
			if err != nil {
				t.Fatalf("inspect(%q, %q) error = %v", allowed, target, err)
			}
			if !strings.Contains(reason, "is not allowlisted") {
				t.Fatalf("allowed=%q target=%q reason = %q, want not allowlisted denial", allowed, target, reason)
			}
		}
	}
}

func TestContainerArchiveOmittedAllowedPathsStayUnrestricted(t *testing.T) {
	payload := mustContainerArchiveTar(t, containerArchiveTestEntry{name: "file.txt", body: "ok"})
	req := httptest.NewRequest(http.MethodPut, "/containers/abc/archive?path=%2Fetc", bytes.NewReader(payload))
	reason, err := newContainerArchivePolicy(ContainerArchiveOptions{}).inspect(nil, req, "/containers/abc/archive")
	if err != nil || reason != "" {
		t.Fatalf("inspect() = %q, %v; want allowed", reason, err)
	}
}

func TestValidContainerArchiveAllowedPath(t *testing.T) {
	for value, want := range map[string]bool{
		"/app": true, "app/uploads": true, "/": true, "/../etc": true,
		"": false, "  ": false, "../etc": false, "..": false,
	} {
		if got := ValidContainerArchiveAllowedPath(value); got != want {
			t.Errorf("ValidContainerArchiveAllowedPath(%q) = %v, want %v", value, got, want)
		}
	}
}

func TestContainerArchiveEmptyBodyAllowedReturnsEmpty(t *testing.T) {
	req := httptest.NewRequest(http.MethodPut, "/containers/abc/archive?path=app", strings.NewReader(""))

	reason, err := newContainerArchivePolicy(ContainerArchiveOptions{}).inspect(nil, req, "/containers/abc/archive")
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestContainerArchiveReadErrorPropagates(t *testing.T) {
	sentinel := errors.New("read failed")
	req := httptest.NewRequest(http.MethodPut, "/containers/abc/archive?path=app", nil)
	req.Body = &readErrorReadCloser{readErr: sentinel}

	reason, err := newContainerArchivePolicy(ContainerArchiveOptions{}).inspect(nil, req, "/containers/abc/archive")
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
	if !errors.Is(err, sentinel) {
		t.Fatalf("inspect() error = %v, want wrapped %v", err, sentinel)
	}
}

func TestContainerArchiveInvalidTarReturnsInspectionError(t *testing.T) {
	req := httptest.NewRequest(http.MethodPut, "/containers/abc/archive?path=app", bytes.NewReader([]byte("not a tar archive")))

	reason, err := newContainerArchivePolicy(ContainerArchiveOptions{}).inspect(nil, req, "/containers/abc/archive")
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
	if err == nil || !strings.Contains(err.Error(), "inspect archive body") {
		t.Fatalf("inspect() error = %v, want archive inspection error", err)
	}
	// Warn and audit forward a request whose inspection failed, so it still
	// carries the body.
	t.Cleanup(func() { _ = req.Body.Close() })
	if got, err := io.ReadAll(req.Body); err != nil || string(got) != "not a tar archive" {
		t.Fatalf("body after inspection error = %q, %v; want the client's body", got, err)
	}
}

func TestContainerArchivePathHelpersCoverEdgeCases(t *testing.T) {
	if isContainerArchivePath("/images/abc/archive") {
		t.Fatal("isContainerArchivePath() = true for non-container path")
	}

	if got, ok := normalizeContainerArchiveTargetPath("  "); !ok || got != "  " {
		t.Fatalf("normalizeContainerArchiveTargetPath(blank) = %q, %v; want spaces preserved, true", got, ok)
	}
	if got, ok := normalizeContainerArchiveTargetPath("/"); !ok || got != "." {
		t.Fatalf("normalizeContainerArchiveTargetPath(/) = %q, %v; want ., true", got, ok)
	}

	for _, value := range []string{"/absolute", "../escape"} {
		if got, ok := normalizeContainerArchiveRelativePath(value); ok || got != "" {
			t.Fatalf("normalizeContainerArchiveRelativePath(%q) = %q, %v; want empty, false", value, got, ok)
		}
	}

	if reason := newContainerArchivePolicy(ContainerArchiveOptions{}).denyReasonForContainerArchiveEntry(nil); reason != "" {
		t.Fatalf("denyReasonForContainerArchiveEntry(nil) = %q, want empty", reason)
	}

	got := normalizeContainerArchiveAllowedPaths([]string{" ", "/app", "/app/uploads", "../etc", "app"})
	if len(got) != 1 || got[0] != "app" {
		t.Fatalf("normalizeContainerArchiveAllowedPaths() = %v, want [app]", got)
	}
}

func TestContainerArchiveLinkHelpersCoverEmptyAndAbsoluteTargets(t *testing.T) {
	if !containerArchiveSymlinkTargetIsSafe("link", "") {
		t.Fatal("empty symlink target should be safe")
	}
	if containerArchiveSymlinkTargetIsSafe("link", "/etc/passwd") {
		t.Fatal("absolute symlink target should be unsafe")
	}
	if !containerArchiveHardlinkTargetIsSafe("") {
		t.Fatal("empty hardlink target should be safe")
	}
}

func TestSpoolRequestBodyForInspectionEdgeCases(t *testing.T) {
	iod := defaultIODeps()
	spool, size, err := iod.spoolRequestBodyForInspection(nil, "sockguard-test-", 4)
	if err != nil {
		t.Fatalf("spoolRequestBodyForInspection(nil) error = %v", err)
	}
	if spool != nil || size != 0 {
		t.Fatalf("spoolRequestBodyForInspection(nil) = %#v, %d; want nil, 0", spool, size)
	}

	// A body declared over the limit is refused without being read or
	// closed, so warn and audit can still forward it.
	declared := &readErrorReadCloser{closeErr: errors.New("close failed")}
	req := httptest.NewRequest(http.MethodPut, "/containers/abc/archive", nil)
	req.Body = declared
	req.ContentLength = 5
	_, _, err = iod.spoolRequestBodyForInspection(req, "sockguard-test-", 4)
	if !isBodyTooLargeError(err) {
		t.Fatalf("spoolRequestBodyForInspection(declared too large) error = %v, want bodyTooLargeError", err)
	}
	if req.Body != declared {
		t.Fatalf("req.Body = %T, want the client's body left in place", req.Body)
	}

	// One found over the limit while spooling still reads whole.
	req = httptest.NewRequest(http.MethodPut, "/containers/abc/archive", strings.NewReader("12345"))
	req.ContentLength = -1
	_, size, err = iod.spoolRequestBodyForInspection(req, "sockguard-test-", 4)
	if !isBodyTooLargeError(err) {
		t.Fatalf("spoolRequestBodyForInspection(too large) error = %v, want bodyTooLargeError", err)
	}
	if size != 5 {
		t.Fatalf("size = %d, want 5", size)
	}
	t.Cleanup(func() { _ = req.Body.Close() })
	if got, err := io.ReadAll(req.Body); err != nil || string(got) != "12345" {
		t.Fatalf("req.Body read %q, %v; want the whole body the client sent", got, err)
	}
}

type containerArchiveTestEntry struct {
	name string
	body string
	link string
	typ  byte
	mode int64
}

func mustContainerArchiveTar(t *testing.T, entries ...containerArchiveTestEntry) []byte {
	t.Helper()

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, entry := range entries {
		typ := entry.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		mode := entry.mode
		if mode == 0 {
			mode = 0o644
		}
		header := &tar.Header{
			Name:     entry.name,
			Mode:     mode,
			Typeflag: typ,
			Linkname: entry.link,
		}
		if typ == tar.TypeReg {
			header.Size = int64(len(entry.body))
		}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatalf("write tar header: %v", err)
		}
		if typ == tar.TypeReg && entry.body != "" {
			if _, err := tw.Write([]byte(entry.body)); err != nil {
				t.Fatalf("write tar body: %v", err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}
	return buf.Bytes()
}
