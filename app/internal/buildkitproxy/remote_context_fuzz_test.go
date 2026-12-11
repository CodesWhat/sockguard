package buildkitproxy

import (
	"net/url"
	"strings"
	"testing"
)

// FuzzIsRemoteContextRef checks the context-attr classifier that decides
// whether a build context is remote. It must not panic, must be deterministic,
// must treat explicit ./ and ../ values as local, and must treat any
// scheme:// value, scp-style git remote or host/path.git value as remote.
func FuzzIsRemoteContextRef(f *testing.F) {
	f.Add("https://example.com/repo.git")
	f.Add("http://example.com/ctx.tar")
	f.Add("git://example.com/repo")
	f.Add("github.com/org/repo")
	f.Add("example.com/org/repo.git")
	f.Add("example.com/org/repo.git#main:sub")
	f.Add("example.com/org/repo.git?x=1")
	f.Add("bob@example.com:org/repo.git")
	f.Add("./local")
	f.Add("../up/repo.git")
	f.Add("./example.com/repo.git")
	f.Add("sub/dir")
	f.Add("")
	f.Add(".git")
	f.Add("a.git")
	f.Add("%zz.git")
	f.Add("host:99999999/x.git")
	f.Add("[::1/x.git")
	f.Add("ssh://git@host/x")
	f.Add("a b.git")

	f.Fuzz(func(t *testing.T, value string) {
		got := isRemoteContextRef(value)
		if got != isRemoteContextRef(value) {
			t.Fatalf("not deterministic for %q", value)
		}
		implicit := isImplicitHTTPSGitRef(value)

		if strings.HasPrefix(value, "./") || strings.HasPrefix(value, "../") {
			if implicit {
				t.Fatalf("%q is an explicit local path but classified implicit git", value)
			}
			// An explicit relative path is local unless it carries a scheme
			// or scp-style shape, which the earlier checks own.
			if got && !strings.Contains(value, "://") && !scpLikeGitRefRegexp.MatchString(value) {
				t.Fatalf("%q is an explicit local path but classified remote", value)
			}
		}
		if strings.Contains(value, "://") && !got {
			t.Fatalf("%q has a scheme but is not remote", value)
		}
		if scpLikeGitRefRegexp.MatchString(value) && !got {
			t.Fatalf("%q is scp-style but is not remote", value)
		}
		if implicit && !got {
			t.Fatalf("%q is an implicit https git ref but is not remote", value)
		}
		if !strings.HasPrefix(value, "./") && !strings.HasPrefix(value, "../") {
			if u, err := url.Parse("https://" + value); err == nil && u.Host != "" && strings.HasSuffix(u.Path, ".git") && !got {
				t.Fatalf("%q has a host and a .git path but is not remote", value)
			}
		}
	})
}
