package filter

import (
	"archive/tar"
	"bytes"
	"net/url"
	"strings"
	"testing"
)

// Podman moves a build secret's src and runs cpp with cppflags on the daemon
// host, so both are gated on a Podman upstream.
func TestBuildPodmanHostWrites(t *testing.T) {
	t.Parallel()
	const (
		secretReason = podmanBuildSrcReason
		hostReason   = "build denied: a Podman build secret with no src in the build context is read from the daemon host and requires insecure_allow_body_blind_writes"
		cppReason    = "build denied: Podman cppflags run the C preprocessor on the daemon host and require insecure_allow_body_blind_writes"
		marker       = "do-not-echo"
	)
	one := func(key, value string) string { return key + "=" + url.QueryEscape(value) }

	type writeCase struct {
		name, query string
		// want is the reason without the blind write grant, granted the reason
		// with it.
		want, granted string
	}
	secret := func(name, value string) writeCase {
		return writeCase{name: name, query: one("secrets", value), want: secretReason}
	}
	hostRead := func(name, value string) writeCase {
		return writeCase{name: name, query: one("secrets", value), want: hostReason}
	}
	allowed := func(name, key, value string) writeCase {
		return writeCase{name: name, query: one(key, value)}
	}
	refused := func(name, query, reason string) writeCase {
		return writeCase{name: name, query: query, want: reason, granted: reason}
	}
	cases := []writeCase{
		secret("traversal src", `["id=s,src=../../`+marker+`"]`),
		secret("traversal after cleaning", `["id=s,src=a/../../`+marker+`"]`),
		secret("parent src", `["id=s,src=.."]`),
		secret("absolute src", `["id=s,src=/`+marker+`"]`),
		secret("second entry", `["id=a,src=ok","id=b,src=../`+marker+`"]`),
		secret("second src", `["id=s,src=ok,src=../`+marker+`"]`),
		secret("env type with a traversal src", `["id=s,type=env,src=../`+marker+`"]`),
		hostRead("env name read as a file", `["id=s,env=/`+marker+`,type=file"]`),
		hostRead("traversal id as default src", `["id=../`+marker+`"]`),
		hostRead("absolute id as default src", `["id=/`+marker+`,type=file"]`),

		hostRead("plain id", `["id=s"]`),
		hostRead("id that is a path from the root", `["id=etc/`+marker+`"]`),
		hostRead("id typed as a file", `["id=s,type=file"]`),
		hostRead("id read as a variable", `["id=s,type=env"]`),
		hostRead("named variable", `["id=s,env=NAME"]`),
		hostRead("variable after a src", `["id=s,src=file,env=NAME"]`),
		hostRead("variable after a src, read as a file", `["id=s,src=file,env=NAME,type=file"]`),
		hostRead("empty src", `["id=s,src="]`),
		hostRead("src with no value", `["id=s,src"]`),
		hostRead("src in another case", `["id=s,SRC=file"]`),
		hostRead("second entry has no src", `["id=a,src=ok","id=b"]`),
		hostRead("empty entry", `[""]`),

		allowed("bare word after a src", "secrets", `["id=s,src=file,env"]`),
		allowed("src after a variable", "secrets", `["id=s,env=NAME,src=file"]`),
		allowed("src read as a variable", "secrets", `["id=s,type=env,src=file"]`),
		secret("src in a directory", `["id=s,src=build/file"]`),
		secret("src that is the context", `["id=s,src=."]`),
		allowed("src at the top", "secrets", `["id=s,src=./file"]`),
		allowed("src that cleans inside", "secrets", `["id=s,src=dir/../file"]`),
		allowed("no secrets", "secrets", `[]`),
		allowed("empty secrets", "secrets", ""),

		refused("malformed secrets", one("secrets", "id=s,src=../"+marker), "build denied: malformed secrets"),
		refused("repeated secrets", one("secrets", `[]`)+"&"+one("secrets", `["id=s,src=../`+marker+`"]`), ambiguousQueryReason("build", "secrets")),
		refused("secrets spelling", one("Secrets", `[]`), ambiguousQueryReason("build", "secrets")),

		{name: "cppflags", query: one("cppflags", `["-o","/`+marker+`"]`), want: cppReason},
		{name: "one empty cppflag", query: one("cppflags", `[""]`), want: cppReason},
		allowed("empty cppflags array", "cppflags", `[]`),
		allowed("empty cppflags", "cppflags", ""),
		{name: "absent", query: ""},
		refused("malformed cppflags", one("cppflags", "-I/"+marker), "build denied: malformed cppflags"),
		refused("repeated cppflags", one("cppflags", `[]`)+"&"+one("cppflags", `["-P"]`), ambiguousQueryReason("build", "cppflags")),
	}

	inspect := func(t *testing.T, target string, podman, blind bool) string {
		t.Helper()
		policy := newBuildPolicy(BuildOptions{
			PodmanUpstream:       podman,
			AllowRunInstructions: true,
			AllowRemoteContext:   true,
			AllowHostNetwork:     true,
			AllowBlindWrites:     blind,
		})
		path, _, _ := strings.Cut(target, "?")
		body := mustBuildContextTarEntries(t, buildContextTarEntry{name: "Dockerfile", body: "FROM scratch\n"}, buildContextTarEntry{name: "file", body: "s"})
		reason, err := policy.inspect(testLogger(), boundedRequest(t, "POST", target, bytes.NewReader(body)), path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(reason, marker) {
			t.Fatalf("reason echoes the value: %q", reason)
		}
		return reason
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, route := range []struct {
				path   string
				podman bool
			}{
				{path: "/build", podman: true},
				{path: "/libpod/build", podman: true},
				{path: "/libpod/build"},
			} {
				for _, grant := range []struct {
					blind bool
					want  string
				}{{want: tc.want}, {blind: true, want: tc.granted}} {
					if got := inspect(t, route.path+"?"+tc.query, route.podman, grant.blind); got != grant.want {
						t.Fatalf("%s podman=%v blind=%v reason = %q, want %q", route.path, route.podman, grant.blind, got, grant.want)
					}
				}
			}
			// dockerd reads neither parameter.
			if got := inspect(t, "/build?"+tc.query, false, false); got != "" {
				t.Fatalf("Docker upstream denied: %q", got)
			}
		})
	}
}

// Podman renames and reads a secret's src on the daemon host and follows links,
// so the context has to carry it as one regular file.
func TestBuildPodmanSecretFileInContext(t *testing.T) {
	t.Parallel()
	dockerfile := tar.Header{Name: "Dockerfile", Typeflag: tar.TypeReg}
	file := func(name string) tar.Header { return tar.Header{Name: name, Typeflag: tar.TypeReg} }
	link := func(name, target string) tar.Header {
		return tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: target}
	}
	hard := func(name, target string) tar.Header {
		return tar.Header{Name: name, Typeflag: tar.TypeLink, Linkname: target}
	}
	for _, tc := range []struct {
		name    string
		entries []tar.Header
		src     string
		denied  bool
	}{
		{name: "regular file", entries: []tar.Header{dockerfile, file("s"), link("other", "/etc")}, src: "s"},
		{name: "same name in a directory", entries: []tar.Header{dockerfile, file("s"), link("dir/s", "x")}, src: "s"},
		{name: "not in the context", entries: []tar.Header{dockerfile, file("dir/s")}, src: "s", denied: true},
		{name: "symlink", entries: []tar.Header{dockerfile, link("s", "/etc/shadow")}, src: "s", denied: true},
		{name: "symlink spelled differently", entries: []tar.Header{dockerfile, link("./a/../s", "/etc/shadow")}, src: "./s", denied: true},
		{name: "symlink after a file", entries: []tar.Header{dockerfile, file("s"), link("s", "/etc/shadow")}, src: "s", denied: true},
		{name: "hard link to a symlink", entries: []tar.Header{dockerfile, link("a", "/etc/shadow"), hard("s", "a")}, src: "s", denied: true},
		{name: "directory", entries: []tar.Header{dockerfile, {Name: "s/", Typeflag: tar.TypeDir}}, src: "s", denied: true},
		{name: "symlink written through a symlink", entries: []tar.Header{dockerfile, file("s"), link("d", "."), link("d/s", "/etc/shadow")}, src: "s", denied: true},
		{name: "symlink written through a hard link", entries: []tar.Header{dockerfile, file("s"), link("d", "."), hard("e", "d"), link("e/s", "/etc/shadow")}, src: "s", denied: true},
		{name: "secret that is the Dockerfile", entries: []tar.Header{link("Dockerfile", "/etc/shadow")}, src: "Dockerfile", denied: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var body bytes.Buffer
			tw := tar.NewWriter(&body)
			for _, header := range tc.entries {
				header.Mode = 0o644
				content := ""
				if header.Name == "Dockerfile" && header.Typeflag == tar.TypeReg {
					content = "FROM scratch\n"
				}
				header.Size = int64(len(content))
				if err := tw.WriteHeader(&header); err != nil {
					t.Fatal(err)
				}
				if _, err := tw.Write([]byte(content)); err != nil {
					t.Fatal(err)
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			query := "?secrets=" + url.QueryEscape(`["id=s,src=`+tc.src+`"]`)
			for _, runAllowed := range []bool{true, false} {
				for _, path := range []string{"/build", "/libpod/build"} {
					policy := newBuildPolicy(BuildOptions{PodmanUpstream: true, AllowRunInstructions: runAllowed, AllowRemoteContext: true, AllowHostNetwork: true})
					reason, err := policy.inspect(testLogger(), boundedRequest(t, "POST", path+query, bytes.NewReader(body.Bytes())), path)
					if err != nil {
						t.Fatal(err)
					}
					if (reason != "") != tc.denied {
						t.Fatalf("%s run=%v reason = %q, want denied %v", path, runAllowed, reason, tc.denied)
					}
				}
			}
		})
	}
}
