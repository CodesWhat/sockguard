package filter

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
)

// Buildah reads a build's first `t` as an image transport when the text before
// its first colon names one, and writes the image there.
func TestBuildPodmanTagTransports(t *testing.T) {
	t.Parallel()
	const (
		pushReason  = "build denied: a build can't push to a registry through t: name the image without a transport and push it separately"
		writeReason = "build denied: a t value whose image transport writes outside Podman's image store requires insecure_allow_body_blind_writes"
		marker      = "do-not-echo"
	)
	ambiguous := ambiguousQueryReason("build", "t")
	one := func(value string) string { return "t=" + url.QueryEscape(value) }
	two := func(first, second string) string { return one(first) + "&" + one(second) }

	type tagCase struct {
		name, query string
		// want is the reason without the blind write grant, granted the reason
		// with it.
		want, granted string
	}
	push := func(name, query string) tagCase {
		return tagCase{name: name, query: query, want: pushReason, granted: pushReason}
	}
	write := func(name, value string) tagCase {
		return tagCase{name: name, query: one(value), want: writeReason}
	}
	cases := []tagCase{
		push("docker transport", one("docker://registry.invalid/"+marker+":v1")),
		push("atomic transport", one("atomic:registry.invalid/"+marker+"/app:v1")),
		push("push behind a plain tag", two("app:v1", "docker://registry.invalid/"+marker)),
		push("host write behind a push", two("docker://registry.invalid/"+marker, "dir:/"+marker)),
		{name: "push behind a host write", query: two("dir:/"+marker, "docker://registry.invalid/"+marker), want: writeReason, granted: pushReason},

		write("dir", "dir:/"+marker),
		write("dir that reads as a registry port", "dir:5000/"+marker),
		write("oci", "oci:/"+marker+":v1"),
		write("oci archive", "oci-archive:/"+marker+".tar"),
		write("docker archive", "docker-archive:/"+marker+".tar"),
		write("docker daemon", "docker-daemon:"+marker+":v1"),
		write("another store", "containers-storage:[/"+marker+"]app"),
		{name: "host write behind a plain tag", query: two("app:v1", "dir:/"+marker), want: writeReason},

		{name: "another spelling", query: "T=app", want: ambiguous, granted: ambiguous},
		{name: "both spellings", query: "t=app&T=" + url.QueryEscape("docker://registry.invalid/"+marker), want: ambiguous, granted: ambiguous},

		{name: "absent", query: ""},
		{name: "empty", query: "t="},
		{name: "name", query: one("app")},
		{name: "name and tag", query: one("repo:v1")},
		{name: "repeated names", query: two("repo:v1", "repo:latest")},
		{name: "registry port", query: one("registry.invalid:5000/app:v1")},
		{name: "image called docker", query: one("docker:dind")},
		{name: "local store", query: one("containers-storage:app")},
		{name: "local store with a tag", query: one("containers-storage:localhost/app:v1")},
		{name: "transport names are exact", query: one("Docker://registry.invalid/app")},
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
		body := mustBuildContextTar(t, "Dockerfile", "FROM scratch\n")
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
			// dockerd has no image transports.
			if got := inspect(t, "/build?"+tc.query, false, false); got != "" {
				t.Fatalf("Docker upstream denied: %q", got)
			}
		})
	}

	t.Run("local build", func(t *testing.T) {
		t.Parallel()
		if got := inspect(t, "/libpod/local/build?"+one("docker://registry.invalid/"+marker), true, true); got != pushReason {
			t.Fatalf("reason = %q, want %q", got, pushReason)
		}
	})
}
