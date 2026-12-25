package filter

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func baseImageBuildOptions(restrict bool) BuildOptions {
	return BuildOptions{
		AllowRunInstructions:          true,
		AllowRemoteContext:            true,
		AllowHostNetwork:              true,
		RestrictBaseImagesToImagePull: restrict,
		imagePull: ImagePullOptions{
			AllowOfficial:     true,
			AllowedRegistries: []string{"ghcr.io", "registry.example.com:5000", "[::1]:5000"},
		},
	}
}

func inspectBaseImageBuild(t *testing.T, opts BuildOptions, target, contentType string, body []byte) string {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req := boundedRequest(t, http.MethodPost, target, reader)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	// inspect swaps a spooled context into req.Body, so read it back at cleanup.
	t.Cleanup(func() { _ = req.Body.Close() })
	reason, err := newBuildPolicy(opts).inspect(testLogger(), req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect(%s) error = %v", target, err)
	}
	return reason
}

func TestBuildRestrictBaseImagesDockerfileChecks(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		dockerfile string
		query      string
		wantReason string
		// compatOnly skips the libpod route, where an unqualified name is refused.
		compatOnly bool
	}{
		{name: "official image", dockerfile: "FROM alpine:3.20\n", compatOnly: true},
		{name: "library official image", dockerfile: "FROM docker.io/library/alpine\n"},
		{name: "allowlisted registry", dockerfile: "FROM ghcr.io/acme/app:1@sha256:abc\n"},
		{name: "allowlisted registry with port", dockerfile: "FROM registry.example.com:5000/acme/app\n"},
		{name: "denied registry", dockerfile: "FROM evil.io/acme/app\n", wantReason: `registry "evil.io" is not allowlisted`},
		{name: "denied user image on docker hub", dockerfile: "FROM acme/app\n", wantReason: `registry "docker.io" is not allowlisted`, compatOnly: true},
		{name: "denied second stage", dockerfile: "FROM ghcr.io/acme/base AS a\nFROM evil.io/x\n", wantReason: `registry "evil.io"`},
		{name: "upper-case keyword and whitespace", dockerfile: "  FROM   evil.io/x   AS   a\n", wantReason: `registry "evil.io"`},
		{name: "stage alias of denied image is still denied", dockerfile: "FROM evil.io/x AS base\n", wantReason: `registry "evil.io"`},
		{name: "stage name shadows nothing", dockerfile: "FROM ghcr.io/acme/base AS evil\nFROM evil\n"},
		{name: "scratch", dockerfile: "FROM scratch\nCOPY a /a\n"},
		{name: "platform flag", dockerfile: "FROM --platform=linux/arm64 evil.io/x\n", wantReason: `registry "evil.io"`},
		{name: "platform flag allowed", dockerfile: "FROM --platform=$BUILDPLATFORM ghcr.io/acme/base AS a\n"},
		{name: "COPY from denied image", dockerfile: "FROM ghcr.io/acme/base\nCOPY --from=evil.io/x /a /a\n", wantReason: `registry "evil.io"`},
		{name: "COPY from numeric stage", dockerfile: "FROM ghcr.io/acme/base\nFROM scratch\nCOPY --from=0 /a /a\n"},
		{name: "COPY from stage name", dockerfile: "FROM ghcr.io/acme/base AS a\nFROM scratch\nCOPY --from=A /a /a\n", compatOnly: true},
		{name: "COPY from stage name in the same case", dockerfile: "FROM ghcr.io/acme/base AS a\nFROM scratch\nCOPY --from=a /a /a\n"},
		{name: "mount from denied image", dockerfile: "FROM ghcr.io/acme/base\nRUN --mount=type=bind,from=evil.io/x,target=/x true\n", wantReason: `registry "evil.io"`},
		{name: "empty mount from is the build context, not an image", dockerfile: "FROM ghcr.io/acme/base\nRUN --mount=type=bind,from=,target=/x true\n"},
		{name: "empty cache mount from is scratch, not an image", dockerfile: "FROM ghcr.io/acme/base\nRUN --mount=type=cache,from=,target=/c true\n"},
		{name: "empty COPY from is the build context", dockerfile: "FROM ghcr.io/acme/base\nCOPY --from= a /a\n"},
		{name: "empty mount from beside a denied one", dockerfile: "FROM ghcr.io/acme/base\nRUN --mount=from=,target=/x --mount=from=evil.io/x,target=/y true\n", wantReason: `registry "evil.io"`},
		{name: "allowlisted bracketed IPv6 registry", dockerfile: "FROM [::1]:5000/acme/app:1\n"},
		{name: "allowlisted bracketed IPv6 registry in COPY from", dockerfile: "FROM ghcr.io/acme/base\nCOPY --from=[::1]:5000/acme/tool /t /t\n"},
		{name: "bracketed IPv6 registry not allowlisted", dockerfile: "FROM [::2]:5000/acme/app\n", wantReason: `registry "[::2]:5000" is not allowlisted`},
		{name: "bracketed IPv6 registry on another port", dockerfile: "FROM [::1]:6000/acme/app\n", wantReason: `registry "[::1]:6000" is not allowlisted`},
		{name: "brackets outside the registry host", dockerfile: "FROM ghcr.io/acme/[app]\n", wantReason: "not a plain image reference"},
		{name: "bracketed host without a path", dockerfile: "FROM [::1]:5000\n", wantReason: "not a plain image reference"},
		{name: "bracketed host with a non-address", dockerfile: "FROM [evil.io]:5000/x\n", wantReason: "not a plain image reference"},
		{name: "mount from allowed image", dockerfile: "FROM ghcr.io/acme/base\nRUN --mount=type=bind,from=ghcr.io/a/b,target=/x true\n"},
		{name: "ONBUILD COPY from denied image in a stage another stage inherits", dockerfile: "FROM scratch AS base\nONBUILD COPY --from=evil.io/x /tool /tool\nFROM base\n", wantReason: `registry "evil.io"`},
		{name: "ONBUILD COPY from allowed image", dockerfile: "FROM scratch AS base\nONBUILD COPY --from=ghcr.io/acme/tool /tool /tool\nFROM base\n"},
		{name: "ONBUILD RUN mount from denied image", dockerfile: "FROM scratch\nONBUILD RUN --mount=from=evil.io/x,target=/x true\n", wantReason: `registry "evil.io"`},
		{name: "quoted COPY flag name", dockerfile: "FROM scratch\nCOPY --fr\"om\"=evil.io/x /tool /tool\n", wantReason: "can't be held to request_body.image_pull"},
		{name: "quoted RUN mount flag name", dockerfile: "FROM scratch\nRUN --mo\"unt\"=from=evil.io/x,target=/t true\n", wantReason: "can't be held to request_body.image_pull"},
		{name: "line continuation", dockerfile: "FROM \\\n  evil.io/x\n", wantReason: `registry "evil.io"`},
		{name: "heredoc body", dockerfile: "FROM ghcr.io/acme/base\nRUN <<EOF\nFROM evil.io/x\nEOF\n"},
		{name: "arg default resolves to denied", dockerfile: "ARG IMG=evil.io/x\nFROM $IMG\n", wantReason: `registry "evil.io"`},
		{name: "arg default resolves to allowed", dockerfile: "ARG IMG=ghcr.io/a/b\nFROM ${IMG}\n"},
		{name: "build arg overrides allowed default", dockerfile: "ARG IMG=ghcr.io/acme/base\nFROM ${IMG}\n", query: "buildargs=%7B%22IMG%22%3A%22evil.io%2Fx%22%7D", wantReason: `registry "evil.io"`},
		{name: "build arg supplies allowed value", dockerfile: "ARG IMG\nFROM ${IMG}\n", query: "buildargs=%7B%22IMG%22%3A%22ghcr.io/acme/base%22%7D"},
		{name: "unresolved arg", dockerfile: "ARG IMG\nFROM ${IMG}\n", wantReason: "has no value"},
		{name: "unresolved builder variable", dockerfile: "FROM ghcr.io/acme/base-${TARGETARCH}\n", wantReason: "build platform"},
		{name: "syntax frontend", dockerfile: "# syntax=docker/dockerfile:1\nFROM ghcr.io/acme/base\n", wantReason: "syntax frontend"},
		{name: "custom syntax frontend", dockerfile: "# syntax=evil.io/frontend\nFROM ghcr.io/acme/base\n", wantReason: "syntax frontend"},
		{name: "BUILDKIT_SYNTAX build arg", dockerfile: "FROM ghcr.io/acme/base\n", query: "buildargs=%7B%22BUILDKIT_SYNTAX%22%3A%22evil.io%2Ff%22%7D", wantReason: "BUILDKIT_SYNTAX"},
		{name: "malformed build args", dockerfile: "FROM ghcr.io/acme/base\n", query: "buildargs=%7B", wantReason: "malformed buildargs"},
		{name: "quoted reference", dockerfile: "FROM \"evil.io/x\"\n", wantReason: "not a plain image reference"},
		{name: "invalid reference", dockerfile: "FROM ghcr.io//x\n", wantReason: "not a valid image reference"},
		{name: "cachefrom allowed", dockerfile: "FROM ghcr.io/acme/base\n", query: "cachefrom=%5B%22ghcr.io%2Fa%2Fb%22%5D"},
		{name: "cachefrom denied", dockerfile: "FROM ghcr.io/acme/base\n", query: "cachefrom=%5B%22evil.io%2Fa%22%5D", wantReason: `cachefrom image "evil.io/a"`},
		{name: "cachefrom malformed", dockerfile: "FROM ghcr.io/acme/base\n", query: "cachefrom=%5B", wantReason: "malformed cachefrom"},
		{name: "cachefrom non-reference", dockerfile: "FROM ghcr.io/acme/base\n", query: "cachefrom=type%3Dlocal%2Csrc%3D%2Ftmp", wantReason: "not a plain image reference"},
		{name: "remote context", dockerfile: "FROM ghcr.io/acme/base\n", query: "remote=https%3A%2F%2Fexample.com%2Fa.git", wantReason: "remote build context"},
		{name: "BuildKit session", dockerfile: "FROM ghcr.io/acme/base\n", query: "version=2&session=abc", wantReason: "BuildKit session"},
		{name: "ambiguous session", dockerfile: "FROM ghcr.io/acme/base\n", query: "session=a&session=b", wantReason: "build denied: ambiguous session query parameter (repeated, or not spelled \"session\")"},
		{name: "additional build context", dockerfile: "FROM ghcr.io/acme/base\n", query: "additionalbuildcontexts=ghcr.io/acme/base%3Dimage%3A%2F%2Fevil.io%2Fx", wantReason: "additional build context"},
		{name: "custom dockerfile path", dockerfile: "FROM evil.io/x\n", query: "dockerfile=Dockerfile", wantReason: `registry "evil.io"`},
	}
	for _, tt := range tests {
		for _, path := range []string{"/build", "/libpod/build"} {
			t.Run(tt.name+" "+path, func(t *testing.T) {
				t.Parallel()
				if tt.compatOnly && path != "/build" {
					t.Skip("unqualified names are refused on the libpod route")
				}
				target := path
				if tt.query != "" {
					target += "?" + tt.query
				}
				body := mustBuildContextTar(t, "Dockerfile", tt.dockerfile)
				reason := inspectBaseImageBuild(t, baseImageBuildOptions(true), target, "application/x-tar", body)
				assertBaseImageReason(t, reason, tt.wantReason, path)
			})
		}
	}
}

func assertBaseImageReason(t *testing.T, got, want, path string) {
	t.Helper()
	if want == "" {
		if got != "" {
			t.Fatalf("%s: reason = %q, want allowed", path, got)
		}
		return
	}
	if !reasonMatches(got, want) {
		t.Fatalf("%s: reason = %q, want %q", path, got, want)
	}
}

// reasonMatches compares a denial reason to the expected text. A full denial
// message (it starts with "build denied:") has to match exactly. Anything
// shorter is a fragment of a longer message and has to be contained in it.
func reasonMatches(got, want string) bool {
	if strings.HasPrefix(want, "build denied:") {
		return got == want
	}
	return strings.Contains(got, want)
}

func TestBuildRestrictBaseImagesLibpodRefusesUnqualifiedNames(t *testing.T) {
	t.Parallel()
	body := mustBuildContextTar(t, "Containerfile", "FROM alpine\n")
	reason := inspectBaseImageBuild(t, baseImageBuildOptions(true), "/libpod/build", "application/x-tar", body)
	if !strings.Contains(reason, "registries.conf") {
		t.Fatalf("libpod reason = %q, want the registries.conf refusal", reason)
	}
	if reason := inspectBaseImageBuild(t, baseImageBuildOptions(true), "/build", "application/x-tar", mustBuildContextTar(t, "Dockerfile", "FROM alpine\n")); reason != "" {
		t.Fatalf("compat reason = %q, want allowed", reason)
	}

	podman := baseImageBuildOptions(true)
	podman.PodmanUpstream = true
	reason = inspectBaseImageBuild(t, podman, "/build", "application/x-tar", mustBuildContextTar(t, "Dockerfile", "FROM alpine\n"))
	if !strings.Contains(reason, "registries.conf") {
		t.Fatalf("podman upstream reason = %q, want the registries.conf refusal", reason)
	}
}

// TestBuildRestrictBaseImagesReadsTheBuilderTheWayItDoes holds the places
// BuildKit and Podman's buildah read the same Dockerfile differently: a stage
// name's letter case, and a null build argument.
func TestBuildRestrictBaseImagesReadsTheBuilderTheWayItDoes(t *testing.T) {
	t.Parallel()
	const nullArg = "buildargs=%7B%22P%22%3Anull%7D"
	tests := []struct {
		name       string
		dockerfile string
		query      string
		// dockerReason and podmanReason are fragments of the denial, or "" for allowed.
		dockerReason string
		podmanReason string
	}{
		{
			name:         "stage name in another case",
			dockerfile:   "FROM ghcr.io/acme/base AS Alpine\nFROM alpine\n",
			podmanReason: "registries.conf",
		},
		{
			name:         "COPY from a stage name in another case",
			dockerfile:   "FROM ghcr.io/acme/base AS Tool\nFROM scratch\nCOPY --from=tool /a /a\n",
			podmanReason: "registries.conf",
		},
		{
			name:         "mount from a stage name in another case",
			dockerfile:   "FROM ghcr.io/acme/base AS Tool\nRUN --mount=from=tool,target=/x true\n",
			podmanReason: "registries.conf",
		},
		{
			name:       "stage name in the same case",
			dockerfile: "FROM ghcr.io/acme/base AS Alpine\nFROM Alpine\nCOPY --from=Alpine /a /a\n",
		},
		{
			name:         "null build argument",
			dockerfile:   "ARG P=ghcr.io/\nFROM ${P:-evil.io/}x\n",
			query:        nullArg,
			podmanReason: `registry "evil.io" is not allowlisted`,
		},
		{
			name:       "null build argument with an allowed fallback",
			dockerfile: "ARG P=ghcr.io/\nFROM ${P:-ghcr.io/}x\n",
			query:      nullArg,
		},
		{
			name:         "empty build argument is the same on both",
			dockerfile:   "ARG P=ghcr.io/\nFROM ${P:-evil.io/}x\n",
			query:        "buildargs=%7B%22P%22%3A%22%22%7D",
			dockerReason: `registry "evil.io" is not allowlisted`,
			podmanReason: `registry "evil.io" is not allowlisted`,
		},
	}
	for _, tt := range tests {
		for _, route := range []struct {
			name     string
			target   string
			file     string
			podman   bool
			upstream bool
		}{
			{name: "docker", target: "/build", file: "Dockerfile"},
			{name: "podman upstream", target: "/build", file: "Dockerfile", podman: true, upstream: true},
			{name: "libpod", target: "/libpod/build", file: "Containerfile", podman: true},
		} {
			t.Run(tt.name+"/"+route.name, func(t *testing.T) {
				t.Parallel()
				opts := baseImageBuildOptions(true)
				opts.PodmanUpstream = route.upstream
				target := route.target
				if tt.query != "" {
					target += "?" + tt.query
				}
				want := tt.dockerReason
				if route.podman {
					want = tt.podmanReason
				}
				got := inspectBaseImageBuild(t, opts, target, "application/x-tar", mustBuildContextTar(t, route.file, tt.dockerfile))
				assertBaseImageReason(t, got, want, route.name)
			})
		}
	}
}

func TestBuildRestrictBaseImagesRefusesSeveralDockerfiles(t *testing.T) {
	t.Parallel()
	const (
		two   = "dockerfile=%5B%22a%22%2C%22b%22%5D"
		same  = "dockerfile=%5B%22a%22%2C%22a%22%5D"
		one   = "dockerfile=%5B%22a%22%5D"
		plain = "dockerfile=a"
	)
	body := func(t *testing.T) []byte {
		t.Helper()
		return mustBuildContextTar(t, "a", "FROM ghcr.io/acme/base\n")
	}
	for _, route := range []string{"/build", "/libpod/build"} {
		for _, query := range []string{two, same} {
			got := inspectBaseImageBuild(t, baseImageBuildOptions(true), route+"?"+query, "application/x-tar", body(t))
			if !strings.Contains(got, "several Dockerfiles") {
				t.Fatalf("%s?%s: reason = %q, want the several-Dockerfiles refusal", route, query, got)
			}
		}
		for _, query := range []string{one, plain} {
			if got := inspectBaseImageBuild(t, baseImageBuildOptions(true), route+"?"+query, "application/x-tar", body(t)); got != "" {
				t.Fatalf("%s?%s: reason = %q, want allowed", route, query, got)
			}
		}
	}
	// Off, the option reads nothing, so a multi-file build is left to the other checks.
	off := baseImageBuildOptions(false)
	if got := inspectBaseImageBuild(t, off, "/libpod/build?"+two, "application/x-tar", body(t)); strings.Contains(got, "several Dockerfiles") {
		t.Fatalf("option off: reason = %q, want no base image refusal", got)
	}
}

func TestBuildRestrictBaseImagesFailsClosedWhenDockerfileIsUnreadable(t *testing.T) {
	t.Parallel()
	gz := mustBuildContextGzipTarSeed(t, "Dockerfile", "FROM alpine\n")
	tests := []struct {
		name        string
		target      string
		contentType string
		body        []byte
		wantReason  string
	}{
		{name: "no body", target: "/build", wantReason: "no build context"},
		{name: "empty body", target: "/build", body: []byte{}, wantReason: "no build context"},
		{name: "dockerfile missing from tar", target: "/build", body: mustBuildContextTar(t, "other.txt", "x"), wantReason: "unable to inspect Dockerfile"},
		{name: "dockerfile path not in tar", target: "/build?dockerfile=sub%2FDockerfile", body: mustBuildContextTar(t, "Dockerfile", "FROM alpine\n"), wantReason: "unable to inspect Dockerfile"},
		{name: "libpod containerfile missing", target: "/libpod/build", body: mustBuildContextTar(t, "other.txt", "x"), wantReason: "unable to inspect Dockerfile"},
		{name: "zstd body", target: "/build", body: []byte{0x28, 0xB5, 0x2F, 0xFD, 1, 2, 3, 4, 5, 6}, wantReason: "unable to inspect Dockerfile"},
		{name: "body that is not a Dockerfile", target: "/build", contentType: "application/octet-stream", body: []byte("\x00\x01binary"), wantReason: "unable to inspect Dockerfile"},
		{name: "multipart", target: "/libpod/build", contentType: "multipart/form-data; boundary=x", body: []byte("x"), wantReason: "multipart"},
		{name: "libpod local build", target: "/libpod/local/build", body: []byte("x"), wantReason: "daemon-host"},
		{name: "gzip tar is readable", target: "/build", contentType: "application/gzip", body: gz},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			reason := inspectBaseImageBuild(t, baseImageBuildOptions(true), tt.target, tt.contentType, tt.body)
			assertBaseImageReason(t, reason, tt.wantReason, tt.target)
		})
	}
}

func TestBuildRestrictBaseImagesRawDockerfileBody(t *testing.T) {
	t.Parallel()
	reason := inspectBaseImageBuild(t, baseImageBuildOptions(true), "/build", "text/plain", []byte("FROM evil.io/x\n"))
	assertBaseImageReason(t, reason, `registry "evil.io"`, "/build")
	reason = inspectBaseImageBuild(t, baseImageBuildOptions(true), "/build", "text/plain", []byte("FROM alpine\n"))
	assertBaseImageReason(t, reason, "", "/build")
}

func TestBuildRestrictBaseImagesCombinesWithRunRestriction(t *testing.T) {
	t.Parallel()
	opts := baseImageBuildOptions(true)
	opts.AllowRunInstructions = false
	opts.AllowRemoteContext = false
	body := mustBuildContextTar(t, "Dockerfile", "FROM evil.io/x\n")
	assertBaseImageReason(t, inspectBaseImageBuild(t, opts, "/build", "application/x-tar", body), `registry "evil.io"`, "/build")
	body = mustBuildContextTar(t, "Dockerfile", "FROM alpine\nRUN id\n")
	assertBaseImageReason(t, inspectBaseImageBuild(t, opts, "/build", "application/x-tar", body), "RUN instructions", "/build")
}

func TestBuildRestrictBaseImagesOffChangesNothing(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		target      string
		contentType string
		body        []byte
	}{
		{name: "denied registry", target: "/build", body: mustBuildContextTar(t, "Dockerfile", "FROM evil.io/x\n")},
		{name: "syntax frontend", target: "/build", body: mustBuildContextTar(t, "Dockerfile", "# syntax=evil.io/f\nFROM alpine\n")},
		{name: "cachefrom", target: "/build?cachefrom=%5B%22evil.io%2Fa%22%5D", body: mustBuildContextTar(t, "Dockerfile", "FROM alpine\n")},
		{name: "session", target: "/build?version=2&session=abc", body: mustBuildContextTar(t, "Dockerfile", "FROM alpine\n")},
		{name: "unresolved arg", target: "/build", body: mustBuildContextTar(t, "Dockerfile", "FROM ${NOPE}\n")},
		{name: "dockerfile not in tar", target: "/build", body: mustBuildContextTar(t, "other.txt", "x")},
		{name: "empty body", target: "/build", body: []byte{}},
		{name: "no body", target: "/build"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if reason := inspectBaseImageBuild(t, baseImageBuildOptions(false), tt.target, tt.contentType, tt.body); reason != "" {
				t.Fatalf("reason = %q, want allowed", reason)
			}
		})
	}
}

func TestBuildRestrictBaseImagesRefusesLocalBuildEvenWithBlindWrites(t *testing.T) {
	t.Parallel()
	opts := baseImageBuildOptions(true)
	opts.AllowBlindWrites = true
	reason := inspectBaseImageBuild(t, opts, "/libpod/local/build?localcontextdir=%2Fsrc", "", []byte("x"))
	assertBaseImageReason(t, reason, "daemon host", "/libpod/local/build")
	opts.RestrictBaseImagesToImagePull = false
	if reason := inspectBaseImageBuild(t, opts, "/libpod/local/build?localcontextdir=%2Fsrc", "", []byte("x")); reason != "" {
		t.Fatalf("option off: reason = %q, want allowed", reason)
	}
}

// Blind writes skip the general multipart refusal, so the base image
// restriction has to refuse these itself.
func TestBuildRestrictBaseImagesRefusesMultipartEvenWithBlindWrites(t *testing.T) {
	t.Parallel()
	opts := baseImageBuildOptions(true)
	opts.AllowBlindWrites = true
	const boundary = "--x\r\n\r\nFROM evil.example/app\r\n--x--\r\n"
	for _, contentType := range []string{"multipart/form-data; boundary=x", " Multipart/Mixed; boundary=x"} {
		for _, path := range []string{"/build", "/libpod/build"} {
			reason := inspectBaseImageBuild(t, opts, path, contentType, []byte(boundary))
			if !strings.Contains(reason, "restrict_base_images_to_image_pull") {
				t.Errorf("%s %q: reason = %q, want the multipart refusal", path, contentType, reason)
			}
		}
	}
}

func TestBuildkitPolicyRefusesTunnelsWhenBaseImagesRestricted(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/session", "/grpc", "/moby.buildkit.v1.Control/Solve"} {
		for _, configured := range []bool{false, true} {
			req := httptest.NewRequest(http.MethodPost, path, nil)
			reason, err := newBuildkitPolicy(BuildkitOptions{TunnelConfigured: configured, RestrictBaseImages: true}).inspect(testLogger(), req, path)
			if err != nil || !strings.Contains(reason, "restrict_base_images_to_image_pull") {
				t.Fatalf("%s configured=%v: reason = %q, err = %v, want the base image refusal", path, configured, reason, err)
			}
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/session", nil)
	reason, _ := newBuildkitPolicy(BuildkitOptions{}).inspect(testLogger(), req, "/session")
	if reason != "" {
		t.Fatalf("option off: reason = %q, want allowed", reason)
	}
}

func TestBuildPolicyConfigCopiesImagePull(t *testing.T) {
	t.Parallel()
	cfg := PolicyConfig{
		Build:     BuildOptions{RestrictBaseImagesToImagePull: true},
		ImagePull: ImagePullOptions{AllowedRegistries: []string{"ghcr.io"}},
	}
	opts := cfg.buildOptions()
	if !opts.RestrictBaseImagesToImagePull || len(opts.imagePull.AllowedRegistries) != 1 {
		t.Fatalf("buildOptions() = %+v, want image_pull copied in", opts)
	}
}

func TestBuildRestrictBaseImagesPodmanImageParams(t *testing.T) {
	t.Parallel()
	const dockerfile = "FROM ghcr.io/acme/app\n"
	tests := []struct {
		name       string
		query      string
		wantReason string
	}{
		{name: "allowed from", query: "from=ghcr.io/acme/base"},
		{name: "empty from", query: "from="},
		{name: "denied from", query: "from=evil.io/x", wantReason: `registry "evil.io" is not allowlisted`},
		{name: "unqualified from", query: "from=alpine", wantReason: "registries.conf"},
		{name: "not a plain from", query: "from=ghcr.io/a%20b", wantReason: "not a plain image reference"},
		{name: "repeated from", query: "from=ghcr.io/a&from=evil.io/x", wantReason: "build denied: ambiguous from query parameter (repeated, or not spelled \"from\")"},
		{name: "other spelling of from", query: "From=evil.io/x", wantReason: "build denied: ambiguous from query parameter (repeated, or not spelled \"from\")"},
		{name: "allowed sbom scanner image", query: "sbom-scanner-image=ghcr.io/anchore/syft&sbom-output=/o"},
		{name: "denied sbom scanner image", query: "sbom-scanner-image=evil.io/scan", wantReason: `registry "evil.io" is not allowlisted`},
		{name: "repeated sbom scanner image", query: "sbom-scanner-image=ghcr.io/a&sbom-scanner-image=evil.io/x", wantReason: "build denied: ambiguous sbom-scanner-image query parameter (repeated, or not spelled \"sbom-scanner-image\")"},
		{name: "empty sbom values are inert", query: "sbom-output="},
		{name: "sourcePolicy", query: "sourcePolicy=%7B%7D", wantReason: "sourcePolicy"},
		{name: "empty sourcePolicy", query: "sourcePolicy=", wantReason: "sourcePolicy"},
		{name: "sourcepolicy other spelling", query: "sourcepolicy=%7B%7D", wantReason: "sourcePolicy"},
		{name: "unrelated build controls", query: "platform=linux/amd64&pull=1&pullpolicy=always&registry=evil.io&retry=3&unsetenv=A"},
	}
	for _, tt := range tests {
		for _, route := range []struct {
			name   string
			target string
			podman bool
			grant  bool
		}{
			{name: "compat on podman upstream", target: "/build?", podman: true},
			{name: "compat on podman upstream with from granted", target: "/build?", podman: true, grant: true},
			{name: "libpod", target: "/libpod/build?"},
			{name: "libpod with from granted", target: "/libpod/build?", grant: true},
		} {
			// Without the grant a RUN-enabled Podman build refuses `from` and the
			// scanner image on its own, before the base image check is reached.
			if !route.grant && (strings.Contains(strings.ToLower(tt.query), "from=") || strings.Contains(tt.query, "sbom-scanner-image=ghcr") || strings.Contains(tt.query, "sbom-scanner-image=evil")) {
				continue
			}
			t.Run(tt.name+"/"+route.name, func(t *testing.T) {
				t.Parallel()
				opts := baseImageBuildOptions(true)
				opts.PodmanUpstream = route.podman
				opts.AllowBlindWrites = true
				if route.grant {
					opts.AllowedPodmanControls = []string{"from", "sbom-scanner-image"}
				}
				body := mustBuildContextTar(t, "Dockerfile", dockerfile)
				if strings.HasPrefix(route.target, "/libpod") {
					body = mustBuildContextTar(t, "Containerfile", dockerfile)
				}
				got := inspectBaseImageBuild(t, opts, route.target+tt.query, "application/x-tar", body)
				if tt.wantReason == "" {
					if got != "" {
						t.Fatalf("reason = %q, want allowed", got)
					}
					return
				}
				if !reasonMatches(got, tt.wantReason) {
					t.Fatalf("reason = %q, want %q", got, tt.wantReason)
				}
			})
		}
	}
}

func TestBuildRestrictBaseImagesOffIgnoresPodmanImageParams(t *testing.T) {
	t.Parallel()
	for _, query := range []string{"from=evil.io/x", "sbom-scanner-image=evil.io/scan", "sbom-output=/o", "sourcePolicy=%7B%7D"} {
		for _, target := range []string{"/build?", "/libpod/build?"} {
			opts := baseImageBuildOptions(false)
			opts.PodmanUpstream = true
			opts.AllowedPodmanControls = []string{"from", "sbom-scanner-image"}
			opts.AllowBlindWrites = true
			body := mustBuildContextTar(t, "Dockerfile", "FROM ghcr.io/acme/app\n")
			if got := inspectBaseImageBuild(t, opts, target+query, "application/x-tar", body); got != "" {
				t.Fatalf("%s%s: reason = %q, want allowed", target, query, got)
			}
		}
	}
}
