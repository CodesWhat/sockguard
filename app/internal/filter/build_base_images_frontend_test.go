package filter

import (
	"net/url"
	"strings"
	"testing"
)

const frontendTestDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func syntaxArgQuery(value string) string {
	return "buildargs=" + url.QueryEscape(`{"BUILDKIT_SYNTAX":"`+value+`"}`)
}

func TestBuildRestrictBaseImagesOfficialFrontend(t *testing.T) {
	t.Parallel()
	hubAllowed := baseImageBuildOptions(true)
	hubAllowed.imagePull.AllowedRegistries = append(hubAllowed.imagePull.AllowedRegistries, "docker.io")
	hubDenied := baseImageBuildOptions(true)

	const base = "FROM ghcr.io/acme/base\n"
	tests := []struct {
		name       string
		dockerfile string
		query      string
		opts       BuildOptions
		wantReason string
	}{
		// Each spelling of the official frontend, allowlisted and not.
		{name: "bare spelling allowlisted", dockerfile: "# syntax=docker/dockerfile:1\n" + base, opts: hubAllowed},
		{name: "bare spelling not allowlisted", dockerfile: "# syntax=docker/dockerfile:1\n" + base, opts: hubDenied, wantReason: `registry "docker.io" is not allowlisted (syntax frontend "docker/dockerfile:1"`},
		{name: "docker.io spelling allowlisted", dockerfile: "# syntax=docker.io/docker/dockerfile:1\n" + base, opts: hubAllowed},
		{name: "docker.io spelling not allowlisted", dockerfile: "# syntax=docker.io/docker/dockerfile:1\n" + base, opts: hubDenied, wantReason: `registry "docker.io" is not allowlisted (syntax frontend`},
		{name: "index.docker.io spelling allowlisted", dockerfile: "# syntax=index.docker.io/docker/dockerfile:1\n" + base, opts: hubAllowed},
		{name: "index.docker.io spelling not allowlisted", dockerfile: "# syntax=index.docker.io/docker/dockerfile:1\n" + base, opts: hubDenied, wantReason: `registry "docker.io" is not allowlisted (syntax frontend`},
		{name: "minor tag", dockerfile: "# syntax=docker/dockerfile:1.7\n" + base, opts: hubAllowed},
		{name: "patch tag", dockerfile: "# syntax=docker/dockerfile:1.7.1\n" + base, opts: hubAllowed},
		{name: "digest pinned", dockerfile: "# syntax=docker/dockerfile@" + frontendTestDigest + "\n" + base, opts: hubAllowed},
		{name: "tag and digest pinned", dockerfile: "# syntax=docker/dockerfile:1.7@" + frontendTestDigest + "\n" + base, opts: hubAllowed},
		{name: "digest pinned not allowlisted", dockerfile: "# syntax=docker/dockerfile@" + frontendTestDigest + "\n" + base, opts: hubDenied, wantReason: `registry "docker.io" is not allowlisted`},

		// Labs and anything off the stable channels.
		{name: "labs tag", dockerfile: "# syntax=docker/dockerfile:labs\n" + base, opts: hubAllowed, wantReason: "not the official"},
		{name: "major labs tag", dockerfile: "# syntax=docker/dockerfile:1-labs\n" + base, opts: hubAllowed, wantReason: "not the official"},
		{name: "minor labs tag", dockerfile: "# syntax=docker/dockerfile:1.7-labs\n" + base, opts: hubAllowed, wantReason: "not the official"},
		{name: "latest tag", dockerfile: "# syntax=docker/dockerfile:latest\n" + base, opts: hubAllowed, wantReason: "not the official"},
		{name: "no tag", dockerfile: "# syntax=docker/dockerfile\n" + base, opts: hubAllowed, wantReason: "no stable tag or digest"},

		// Any other frontend, even from an allowlisted registry.
		{name: "custom frontend", dockerfile: "# syntax=evil.io/frontend:1\n" + base, opts: hubAllowed, wantReason: "not the official"},
		{name: "custom frontend on an allowlisted registry", dockerfile: "# syntax=ghcr.io/acme/frontend:1\n" + base, opts: hubAllowed, wantReason: "not the official"},
		{name: "frontend with extra arguments", dockerfile: "# syntax=docker/dockerfile:1 --x\n" + base, opts: hubAllowed, wantReason: "more than a bare image reference"},
		{name: "JSON form", dockerfile: `{"syntax":"docker/dockerfile:1"}`, opts: hubAllowed, wantReason: "JSON form"},

		// More than one syntax line in the leading comments.
		{name: "two syntax lines, same value", dockerfile: "# syntax=docker/dockerfile:1\n# syntax=docker/dockerfile:1\n" + base, opts: hubAllowed, wantReason: "more than one syntax directive"},
		{name: "two syntax lines, different values", dockerfile: "# syntax=docker/dockerfile:1\n# syntax=evil.io/f\n" + base, opts: hubAllowed, wantReason: "more than one syntax directive"},
		{name: "second syntax line after an unknown directive", dockerfile: "# syntax=docker/dockerfile:1\n# foo=bar\n// syntax=evil.io/f\n" + base, opts: hubAllowed, wantReason: "more than one syntax directive"},
		{name: "second syntax line after a blank line", dockerfile: "# syntax=docker/dockerfile:1\n\n# SYNTAX = evil.io/f\n" + base, opts: hubAllowed, wantReason: "more than one syntax directive"},
		{name: "two syntax lines beside an official build arg", dockerfile: "# syntax=evil.io/f\n# syntax=evil.io/g\n" + base, query: syntaxArgQuery("docker/dockerfile:1"), opts: hubAllowed, wantReason: "more than one syntax directive"},

		// Case and whitespace in the directive.
		{name: "directive key in upper case", dockerfile: "# SYNTAX=docker/dockerfile:1\n" + base, opts: hubAllowed},
		{name: "whitespace around the equals sign", dockerfile: "#  syntax  =  docker/dockerfile:1  \n" + base, opts: hubAllowed},
		{name: "slash comment form", dockerfile: "// syntax=docker/dockerfile:1\n" + base, opts: hubAllowed},
		{name: "upper-case repository", dockerfile: "# syntax=Docker/dockerfile:1\n" + base, opts: hubAllowed, wantReason: "not the official"},
		{name: "directive after an instruction is a comment", dockerfile: base + "# syntax=evil.io/f\n", opts: hubAllowed},

		// BUILDKIT_SYNTAX, same rules, and it wins over the directive.
		{name: "build arg official", dockerfile: base, query: syntaxArgQuery("docker/dockerfile:1"), opts: hubAllowed},
		{name: "build arg official not allowlisted", dockerfile: base, query: syntaxArgQuery("docker/dockerfile:1"), opts: hubDenied, wantReason: `registry "docker.io" is not allowlisted (syntax frontend`},
		{name: "build arg docker.io spelling", dockerfile: base, query: syntaxArgQuery("docker.io/docker/dockerfile:1.7"), opts: hubAllowed},
		{name: "build arg digest pinned", dockerfile: base, query: syntaxArgQuery("index.docker.io/docker/dockerfile@" + frontendTestDigest), opts: hubAllowed},
		{name: "build arg labs", dockerfile: base, query: syntaxArgQuery("docker/dockerfile:1-labs"), opts: hubAllowed, wantReason: "BUILDKIT_SYNTAX"},
		{name: "build arg custom", dockerfile: base, query: syntaxArgQuery("evil.io/f"), opts: hubAllowed, wantReason: "BUILDKIT_SYNTAX"},
		{name: "build arg wins over a custom directive", dockerfile: "# syntax=evil.io/f\n" + base, query: syntaxArgQuery("docker/dockerfile:1"), opts: hubAllowed},
		{name: "build arg custom wins over an official directive", dockerfile: "# syntax=docker/dockerfile:1\n" + base, query: syntaxArgQuery("evil.io/f"), opts: hubAllowed, wantReason: "BUILDKIT_SYNTAX"},
		{name: "null build arg is no build arg, so the directive reads", dockerfile: "# syntax=evil.io/f\n" + base, query: "buildargs=" + url.QueryEscape(`{"BUILDKIT_SYNTAX":null}`), opts: hubAllowed, wantReason: "not the official"},
		{name: "null build arg and no directive", dockerfile: base, query: "buildargs=" + url.QueryEscape(`{"BUILDKIT_SYNTAX":null}`), opts: hubAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			target := "/build"
			if tt.query != "" {
				target += "?" + tt.query
			}
			body := mustBuildContextTar(t, "Dockerfile", tt.dockerfile)
			reason := inspectBaseImageBuild(t, tt.opts, target, "application/x-tar", body)
			assertBaseImageReason(t, reason, tt.wantReason, "/build")
		})
	}
}

// The native libpod route reads an unqualified name through registries.conf,
// so only a qualified spelling of the frontend gets through there.
func TestBuildRestrictBaseImagesOfficialFrontendLibpod(t *testing.T) {
	t.Parallel()
	opts := baseImageBuildOptions(true)
	opts.imagePull.AllowedRegistries = append(opts.imagePull.AllowedRegistries, "docker.io")
	const base = "FROM ghcr.io/acme/base\n"

	body := mustBuildContextTar(t, "Dockerfile", "# syntax=docker.io/docker/dockerfile:1\n"+base)
	if reason := inspectBaseImageBuild(t, opts, "/libpod/build", "application/x-tar", body); reason != "" {
		t.Fatalf("qualified frontend reason = %q, want allowed", reason)
	}
	body = mustBuildContextTar(t, "Dockerfile", "# syntax=docker/dockerfile:1\n"+base)
	if reason := inspectBaseImageBuild(t, opts, "/libpod/build", "application/x-tar", body); !strings.Contains(reason, "registries.conf") {
		t.Fatalf("unqualified frontend reason = %q, want the registries.conf refusal", reason)
	}
}
