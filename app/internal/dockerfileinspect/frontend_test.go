package dockerfileinspect

import (
	"slices"
	"strings"
	"testing"
)

const testDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestScanBaseImagesSyntaxFrontend(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		dockerfile   string
		buildArgs    map[string]string
		podman       bool
		wantFrontend string
		wantRefs     []string
		wantRefusal  string
	}{
		{name: "no frontend", dockerfile: "FROM alpine\n", wantRefs: []string{"alpine"}},
		{name: "bare name with major tag", dockerfile: "# syntax=docker/dockerfile:1\nFROM alpine\n", wantFrontend: "docker/dockerfile:1", wantRefs: []string{"alpine"}},
		{name: "docker.io spelling", dockerfile: "# syntax=docker.io/docker/dockerfile:1\nFROM alpine\n", wantFrontend: "docker.io/docker/dockerfile:1", wantRefs: []string{"alpine"}},
		{name: "index.docker.io spelling", dockerfile: "# syntax=index.docker.io/docker/dockerfile:1\nFROM alpine\n", wantFrontend: "index.docker.io/docker/dockerfile:1", wantRefs: []string{"alpine"}},
		{name: "major.minor tag", dockerfile: "# syntax=docker/dockerfile:1.7\n", wantFrontend: "docker/dockerfile:1.7"},
		{name: "major.minor.patch tag", dockerfile: "# syntax=docker/dockerfile:1.7.1\n", wantFrontend: "docker/dockerfile:1.7.1"},
		{name: "digest only", dockerfile: "# syntax=docker/dockerfile@" + testDigest + "\n", wantFrontend: "docker/dockerfile@" + testDigest},
		{name: "tag and digest", dockerfile: "# syntax=docker/dockerfile:1.7@" + testDigest + "\n", wantFrontend: "docker/dockerfile:1.7@" + testDigest},
		{name: "docker.io with digest", dockerfile: "# syntax=docker.io/docker/dockerfile@" + testDigest + "\n", wantFrontend: "docker.io/docker/dockerfile@" + testDigest},
		{name: "directive key in upper case", dockerfile: "# SYNTAX=docker/dockerfile:1\n", wantFrontend: "docker/dockerfile:1"},
		{name: "whitespace around the equals sign", dockerfile: "#   syntax  =   docker/dockerfile:1   \nFROM alpine\n", wantFrontend: "docker/dockerfile:1", wantRefs: []string{"alpine"}},
		{name: "slash comment form", dockerfile: "// syntax=docker/dockerfile:1\n", wantFrontend: "docker/dockerfile:1"},
		{name: "after a shebang and BOM", dockerfile: "\xef\xbb\xbf#!/bin/sh\n# syntax=docker/dockerfile:1\n", wantFrontend: "docker/dockerfile:1"},
		{name: "after another directive", dockerfile: "# escape=`\n# syntax=docker/dockerfile:1\nFROM alpine\n", wantFrontend: "docker/dockerfile:1", wantRefs: []string{"alpine"}},
		{name: "CRLF line endings", dockerfile: "# syntax=docker/dockerfile:1\r\nFROM alpine\r\n", wantFrontend: "docker/dockerfile:1", wantRefs: []string{"alpine"}},

		{name: "labs tag", dockerfile: "# syntax=docker/dockerfile:labs\n", wantRefusal: "not the official"},
		{name: "major labs tag", dockerfile: "# syntax=docker/dockerfile:1-labs\n", wantRefusal: "not the official"},
		{name: "minor labs tag", dockerfile: "# syntax=docker/dockerfile:1.7-labs\n", wantRefusal: "not the official"},
		{name: "patch labs tag", dockerfile: "# syntax=docker/dockerfile:1.7.1-labs\n", wantRefusal: "not the official"},
		{name: "labs tag with digest", dockerfile: "# syntax=docker/dockerfile:1-labs@" + testDigest + "\n", wantRefusal: "not the official"},
		{name: "latest tag", dockerfile: "# syntax=docker/dockerfile:latest\n", wantRefusal: "not the official"},
		{name: "no tag or digest", dockerfile: "# syntax=docker/dockerfile\n", wantRefusal: "no stable tag or digest"},
		{name: "docker.io with no tag or digest", dockerfile: "# syntax=docker.io/docker/dockerfile\n", wantRefusal: "no stable tag or digest"},
		{name: "four-part tag", dockerfile: "# syntax=docker/dockerfile:1.7.1.2\n", wantRefusal: "not the official"},
		{name: "empty tag", dockerfile: "# syntax=docker/dockerfile:\n", wantRefusal: "not the official"},
		{name: "short digest", dockerfile: "# syntax=docker/dockerfile@sha256:abcd\n", wantRefusal: "not the official"},
		{name: "upper-case digest", dockerfile: "# syntax=docker/dockerfile@sha256:" + strings.ToUpper(testDigest[7:]) + "\n", wantRefusal: "not the official"},
		{name: "upper-case repository", dockerfile: "# syntax=Docker/dockerfile:1\n", wantRefusal: "not the official"},
		{name: "upper-case registry", dockerfile: "# syntax=Docker.io/docker/dockerfile:1\n", wantRefusal: "not the official"},
		{name: "custom frontend", dockerfile: "# syntax=evil.io/frontend:1\n", wantRefusal: "not the official"},
		{name: "custom frontend with a similar name", dockerfile: "# syntax=docker/dockerfile-upstream:1\n", wantRefusal: "not the official"},
		{name: "another registry's copy", dockerfile: "# syntax=ghcr.io/docker/dockerfile:1\n", wantRefusal: "not the official"},
		{name: "library namespace", dockerfile: "# syntax=docker.io/library/dockerfile:1\n", wantRefusal: "not the official"},
		{name: "extra frontend arguments", dockerfile: "# syntax=docker/dockerfile:1 --evil\n", wantRefusal: "more than a bare image reference"},
		{name: "tab inside the value", dockerfile: "# syntax=docker/dockerfile:1\t--evil\n", wantRefusal: "more than a bare image reference"},
		{name: "JSON form", dockerfile: `{"syntax":"docker/dockerfile:1"}`, wantRefusal: "JSON form"},
		{name: "JSON form in another case", dockerfile: `{"Syntax":"docker/dockerfile:1"}`, wantRefusal: "JSON form"},
		{name: "two syntax lines, same value", dockerfile: "# syntax=docker/dockerfile:1\n# syntax=docker/dockerfile:1\nFROM alpine\n", wantRefusal: "more than one syntax directive"},
		{name: "two syntax lines, different values", dockerfile: "# syntax=docker/dockerfile:1\n# syntax=evil.io/f\nFROM alpine\n", wantRefusal: "more than one syntax directive"},
		{name: "second syntax line after an unknown directive", dockerfile: "# syntax=docker/dockerfile:1\n# foo=bar\n# syntax=evil.io/f\nFROM alpine\n", wantRefusal: "more than one syntax directive"},
		{name: "second syntax line after a blank line", dockerfile: "# syntax=docker/dockerfile:1\n\n# syntax=evil.io/f\nFROM alpine\n", wantRefusal: "more than one syntax directive"},
		{name: "second syntax line after an ordinary comment", dockerfile: "# syntax=docker/dockerfile:1\n# hello\n// SYNTAX = evil.io/f\nFROM alpine\n", wantRefusal: "more than one syntax directive"},
		{name: "second syntax line with leading whitespace", dockerfile: "# syntax=docker/dockerfile:1\n   #   Syntax =evil.io/f\nFROM alpine\n", wantRefusal: "more than one syntax directive"},
		{name: "two syntax lines and a build arg", dockerfile: "# syntax=evil.io/f\n# syntax=evil.io/g\nFROM alpine\n", buildArgs: map[string]string{"BUILDKIT_SYNTAX": "docker/dockerfile:1"}, wantRefusal: "more than one syntax directive"},
		{name: "second syntax line past a 70000-byte comment", dockerfile: "# syntax=docker/dockerfile:1\n# " + strings.Repeat("x", 70000) + "\n# syntax=evil.io/f\nFROM alpine\n", wantRefusal: "more than one syntax directive"},
		{name: "second syntax line past a 70000-byte slash comment", dockerfile: "# syntax=docker/dockerfile:1\n//" + strings.Repeat(" ", 70000) + "\n# syntax=evil.io/f\nFROM alpine\n", wantRefusal: "more than one syntax directive"},
		{name: "second syntax line after an instruction is a comment", dockerfile: "# syntax=docker/dockerfile:1\nFROM alpine\n# syntax=evil.io/f\n", wantFrontend: "docker/dockerfile:1", wantRefs: []string{"alpine"}},
		{name: "unknown directive before syntax ends the block", dockerfile: "# foo=bar\n# syntax=evil.io/f\nFROM alpine\n", wantRefs: []string{"alpine"}},
		{name: "blank line before syntax ends the block", dockerfile: "\n# syntax=evil.io/f\nFROM alpine\n", wantRefs: []string{"alpine"}},
		{name: "directive after an instruction is a comment", dockerfile: "FROM alpine\n# syntax=evil.io/f\n", wantRefs: []string{"alpine"}},
		{name: "hash and slash syntax lines", dockerfile: "# syntax=docker/dockerfile:1\n// syntax=evil.io/f\n", wantRefusal: "more than one syntax directive"},
		{name: "slash then hash syntax lines", dockerfile: "// syntax=evil.io/f\n# syntax=docker/dockerfile:1\n", wantRefusal: "more than one syntax directive"},

		{name: "build arg official", dockerfile: "FROM alpine\n", buildArgs: map[string]string{"BUILDKIT_SYNTAX": "docker/dockerfile:1"}, wantFrontend: "docker/dockerfile:1", wantRefs: []string{"alpine"}},
		{name: "build arg docker.io spelling", dockerfile: "FROM alpine\n", buildArgs: map[string]string{"BUILDKIT_SYNTAX": "docker.io/docker/dockerfile:1.7"}, wantFrontend: "docker.io/docker/dockerfile:1.7", wantRefs: []string{"alpine"}},
		{name: "build arg index.docker.io digest", dockerfile: "FROM alpine\n", buildArgs: map[string]string{"BUILDKIT_SYNTAX": "index.docker.io/docker/dockerfile@" + testDigest}, wantFrontend: "index.docker.io/docker/dockerfile@" + testDigest, wantRefs: []string{"alpine"}},
		{name: "build arg with surrounding whitespace", dockerfile: "FROM alpine\n", buildArgs: map[string]string{"BUILDKIT_SYNTAX": "  docker/dockerfile:1  "}, wantFrontend: "docker/dockerfile:1", wantRefs: []string{"alpine"}},
		{name: "build arg labs", dockerfile: "FROM alpine\n", buildArgs: map[string]string{"BUILDKIT_SYNTAX": "docker/dockerfile:1-labs"}, wantRefusal: "BUILDKIT_SYNTAX build argument is not the official"},
		{name: "build arg custom", dockerfile: "FROM alpine\n", buildArgs: map[string]string{"BUILDKIT_SYNTAX": "evil.io/f"}, wantRefusal: "not the official"},
		{name: "build arg empty", dockerfile: "FROM alpine\n", buildArgs: map[string]string{"BUILDKIT_SYNTAX": ""}, wantRefusal: "more than a bare image reference"},
		{name: "build arg extra arguments", dockerfile: "FROM alpine\n", buildArgs: map[string]string{"BUILDKIT_SYNTAX": "docker/dockerfile:1 --evil"}, wantRefusal: "more than a bare image reference"},
		{name: "build arg is case-sensitive, so another spelling is no frontend", dockerfile: "FROM alpine\n", buildArgs: map[string]string{"buildkit_syntax": "evil.io/f"}, wantRefs: []string{"alpine"}},

		{name: "build arg wins over a custom directive", dockerfile: "# syntax=evil.io/f\nFROM alpine\n", buildArgs: map[string]string{"BUILDKIT_SYNTAX": "docker/dockerfile:1"}, wantFrontend: "docker/dockerfile:1", wantRefs: []string{"alpine"}},
		{name: "build arg custom wins over an official directive", dockerfile: "# syntax=docker/dockerfile:1\nFROM alpine\n", buildArgs: map[string]string{"BUILDKIT_SYNTAX": "evil.io/f"}, wantRefusal: "not the official"},
		{name: "build arg wins over a JSON directive", dockerfile: `{"syntax":"evil.io/f"}`, buildArgs: map[string]string{"BUILDKIT_SYNTAX": "docker/dockerfile:1"}, wantFrontend: "docker/dockerfile:1"},

		{name: "podman reads the same rule", dockerfile: "# syntax=docker.io/docker/dockerfile:1\nFROM alpine\n", podman: true, wantFrontend: "docker.io/docker/dockerfile:1", wantRefs: []string{"alpine"}},
		{name: "frontend and the Dockerfile name the same image", dockerfile: "# syntax=docker/dockerfile:1\nFROM docker/dockerfile:1\n", wantFrontend: "docker/dockerfile:1", wantRefs: []string{"docker/dockerfile:1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, refusal := ScanBaseImages([]byte(tt.dockerfile), tt.buildArgs, tt.podman)
			if tt.wantRefusal != "" {
				if !strings.Contains(refusal, tt.wantRefusal) {
					t.Fatalf("refusal = %q (result %+v), want it to contain %q", refusal, got, tt.wantRefusal)
				}
				if got.Frontend != "" || got.Refs != nil {
					t.Fatalf("result = %+v with a refusal, want none", got)
				}
				return
			}
			if refusal != "" {
				t.Fatalf("unexpected refusal %q", refusal)
			}
			if got.Frontend != tt.wantFrontend {
				t.Fatalf("frontend = %q, want %q", got.Frontend, tt.wantFrontend)
			}
			if !slices.Equal(got.Refs, tt.wantRefs) {
				t.Fatalf("refs = %q, want %q", got.Refs, tt.wantRefs)
			}
		})
	}
}

// BaseImageRefs hands back the frontend ahead of the images, so a caller that
// only checks the list holds the frontend to its rules too.
func TestBaseImageRefsIncludesFrontend(t *testing.T) {
	t.Parallel()
	refs, refusal := BaseImageRefs([]byte("# syntax=docker/dockerfile:1\nFROM alpine\n"), nil, false)
	if refusal != "" {
		t.Fatalf("unexpected refusal %q", refusal)
	}
	if want := []string{"docker/dockerfile:1", "alpine"}; !slices.Equal(refs, want) {
		t.Fatalf("refs = %q, want %q", refs, want)
	}
}

func TestSyntaxValue(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		dockerfile   string
		wantFrontend string
		wantValue    string
		wantJSON     bool
	}{
		{name: "none", dockerfile: "FROM alpine\n"},
		{name: "directive", dockerfile: "# syntax=a/b:1\n", wantFrontend: "a/b:1", wantValue: "a/b:1"},
		{name: "directive with arguments", dockerfile: "# syntax=a/b:1 --x\n", wantFrontend: "a/b:1", wantValue: "a/b:1 --x"},
		{name: "JSON", dockerfile: `{"syntax":"a/b:1"}`, wantFrontend: "a/b:1", wantValue: "a/b:1", wantJSON: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			frontend, value, viaJSON := SyntaxValue([]byte(tt.dockerfile))
			if frontend != tt.wantFrontend || value != tt.wantValue || viaJSON != tt.wantJSON {
				t.Fatalf("SyntaxValue = (%q, %q, %v), want (%q, %q, %v)", frontend, value, viaJSON, tt.wantFrontend, tt.wantValue, tt.wantJSON)
			}
		})
	}
}
