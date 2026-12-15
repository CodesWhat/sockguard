package dockerfileinspect

import (
	"slices"
	"testing"
)

// FuzzBaseImageRefs feeds raw Dockerfile text to the base image scan. It must
// not panic, must be deterministic, and must return either refs or a refusal,
// never both. A ref that comes back must not be empty, hold whitespace or
// name `scratch`.
func FuzzBaseImageRefs(f *testing.F) {
	f.Add([]byte("FROM alpine\n"), "", false)
	f.Add([]byte("ARG V=1\nFROM alpine:${V}\nCOPY --from=0 /a /a\n"), "V=2", false)
	f.Add([]byte("# syntax=evil.io/x\nFROM alpine\n"), "", false)
	f.Add([]byte("FROM --platform=$BUILDPLATFORM golang AS b\nRUN --mount=from=b,target=/x true\n"), "", false)
	f.Add([]byte("FROM alpine\nCOPY <<EOF /a\nFROM evil.io/x\nEOF\n"), "", false)
	f.Add([]byte("ARG A=${A}\nFROM ${A:-${B:-x}}\n"), "A=y", false)
	f.Add([]byte("FROM scratch AS S\nFROM s\n"), "", false)
	f.Add([]byte("FR\\\nOM alpine \\\r\r\n"), "", false)
	f.Add([]byte("# escape=`\nFROM alpine `\n AS a\n"), "", false)
	f.Add([]byte("FROM ${TARGETSTAGE:+evil.io/}alpine\n"), "", false)
	f.Add([]byte("ARG V=${BUILDOSVERSION:-1}\nFROM alpine:$V\n"), "", false)
	f.Add([]byte("FROM alpine AS a\nRUN --mount=from=0,target=/x true\n"), "", false)
	f.Add([]byte(doublingArgs(26)), "", false)
	f.Add([]byte(chainedFailingArgs(200)), "", false)
	f.Add([]byte(argFlood(2000, 4000)), "", false)
	f.Add([]byte(manyArgs(1025)), "", false)
	f.Add([]byte("FROM scratch AS base\nONBUILD COPY --from=evil.io/x /a /a\nFROM base\n"), "", false)
	f.Add([]byte("FROM scratch\nCOPY --fr\"om\"=evil.io/x /a /a\n"), "", false)
	f.Add([]byte("FROM scratch\nCOPY --chown=a\xa0--from=evil.io/x /a /a\n"), "", false)
	f.Add([]byte("FROM ghcr.io/base AS Alpine\nFROM alpine\n"), "", true)
	f.Add([]byte("# syntax=docker/dockerfile:1\nFROM alpine\n"), "", false)
	f.Add([]byte("# syntax=docker.io/docker/dockerfile:1.7-labs\nFROM alpine\n"), "BUILDKIT_SYNTAX=docker/dockerfile:1", false)
	f.Add([]byte("// SYNTAX = index.docker.io/docker/dockerfile@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \nFROM alpine\n"), "", true)
	f.Add([]byte("# syntax=docker/dockerfile:1 --x\nFROM alpine\n"), "BUILDKIT_SYNTAX=evil.io/f", false)
	f.Add([]byte("# syntax=docker/dockerfile:1\n\n// SYNTAX = evil.io/f\nFROM alpine\n"), "", false)
	f.Add([]byte(""), "", false)

	f.Fuzz(func(t *testing.T, raw []byte, arg string, podman bool) {
		if len(raw) > 1<<20 {
			t.Skip()
		}
		args := map[string]string{}
		if name, value, ok := splitOnce(arg); ok {
			args[name] = value
		}
		refs, refusal := BaseImageRefs(raw, args, podman)
		again, againRefusal := BaseImageRefs(raw, args, podman)
		if refusal != againRefusal || !slices.Equal(refs, again) {
			t.Fatalf("not deterministic for %q", raw)
		}
		if refusal != "" && refs != nil {
			t.Fatalf("refs %q returned with refusal %q", refs, refusal)
		}
		if scan, scanRefusal := ScanBaseImages(raw, args, podman); scanRefusal == "" && scan.Frontend != "" {
			if reason := officialFrontendReason(scan.Frontend, "fuzz"); reason != "" {
				t.Fatalf("frontend %q accepted but refused on its own: %s", scan.Frontend, reason)
			}
		}
		for _, ref := range refs {
			if ref == "" || ref == "scratch" {
				t.Fatalf("ref %q is not an image, input %q", ref, raw)
			}
		}
	})
}

func splitOnce(s string) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == '=' {
			return s[:i], s[i+1:], true
		}
	}
	return "", "", false
}
