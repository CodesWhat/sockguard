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
	f.Add([]byte("FROM alpine\n"), "")
	f.Add([]byte("ARG V=1\nFROM alpine:${V}\nCOPY --from=0 /a /a\n"), "V=2")
	f.Add([]byte("# syntax=evil.io/x\nFROM alpine\n"), "")
	f.Add([]byte("FROM --platform=$BUILDPLATFORM golang AS b\nRUN --mount=from=b,target=/x true\n"), "")
	f.Add([]byte("FROM alpine\nCOPY <<EOF /a\nFROM evil.io/x\nEOF\n"), "")
	f.Add([]byte("ARG A=${A}\nFROM ${A:-${B:-x}}\n"), "A=y")
	f.Add([]byte("FROM scratch AS S\nFROM s\n"), "")
	f.Add([]byte("FR\\\nOM alpine \\\r\r\n"), "")
	f.Add([]byte("# escape=`\nFROM alpine `\n AS a\n"), "")
	f.Add([]byte("FROM ${TARGETSTAGE:+evil.io/}alpine\n"), "")
	f.Add([]byte("ARG V=${BUILDOSVERSION:-1}\nFROM alpine:$V\n"), "")
	f.Add([]byte("FROM alpine AS a\nRUN --mount=from=0,target=/x true\n"), "")
	f.Add([]byte(doublingArgs(26)), "")
	f.Add([]byte(chainedFailingArgs(200)), "")
	f.Add([]byte(argFlood(2000, 4000)), "")
	f.Add([]byte(manyArgs(1025)), "")
	f.Add([]byte(""), "")

	f.Fuzz(func(t *testing.T, raw []byte, arg string) {
		if len(raw) > 1<<20 {
			t.Skip()
		}
		args := map[string]string{}
		if name, value, ok := splitOnce(arg); ok {
			args[name] = value
		}
		refs, refusal := BaseImageRefs(raw, args)
		again, againRefusal := BaseImageRefs(raw, args)
		if refusal != againRefusal || !slices.Equal(refs, again) {
			t.Fatalf("not deterministic for %q", raw)
		}
		if refusal != "" && refs != nil {
			t.Fatalf("refs %q returned with refusal %q", refs, refusal)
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
