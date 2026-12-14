package dockerfileinspect

import (
	"slices"
	"strings"
	"testing"
)

func TestBaseImageRefs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		dockerfile  string
		buildArgs   map[string]string
		want        []string
		wantRefusal string
	}{
		{name: "single FROM", dockerfile: "FROM alpine:3.20\n", want: []string{"alpine:3.20"}},
		{name: "lower-case keyword and extra whitespace", dockerfile: "  from    ghcr.io/acme/app:1   as   Build  \n", want: []string{"ghcr.io/acme/app:1"}},
		{name: "scratch is not an image", dockerfile: "FROM scratch\nCOPY a /a\n"},
		{name: "stage name as base", dockerfile: "FROM alpine AS base\nFROM base AS final\nFROM BASE\n", want: []string{"alpine"}},
		{name: "stage name defined later is an image", dockerfile: "FROM later AS one\nFROM alpine AS later\n", want: []string{"later", "alpine"}},
		{name: "platform flag", dockerfile: "FROM --platform=linux/arm64 alpine AS a\n", want: []string{"alpine"}},
		{name: "platform flag with builder variable", dockerfile: "FROM --platform=$BUILDPLATFORM golang:1.22 AS build\n", want: []string{"golang:1.22"}},
		{name: "flag without value", dockerfile: "FROM --platform alpine\n", wantRefusal: "has no value"},
		{name: "no image", dockerfile: "FROM\n", wantRefusal: "names no image"},
		{name: "trailing words", dockerfile: "FROM alpine AS a b\n", wantRefusal: "is not `FROM"},
		{name: "AS without a name", dockerfile: "FROM alpine AS\n", wantRefusal: "is not `FROM"},
		{name: "COPY from image", dockerfile: "FROM scratch\nCOPY --from=ghcr.io/acme/tool:1 /bin/t /t\n", want: []string{"ghcr.io/acme/tool:1"}},
		{name: "COPY from stage name any case", dockerfile: "FROM alpine AS Builder\nFROM scratch\nCOPY --from=builder /a /a\nCOPY --from=BUILDER /b /b\n", want: []string{"alpine"}},
		{name: "COPY from numeric stage", dockerfile: "FROM alpine\nFROM scratch\nCOPY --from=0 /a /a\n", want: []string{"alpine"}},
		{name: "COPY from numeric current stage", dockerfile: "FROM alpine\nCOPY --from=0 /a /a\n", wantRefusal: "not the index of an earlier stage"},
		{name: "COPY from numeric out of range", dockerfile: "FROM alpine\nFROM scratch\nCOPY --from=7 /a /a\n", wantRefusal: "not the index of an earlier stage"},
		{name: "COPY from with variable", dockerfile: "ARG T=x\nFROM scratch\nCOPY --from=$T /a /a\n", wantRefusal: "stage scope"},
		{name: "COPY from flag in upper case", dockerfile: "FROM scratch\nCOPY --FROM=evil.io/x /a /a\n", want: []string{"evil.io/x"}},
		{name: "COPY from with other flags first", dockerfile: "FROM scratch\nCOPY --chown=1:1 --from=evil.io/x /a /a\n", want: []string{"evil.io/x"}},
		{name: "ADD from", dockerfile: "FROM scratch\nADD --from=evil.io/x /a /a\n", want: []string{"evil.io/x"}},
		{name: "RUN mount from image", dockerfile: "FROM alpine\nRUN --mount=type=bind,from=ghcr.io/acme/tool:1,target=/t true\n", want: []string{"alpine", "ghcr.io/acme/tool:1"}},
		{name: "RUN mount from stage", dockerfile: "FROM alpine AS a\nRUN --network=none --mount=type=cache,target=/c --mount=from=a,target=/x true\n", want: []string{"alpine"}},
		{name: "RUN mount without from", dockerfile: "FROM alpine\nRUN --mount=type=cache,target=/c true\n", want: []string{"alpine"}},
		{name: "RUN mount quoted", dockerfile: "FROM alpine\nRUN --mount=\"type=bind,from=evil.io/x\" true\n", wantRefusal: "quoted"},
		{name: "RUN mount with variable", dockerfile: "FROM alpine\nRUN --mount=from=$X,target=/x true\n", wantRefusal: "stage scope"},
		{name: "ONBUILD is for a later build", dockerfile: "FROM alpine\nONBUILD COPY --from=evil.io/x /a /a\n", want: []string{"alpine"}},
		{name: "mount flag only before the command", dockerfile: "FROM alpine\nRUN echo --mount=from=evil.io/x\n", want: []string{"alpine"}},
		{name: "line continuation inside FROM", dockerfile: "FROM \\\n  --platform=linux/amd64 \\\n  alpine:3 \\\n  AS a\n", want: []string{"alpine:3"}},
		{name: "continuation splits the keyword", dockerfile: "FR\\\nOM alpine\n", want: []string{"alpine"}},
		{name: "backtick escape directive", dockerfile: "# escape=`\nFROM alpine `\n  AS a\nCOPY --from=`\nevil.io/x /a /a\n", want: []string{"alpine", "evil.io/x"}},
		{name: "comment inside continuation", dockerfile: "FROM alpine \\\n# note\n  AS a\n", want: []string{"alpine"}},
		{name: "comment line is not an instruction", dockerfile: "# FROM evil.io/x\nFROM alpine\n", want: []string{"alpine"}},
		{name: "heredoc body is not instructions", dockerfile: "FROM alpine\nRUN <<EOF\nFROM evil.io/x\nEOF\n", want: []string{"alpine"}},
		{name: "COPY heredoc body is not instructions", dockerfile: "FROM alpine\nCOPY <<EOF /a\nCOPY --from=evil.io/x /a /a\nEOF\n", want: []string{"alpine"}},
		{name: "unreadable COPY heredoc", dockerfile: "FROM alpine\nCOPY <<\"E O F\" /a\nbody\nE O F\n", wantRefusal: "heredoc"},
		{name: "unterminated heredoc still reads what follows", dockerfile: "FROM alpine\nRUN <<EOF\nFROM evil.io/x\n", want: []string{"alpine", "evil.io/x"}},
		{name: "duplicates collapse", dockerfile: "FROM alpine\nFROM alpine\n", want: []string{"alpine"}},
		{name: "BOM and CRLF", dockerfile: "\xef\xbb\xbfFROM alpine\r\nFROM scratch\r\n", want: []string{"alpine"}},

		{name: "syntax directive", dockerfile: "# syntax=docker/dockerfile:1\nFROM alpine\n", wantRefusal: "syntax frontend"},
		{name: "syntax directive custom frontend", dockerfile: "# syntax=evil.io/frontend:1\nFROM alpine\n", wantRefusal: "syntax frontend"},
		{name: "syntax directive slash form", dockerfile: "// syntax=evil.io/frontend\nFROM alpine\n", wantRefusal: "syntax frontend"},
		{name: "syntax JSON form", dockerfile: "{\"syntax\":\"evil.io/frontend\"}", wantRefusal: "syntax frontend"},
		{name: "syntax after instructions is a comment", dockerfile: "FROM alpine\n# syntax=evil.io/frontend\n", want: []string{"alpine"}},

		{name: "ARG default", dockerfile: "ARG V=3.20\nFROM alpine:${V}\n", want: []string{"alpine:3.20"}},
		{name: "ARG bare dollar form", dockerfile: "ARG IMG=alpine\nFROM $IMG\n", want: []string{"alpine"}},
		{name: "ARG build arg overrides default", dockerfile: "ARG IMG=alpine\nFROM ${IMG}\n", buildArgs: map[string]string{"IMG": "evil.io/x"}, want: []string{"evil.io/x"}},
		{name: "ARG without default takes build arg", dockerfile: "ARG IMG\nFROM ${IMG}\n", buildArgs: map[string]string{"IMG": "alpine"}, want: []string{"alpine"}},
		{name: "build arg with no ARG is ignored", dockerfile: "ARG V=1\nFROM alpine:${V}\n", buildArgs: map[string]string{"OTHER": "x"}, want: []string{"alpine:1"}},
		{name: "ARG without default or build arg", dockerfile: "ARG IMG\nFROM ${IMG}\n", wantRefusal: "has no value"},
		{name: "undeclared variable", dockerfile: "FROM ${IMG}\n", wantRefusal: "has no value"},
		{name: "undeclared variable with default", dockerfile: "FROM ${IMG:-alpine}\n", want: []string{"alpine"}},
		{name: "empty value uses :- default", dockerfile: "ARG IMG=\nFROM ${IMG:-alpine}\n", want: []string{"alpine"}},
		{name: "empty value keeps - form empty", dockerfile: "ARG S=\nFROM alpine${S-x}\n", want: []string{"alpine"}},
		{name: "plus form", dockerfile: "ARG S=1\nFROM alpine${S:+-slim}\n", want: []string{"alpine-slim"}},
		{name: "plus form unset", dockerfile: "FROM alpine${S+-slim}\n", want: []string{"alpine"}},
		{name: "default references earlier ARG", dockerfile: "ARG REG=ghcr.io\nARG IMG=${REG}/acme/app\nFROM $IMG\n", want: []string{"ghcr.io/acme/app"}},
		{name: "nested default", dockerfile: "ARG A=x\nFROM ${B:-${A}}\n", want: []string{"x"}},
		{name: "quoted default", dockerfile: "ARG IMG=\"alpine\"\nFROM $IMG\n", want: []string{"alpine"}},
		{name: "several ARGs on a line", dockerfile: "ARG A=ghcr.io B=app\nFROM $A/$B\n", want: []string{"ghcr.io/app"}},
		{name: "ARG after FROM is stage scoped", dockerfile: "FROM alpine\nARG IMG=other\nFROM $IMG\n", wantRefusal: "has no value"},
		{name: "ARG default can't be resolved", dockerfile: "ARG IMG=${NOPE}\nFROM $IMG\n", wantRefusal: "can't be resolved"},
		{name: "builder platform variable", dockerfile: "FROM alpine-${TARGETARCH}\n", wantRefusal: "build platform"},
		{name: "builder platform variable with default", dockerfile: "FROM alpine-${TARGETARCH:-amd64}\n", wantRefusal: "build platform"},
		{name: "builder platform variable declared", dockerfile: "ARG TARGETARCH=amd64\nFROM alpine-${TARGETARCH}\n", wantRefusal: "build platform"},
		{name: "unsupported expansion", dockerfile: "ARG V=1\nFROM alpine${V#1}\n", wantRefusal: "not supported"},
		{name: "unterminated brace", dockerfile: "ARG V=1\nFROM alpine${V\n", wantRefusal: "never closed"},
		{name: "resolves to nothing", dockerfile: "ARG E=\nFROM $E\n", wantRefusal: "resolves to nothing"},
		{name: "bare dollar", dockerfile: "FROM alpine$\n", wantRefusal: "not followed by a variable name"},
		{name: "unreadable ARG taints every variable", dockerfile: "ARG A=\"unbalanced\nFROM ${A:-alpine}\n", wantRefusal: "couldn't be read"},
		{name: "unreadable ARG leaves plain refs alone", dockerfile: "ARG A=\"unbalanced\nFROM alpine\n", want: []string{"alpine"}},
		{name: "redeclared without default", dockerfile: "ARG A=alpine\nARG A\nFROM $A\n", wantRefusal: "declared again"},
		{name: "BUILDKIT_SYNTAX ARG is not a frontend here", dockerfile: "ARG BUILDKIT_SYNTAX=x\nFROM alpine\n", want: []string{"alpine"}},
		{name: "ONBUILD ARG is not global", dockerfile: "ONBUILD ARG A=x\nFROM $A\n", wantRefusal: "has no value"},
		{name: "deeply nested", dockerfile: "FROM " + strings.Repeat("${A:-", 12) + "x" + strings.Repeat("}", 12) + "\n", wantRefusal: "nest too deeply"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, refusal := BaseImageRefs([]byte(tt.dockerfile), tt.buildArgs)
			if tt.wantRefusal != "" {
				if refusal == "" || !strings.Contains(refusal, tt.wantRefusal) {
					t.Fatalf("refusal = %q (refs %q), want it to contain %q", refusal, got, tt.wantRefusal)
				}
				if got != nil {
					t.Fatalf("refs = %q with a refusal, want none", got)
				}
				return
			}
			if refusal != "" {
				t.Fatalf("unexpected refusal %q", refusal)
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("refs = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBaseImageRefsAnyReadingRefuses(t *testing.T) {
	t.Parallel()
	// A trailing doubled backslash continues the line on one reading only, so
	// the COPY --from below is swallowed on one and read on the other.
	raw := "FROM alpine\nRUN true \\\\\nCOPY --from=evil.io/x /a /a\n"
	refs, refusal := BaseImageRefs([]byte(raw), nil)
	if refusal != "" || !slices.Contains(refs, "evil.io/x") {
		t.Fatalf("refs = %q, refusal = %q, want evil.io/x seen on the reading that splits the line", refs, refusal)
	}
}
