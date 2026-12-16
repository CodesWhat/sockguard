package dockerfileinspect

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestBaseImageRefs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		dockerfile  string
		buildArgs   map[string]string
		podman      bool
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
		{name: "RUN mount quoted", dockerfile: "FROM alpine\nRUN --mount=\"type=bind,from=evil.io/x\" true\n", wantRefusal: "a quote"},
		{name: "RUN mount with variable", dockerfile: "FROM alpine\nRUN --mount=from=$X,target=/x true\n", wantRefusal: "stage scope"},
		{name: "ONBUILD COPY from image is read as if it ran", dockerfile: "FROM alpine\nONBUILD COPY --from=evil.io/x /a /a\n", want: []string{"alpine", "evil.io/x"}},
		{name: "ONBUILD COPY from is inherited by the next stage", dockerfile: "FROM scratch AS base\nONBUILD COPY --from=evil.io/x /a /a\nFROM base\n", want: []string{"evil.io/x"}},
		{name: "ONBUILD ADD from image", dockerfile: "FROM scratch\nONBUILD ADD --from=evil.io/x /a /a\n", want: []string{"evil.io/x"}},
		{name: "ONBUILD RUN mount from image", dockerfile: "FROM scratch\nONBUILD RUN --mount=type=bind,from=evil.io/x,target=/x true\n", want: []string{"evil.io/x"}},
		{name: "ONBUILD in lower case with flag words", dockerfile: "FROM scratch\nonbuild --x copy --from=evil.io/x /a /a\n", want: []string{"evil.io/x"}},
		{name: "ONBUILD COPY from a stage", dockerfile: "FROM alpine AS a\nFROM scratch\nONBUILD COPY --from=a /a /a\n", want: []string{"alpine"}},
		{name: "ONBUILD COPY from a variable", dockerfile: "ARG T=x\nFROM scratch\nONBUILD COPY --from=$T /a /a\n", wantRefusal: "stage scope"},
		{name: "ONBUILD COPY with a quoted flag", dockerfile: "FROM scratch\nONBUILD COPY --fr\"om\"=evil.io/x /a /a\n", wantRefusal: "a quote"},
		{name: "ONBUILD ONBUILD", dockerfile: "FROM scratch\nONBUILD ONBUILD COPY --from=evil.io/x /a /a\n", wantRefusal: "ONBUILD ONBUILD"},
		{name: "ONBUILD FROM", dockerfile: "FROM scratch\nONBUILD FROM evil.io/x\n", wantRefusal: "ONBUILD FROM"},
		{name: "ONBUILD ENV pulls nothing", dockerfile: "FROM alpine\nONBUILD ENV A=1\n", want: []string{"alpine"}},
		{name: "quoted COPY flag name", dockerfile: "FROM scratch\nCOPY --fr\"om\"=evil.io/x /a /a\n", wantRefusal: "a quote"},
		{name: "single-quoted COPY flag name", dockerfile: "FROM scratch\nCOPY --fr'om'=evil.io/x /a /a\n", wantRefusal: "a quote"},
		{name: "quoted RUN mount flag name", dockerfile: "FROM scratch\nRUN --mo\"unt\"=from=evil.io/x,target=/t true\n", wantRefusal: "a quote"},
		{name: "quoted whitespace in an earlier flag hides --from", dockerfile: "FROM scratch\nCOPY --exclude=\"a b\" --from=evil.io/x /a /a\n", wantRefusal: "a quote"},
		{name: "escaped character in a flag", dockerfile: "FROM scratch\nCOPY --fr\\om=evil.io/x /a /a\n", wantRefusal: "an escape"},
		{name: "backtick in a flag", dockerfile: "FROM scratch\nCOPY --fr`om=evil.io/x /a /a\n", wantRefusal: "an escape"},
		{name: "0xA0 byte splits a flag in the builder", dockerfile: "FROM scratch\nCOPY --chown=a\xa0--from=evil.io/x /a /a\n", wantRefusal: "non-ASCII"},
		{name: "non-ASCII flag value", dockerfile: "FROM scratch\nCOPY --chown=\u00e0 --from=evil.io/x /a /a\n", wantRefusal: "non-ASCII"},
		{name: "quote in a FROM flag", dockerfile: "FROM --platform=\"linux/amd64\" alpine\n", wantRefusal: "a quote"},
		{name: "quotes after the flags are not flags", dockerfile: "FROM alpine\nRUN echo \"--from=evil.io/x\"\nCOPY a \"b c\"\n", want: []string{"alpine"}},
		{name: "stage name folds case for BuildKit", dockerfile: "FROM ghcr.io/base AS Alpine\nFROM alpine\n", want: []string{"ghcr.io/base"}},
		{name: "stage name is exact on Podman", dockerfile: "FROM ghcr.io/base AS Alpine\nFROM alpine\n", podman: true, want: []string{"ghcr.io/base", "alpine"}},
		{name: "Podman FROM stage with the same case", dockerfile: "FROM ghcr.io/base AS Alpine\nFROM Alpine\n", podman: true, want: []string{"ghcr.io/base"}},
		{name: "Podman COPY from is exact", dockerfile: "FROM ghcr.io/base AS Alpine\nFROM scratch\nCOPY --from=alpine /a /a\nCOPY --from=Alpine /b /b\n", podman: true, want: []string{"ghcr.io/base", "alpine"}},
		{name: "Podman RUN mount from is exact", dockerfile: "FROM ghcr.io/base AS Alpine\nRUN --mount=from=alpine,target=/x true\nRUN --mount=from=Alpine,target=/y true\n", podman: true, want: []string{"ghcr.io/base", "alpine"}},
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

		{name: "syntax directive", dockerfile: "# syntax=docker/dockerfile:1\nFROM alpine\n", want: []string{"docker/dockerfile:1", "alpine"}},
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
		{name: "BUILDOSVERSION in FROM", dockerfile: "FROM alpine-${BUILDOSVERSION}\n", wantRefusal: "build platform or target"},
		{name: "BUILDOSVERSION in FROM plus form", dockerfile: "FROM ${BUILDOSVERSION:+evil.io/}alpine\n", wantRefusal: "build platform or target"},
		{name: "BUILDOSVERSION in FROM default form", dockerfile: "FROM ${BUILDOSVERSION:-alpine}\n", wantRefusal: "build platform or target"},
		{name: "BUILDOSVERSION in an ARG default", dockerfile: "ARG V=${BUILDOSVERSION}\nFROM alpine:$V\n", wantRefusal: "build platform or target"},
		{name: "TARGETOSVERSION in FROM", dockerfile: "FROM alpine-${TARGETOSVERSION}\n", wantRefusal: "build platform or target"},
		{name: "TARGETOSVERSION in FROM plus form", dockerfile: "FROM ${TARGETOSVERSION:+evil.io/}alpine\n", wantRefusal: "build platform or target"},
		{name: "TARGETOSVERSION in FROM default form", dockerfile: "FROM ${TARGETOSVERSION-alpine}\n", wantRefusal: "build platform or target"},
		{name: "TARGETOSVERSION in an ARG default", dockerfile: "ARG V=${TARGETOSVERSION:-1}\nFROM alpine:$V\n", wantRefusal: "build platform or target"},
		{name: "TARGETSTAGE in FROM", dockerfile: "FROM alpine-${TARGETSTAGE}\n", wantRefusal: "build platform or target"},
		{name: "TARGETSTAGE in FROM plus form", dockerfile: "FROM ${TARGETSTAGE:+evil.io/}alpine\n", wantRefusal: "build platform or target"},
		{name: "TARGETSTAGE in FROM unset plus form", dockerfile: "FROM ${TARGETSTAGE+evil.io/}alpine\n", wantRefusal: "build platform or target"},
		{name: "TARGETSTAGE in an ARG default", dockerfile: "ARG P=${TARGETSTAGE:+evil.io/}\nFROM ${P}alpine\n", wantRefusal: "build platform or target"},
		{name: "TARGETSTAGE declared", dockerfile: "ARG TARGETSTAGE=x\nFROM ${TARGETSTAGE:+evil.io/}alpine\n", wantRefusal: "build platform or target"},
		{name: "undeclared BUILD name is builder-set", dockerfile: "FROM ${BUILDNEWTHING:+evil.io/}alpine\n", wantRefusal: "build platform or target"},
		{name: "undeclared TARGET name is builder-set", dockerfile: "FROM ${TARGETNEWTHING:-alpine}\n", wantRefusal: "build platform or target"},
		{name: "declared BUILD_TAG is an ordinary ARG", dockerfile: "ARG BUILD_TAG=1\nFROM alpine:${BUILD_TAG}\n", want: []string{"alpine:1"}},
		{name: "declared TARGET_DIR is an ordinary ARG", dockerfile: "ARG TARGET_DIR=x\nFROM alpine-${TARGET_DIR:+y}\n", want: []string{"alpine-y"}},
		{name: "RUN mount from digits is an image name", dockerfile: "FROM alpine AS a\nFROM scratch\nRUN --mount=from=0,target=/x true\n", want: []string{"alpine", "0"}},
		{name: "COPY from digits is a stage index", dockerfile: "FROM alpine AS a\nFROM scratch\nCOPY --from=0 /a /a\n", want: []string{"alpine"}},
		{name: "RUN mount from stage name", dockerfile: "FROM alpine AS a\nFROM scratch\nRUN --mount=from=a,target=/x true\n", want: []string{"alpine"}},
		{name: "doubling ARGs", dockerfile: doublingArgs(26), wantRefusal: "build arguments expand too long"},
		{name: "doubling ARGs with default forms", dockerfile: "ARG A0=" + strings.Repeat("x", 100) + "\n" + doublingArgsFrom(1, 12, "${%s:-${%[1]s}}${%[1]s}"), wantRefusal: "build arguments expand too long"},
		{name: "long build arg repeated", dockerfile: "ARG A\nFROM $A$A\n", buildArgs: map[string]string{"A": strings.Repeat("a", 3000)}, wantRefusal: "build arguments expand too long"},
		{name: "long literal FROM", dockerfile: "FROM " + strings.Repeat("a", 5000) + "$X\n", wantRefusal: "build arguments expand too long"},
		{name: "value under the cap is fine", dockerfile: "ARG A=" + strings.Repeat("a", 2000) + "\nFROM $A$A\n", want: []string{strings.Repeat("a", 4000)}},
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
			got, refusal := BaseImageRefs([]byte(tt.dockerfile), tt.buildArgs, tt.podman)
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
	refs, refusal := BaseImageRefs([]byte(raw), nil, false)
	if refusal != "" || !slices.Contains(refs, "evil.io/x") {
		t.Fatalf("refs = %q, refusal = %q, want evil.io/x seen on the reading that splits the line", refs, refusal)
	}
}

// doublingArgs returns n ARG lines that each repeat the one before, then a FROM
// that uses the last. Unbounded, the value is 2^n bytes.
func doublingArgs(n int) string {
	return "ARG A0=aaaaaaaaaaaaaaaa\n" + doublingArgsFrom(1, n, "$%s$%[1]s")
}

// doublingArgsFrom writes ARG A<from> through A<to>, each built from the
// previous one by template, and a FROM of the last. It assumes A<from-1> exists.
func doublingArgsFrom(from, to int, template string) string {
	var b strings.Builder
	for i := from; i <= to; i++ {
		fmt.Fprintf(&b, "ARG A%d=%s\n", i, fmt.Sprintf(template, fmt.Sprintf("A%d", i-1)))
	}
	fmt.Fprintf(&b, "FROM $A%d\n", to)
	return b.String()
}

// chainedFailingArgs returns n ARG lines that each take the one before, the
// first from a builder-set variable that can't be resolved, then a FROM of the
// last. Each failure used to wrap the reason of the one before it.
func chainedFailingArgs(n int) string {
	var b strings.Builder
	b.WriteString("ARG A0=${TARGETOS}\n")
	for i := 1; i < n; i++ {
		fmt.Fprintf(&b, "ARG A%d=${A%d}\n", i, i-1)
	}
	fmt.Fprintf(&b, "FROM $A%d\n", n-1)
	return b.String()
}

func TestBaseImageRefsChainedFailuresStayBounded(t *testing.T) {
	const lines = 1000
	raw := []byte(chainedFailingArgs(lines))

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	refs, refusal := BaseImageRefs(raw, nil, false)
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("%d chained failing ARGs allocated %d bytes", lines, allocated)

	want := fmt.Sprintf("variable A%d can't be resolved (via TARGETOS: ", lines-1)
	if refs != nil || !strings.Contains(refusal, want) || !strings.Contains(refusal, "build platform or target") {
		t.Fatalf("refs = %q, refusal = %q, want a refusal naming the last variable and the root cause", refs, refusal)
	}
	if len(refusal) > 1024 {
		t.Fatalf("refusal is %d bytes, want it bounded", len(refusal))
	}
	if allocated > 64<<20 {
		t.Fatalf("allocated %d bytes for %d chained ARGs, want under 64 MiB", allocated, lines)
	}
}

// argFlood returns a 4000-byte ARG X and then lines ARG aN=$X, each of which
// stores its own copy of X.
func argFlood(lines, valueLen int) string {
	var b strings.Builder
	b.WriteString("ARG X=" + strings.Repeat("x", valueLen) + "\n")
	for i := 0; i < lines; i++ {
		fmt.Fprintf(&b, "ARG a%d=$X\n", i)
	}
	b.WriteString("FROM alpine\n")
	return b.String()
}

// allocatedBy runs fn and returns how many bytes it allocated.
func allocatedBy(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func TestBaseImageRefsArgTotalsStayBounded(t *testing.T) {
	var oneLine strings.Builder
	oneLine.WriteString("ARG X=" + strings.Repeat("x", 4000) + "\nARG")
	for i := 0; i < 5000; i++ {
		fmt.Fprintf(&oneLine, " a%d=$X", i)
	}
	oneLine.WriteString("\nFROM alpine\n")

	tests := []struct {
		name        string
		dockerfile  string
		wantRefusal string
	}{
		{name: "87k lines of 4000-byte values", dockerfile: argFlood(87000, 4000), wantRefusal: argsTooLarge},
		{name: "one line of thousands of words", dockerfile: oneLine.String(), wantRefusal: argsTooLarge},
		{name: "1025 ARGs", dockerfile: manyArgs(1025), wantRefusal: argsTooMany},
		{name: "1025 ARGs on one line", dockerfile: "ARG" + manyArgWords(1025) + "\nFROM alpine\n", wantRefusal: argsTooMany},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var refs []string
			var refusal string
			allocated := allocatedBy(func() { refs, refusal = BaseImageRefs([]byte(tt.dockerfile), nil, false) })
			t.Logf("allocated %d bytes", allocated)
			if refs != nil || refusal != tt.wantRefusal {
				t.Fatalf("refs = %q, refusal = %q, want refusal %q", refs, refusal, tt.wantRefusal)
			}
			if allocated > 64<<20 {
				t.Fatalf("allocated %d bytes, want under 64 MiB", allocated)
			}
		})
	}
}

func TestBaseImageRefsBuildArgsCountTowardTheBudget(t *testing.T) {
	t.Parallel()
	huge := map[string]string{"A": strings.Repeat("a", maxArgBytes+1)}
	refs, refusal := BaseImageRefs([]byte("ARG A\nFROM alpine\n"), huge, false)
	if refs != nil || refusal != argsTooLarge {
		t.Fatalf("refs = %q, refusal = %q, want refusal %q", refs, refusal, argsTooLarge)
	}
	// Several arguments that fit alone but pass the total together.
	many := map[string]string{}
	var df strings.Builder
	for i := 0; i < 70; i++ {
		name := fmt.Sprintf("A%d", i)
		many[name] = strings.Repeat("a", 4000)
		fmt.Fprintf(&df, "ARG %s\n", name)
	}
	df.WriteString("FROM alpine\n")
	refs, refusal = BaseImageRefs([]byte(df.String()), many, false)
	if refs != nil || refusal != argsTooLarge {
		t.Fatalf("refs = %q, refusal = %q, want refusal %q", refs, refusal, argsTooLarge)
	}
	// A build argument no ARG declares is ignored and costs nothing.
	refs, refusal = BaseImageRefs([]byte("FROM alpine\n"), huge, false)
	if refusal != "" || !slices.Equal(refs, []string{"alpine"}) {
		t.Fatalf("refs = %q, refusal = %q, want an undeclared argument ignored", refs, refusal)
	}
	// A realistic set passes.
	refs, refusal = BaseImageRefs([]byte("ARG TAG\nFROM alpine:$TAG\n"), map[string]string{"TAG": "3.20"}, false)
	if refusal != "" || !slices.Equal(refs, []string{"alpine:3.20"}) {
		t.Fatalf("refs = %q, refusal = %q, want a small build argument accepted", refs, refusal)
	}
}

func manyArgWords(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, " a%d=v%d", i, i)
	}
	return b.String()
}

func manyArgs(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "ARG a%d=v%d\n", i, i)
	}
	b.WriteString("FROM alpine:$a0\n")
	return b.String()
}

func TestBaseImageRefsRealisticArgCountPasses(t *testing.T) {
	refs, refusal := BaseImageRefs([]byte(manyArgs(1024)), nil, false)
	if refusal != "" || !slices.Equal(refs, []string{"alpine:v0"}) {
		t.Fatalf("refs = %q, refusal = %q, want 1024 ARGs accepted", refs, refusal)
	}
	// 64 values of 4000 bytes sit under the 256 KiB total.
	refs, refusal = BaseImageRefs([]byte(argFlood(60, 4000)), nil, false)
	if refusal != "" || !slices.Equal(refs, []string{"alpine"}) {
		t.Fatalf("refs = %q, refusal = %q, want 60 large ARGs accepted", refs, refusal)
	}
}

func TestClipReasonKeepsRunesWhole(t *testing.T) {
	short := "short reason"
	if got := clipReason(short); got != short {
		t.Fatalf("clipReason(%q) = %q, want it unchanged", short, got)
	}
	// "a" shifts every two-byte rune to an odd offset, so byte 256 is the
	// second byte of one.
	long := "a" + strings.Repeat("\u00e9", 200)
	got := clipReason(long)
	if !utf8.ValidString(got) {
		t.Fatalf("clipReason cut a rune: %q", got)
	}
	if !strings.HasSuffix(got, "...") || len(got) > maxReasonLen+len("...") {
		t.Fatalf("clipReason = %d bytes %q, want a clipped reason", len(got), got)
	}
}
