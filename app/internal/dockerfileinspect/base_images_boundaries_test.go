package dockerfileinspect

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClipReasonLengthBoundary(t *testing.T) {
	t.Parallel()
	exact := strings.Repeat("a", maxReasonLen)
	if got := clipReason(exact); got != exact {
		t.Fatalf("clipReason of exactly %d bytes = %d bytes, want it unchanged", maxReasonLen, len(got))
	}
	over := exact + "a"
	if got := clipReason(over); got != exact+"..." {
		t.Fatalf("clipReason of %d bytes = %q, want the first %d bytes and an ellipsis", len(over), got, maxReasonLen)
	}
	// Every byte is a continuation byte, so the walk back to a rune start
	// reaches index 0 and has to stop there.
	junk := strings.Repeat("\x80", maxReasonLen+44)
	if got := clipReason(junk); got != "..." {
		t.Fatalf("clipReason of continuation bytes = %q, want a bare ellipsis", got)
	}
	if got := clipReason("\xc3" + strings.Repeat("\x80", maxReasonLen+44)); !utf8.ValidString(strings.TrimSuffix(got, "...")) {
		t.Fatalf("clipReason cut inside a rune: %q", got)
	}
}

func TestBaseImageRefsFlagCharacterBoundaries(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		dockerfile  string
		want        []string
		wantRefusal string
	}{
		// U+0080 is the lowest rune outside ASCII (utf8.RuneSelf).
		{name: "lowest non-ASCII rune in a FROM flag", dockerfile: "FROM --platform=linux/amd64\u0080 alpine\n", wantRefusal: "non-ASCII"},
		{name: "lowest non-ASCII rune in a COPY flag", dockerfile: "FROM alpine\nCOPY --from=\u0080 /a /a\n", wantRefusal: "non-ASCII"},
		// DEL is the highest ASCII byte and is not refused.
		{name: "highest ASCII byte in a flag", dockerfile: "FROM --platform=linux/amd64\x7f alpine\n", want: []string{"alpine"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			refs, refusal := BaseImageRefs([]byte(tt.dockerfile), nil, false)
			if tt.wantRefusal != "" {
				if refs != nil || !strings.Contains(refusal, tt.wantRefusal) {
					t.Fatalf("refs = %q, refusal = %q, want refusal containing %q", refs, refusal, tt.wantRefusal)
				}
				return
			}
			if refusal != "" || !slices.Equal(refs, tt.want) {
				t.Fatalf("refs = %q, refusal = %q, want %q", refs, refusal, tt.want)
			}
		})
	}
}

func TestBaseImageRefsVariableNameLetters(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		dockerfile string
		want       []string
	}{
		{name: "lower-case z in braces", dockerfile: "ARG zz=alpine\nFROM ${zz}\n", want: []string{"alpine"}},
		{name: "upper-case Z in braces", dockerfile: "ARG ZZ=alpine\nFROM ${ZZ}\n", want: []string{"alpine"}},
		{name: "lower-case z bare", dockerfile: "ARG zz=alpine\nFROM $zz\n", want: []string{"alpine"}},
		{name: "upper-case Z bare", dockerfile: "ARG ZZ=alpine\nFROM $ZZ\n", want: []string{"alpine"}},
		{name: "z and Z at the end of names", dockerfile: "ARG buzz=alpine\nARG TAGZ=3\nFROM ${buzz}:${TAGZ}\n", want: []string{"alpine:3"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			refs, refusal := BaseImageRefs([]byte(tt.dockerfile), nil, false)
			if refusal != "" || !slices.Equal(refs, tt.want) {
				t.Fatalf("refs = %q, refusal = %q, want %q", refs, refusal, tt.want)
			}
		})
	}
}

func nestedExpansion(modifier string, depth int) string {
	return strings.Repeat("${A"+modifier, depth) + "alpine" + strings.Repeat("}", depth)
}

func TestBaseImageRefsExpansionDepthBoundary(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		header     string
		modifier   string
		buildArgs  map[string]string
		wantAtCap  []string
		wantOneOff string
	}{
		{name: "default form on an unset variable", header: "ARG A\n", modifier: ":-", wantAtCap: []string{"alpine"}, wantOneOff: "nest too deeply"},
		{name: "alternate form on a set variable", header: "ARG A=x\n", modifier: ":+", wantAtCap: []string{"alpine"}, wantOneOff: "nest too deeply"},
		{name: "bare alternate form on a set variable", header: "ARG A=x\n", modifier: "+", wantAtCap: []string{"alpine"}, wantOneOff: "nest too deeply"},
		{name: "bare default form on an unset variable", header: "ARG A\n", modifier: "-", wantAtCap: []string{"alpine"}, wantOneOff: "nest too deeply"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			refs, refusal := BaseImageRefs([]byte(tt.header+"FROM "+nestedExpansion(tt.modifier, maxExpansionDepth)+"\n"), tt.buildArgs, false)
			if refusal != "" || !slices.Equal(refs, tt.wantAtCap) {
				t.Fatalf("at %d levels: refs = %q, refusal = %q, want %q", maxExpansionDepth, refs, refusal, tt.wantAtCap)
			}
			refs, refusal = BaseImageRefs([]byte(tt.header+"FROM "+nestedExpansion(tt.modifier, maxExpansionDepth+1)+"\n"), tt.buildArgs, false)
			if refs != nil || !strings.Contains(refusal, tt.wantOneOff) {
				t.Fatalf("at %d levels: refs = %q, refusal = %q, want refusal containing %q", maxExpansionDepth+1, refs, refusal, tt.wantOneOff)
			}
		})
	}
}

func TestBaseImageRefsExpandedLengthBoundary(t *testing.T) {
	t.Parallel()
	full := strings.Repeat("a", maxExpandedLen)
	args := func(sizes ...int) map[string]string {
		m := map[string]string{}
		for i, n := range sizes {
			m[string(rune('A'+i))] = strings.Repeat("a", n)
		}
		return m
	}
	tests := []struct {
		name       string
		dockerfile string
		buildArgs  map[string]string
		want       []string
		wantRefuse bool
	}{
		{name: "literal word at the cap", dockerfile: "FROM " + full + "\n", want: []string{full}},
		{name: "literal word one over", dockerfile: "FROM " + full + "a\n", wantRefuse: true},

		// A is 4096 bytes alone, B and C are 100 and 4000.
		{name: "plain expansion at the cap", dockerfile: "ARG A\nFROM ${A}\n", buildArgs: args(maxExpandedLen), want: []string{full}},
		{name: "plain expansion one over", dockerfile: "ARG A\nFROM ${A}\n", buildArgs: args(maxExpandedLen + 1), wantRefuse: true},
		{name: "literal after an expansion at the cap", dockerfile: "ARG A\nFROM ${A}x\n", buildArgs: args(maxExpandedLen), wantRefuse: true},
		{name: "literal before an expansion at the cap", dockerfile: "ARG A\nFROM x${A}\n", buildArgs: args(maxExpandedLen), wantRefuse: true},
		{name: "two plain expansions at the cap", dockerfile: "ARG A\nARG B\nFROM ${A}${B}\n", buildArgs: args(2048, 2048), want: []string{full}},
		{name: "two plain expansions one over", dockerfile: "ARG A\nARG B\nFROM ${A}${B}\n", buildArgs: args(2048, 2049), wantRefuse: true},
		{name: "second plain expansion passes the cap", dockerfile: "ARG A\nARG B\nFROM ${A}${B}\n", buildArgs: args(100, 4000), wantRefuse: true},

		{name: "set default form at the cap", dockerfile: "ARG A\nFROM ${A:-d}\n", buildArgs: args(maxExpandedLen), want: []string{full}},
		{name: "set default form one over", dockerfile: "ARG A\nFROM ${A:-d}\n", buildArgs: args(maxExpandedLen + 1), wantRefuse: true},
		{name: "two set default forms at the cap", dockerfile: "ARG A\nARG B\nFROM ${A:-d}${B:-d}\n", buildArgs: args(2048, 2048), want: []string{full}},
		{name: "second set default form passes the cap", dockerfile: "ARG A\nARG B\nFROM ${A:-d}${B:-d}\n", buildArgs: args(100, 4000), wantRefuse: true},

		{name: "default operand at the cap", dockerfile: "ARG D\nFROM ${U:-${D}}\n", buildArgs: map[string]string{"D": full}, want: []string{full}},
		{name: "default operand one over", dockerfile: "ARG D\nFROM ${U:-${D}}\n", buildArgs: map[string]string{"D": full + "a"}, wantRefuse: true},
		{name: "default operand after text passes the cap", dockerfile: "ARG B\nARG D\nFROM ${B}${U:-${D}}\n", buildArgs: map[string]string{"B": strings.Repeat("a", 100), "D": strings.Repeat("a", 4000)}, wantRefuse: true},
		{name: "default operand after text at the cap", dockerfile: "ARG B\nARG D\nFROM ${B}${U:-${D}}\n", buildArgs: map[string]string{"B": strings.Repeat("a", 96), "D": strings.Repeat("a", 4000)}, want: []string{full}},

		{name: "alternate operand at the cap", dockerfile: "ARG A=x\nARG D\nFROM ${A:+${D}}\n", buildArgs: map[string]string{"D": full}, want: []string{full}},
		{name: "alternate operand one over", dockerfile: "ARG A=x\nARG D\nFROM ${A:+${D}}\n", buildArgs: map[string]string{"D": full + "a"}, wantRefuse: true},
		{name: "alternate operand after text passes the cap", dockerfile: "ARG A=x\nARG B\nARG D\nFROM ${B}${A:+${D}}\n", buildArgs: map[string]string{"B": strings.Repeat("a", 100), "D": strings.Repeat("a", 4000)}, wantRefuse: true},
		{name: "alternate operand after text at the cap", dockerfile: "ARG A=x\nARG B\nARG D\nFROM ${B}${A:+${D}}\n", buildArgs: map[string]string{"B": strings.Repeat("a", 96), "D": strings.Repeat("a", 4000)}, want: []string{full}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			refs, refusal := BaseImageRefs([]byte(tt.dockerfile), tt.buildArgs, false)
			if tt.wantRefuse {
				if refs != nil || !strings.Contains(refusal, expansionTooLong) {
					t.Fatalf("refs = %q, refusal = %q, want a %q refusal", refs, refusal, expansionTooLong)
				}
				return
			}
			if refusal != "" || !slices.Equal(refs, tt.want) {
				t.Fatalf("refusal = %q, refs = %d bytes, want one %d-byte ref", refusal, len(strings.Join(refs, "")), len(strings.Join(tt.want, "")))
			}
		})
	}
}

func TestBaseImageRefsEmptyValueModifiers(t *testing.T) {
	t.Parallel()
	empty := map[string]string{"A": ""}
	tests := []struct {
		name       string
		dockerfile string
		want       []string
	}{
		{name: "set but empty with :-", dockerfile: "ARG A\nFROM alpine${A:-:1}\n", want: []string{"alpine:1"}},
		{name: "set but empty with -", dockerfile: "ARG A\nFROM alpine${A-:1}\n", want: []string{"alpine"}},
		{name: "set but empty with :+", dockerfile: "ARG A\nFROM alpine${A:+:1}\n", want: []string{"alpine"}},
		{name: "set but empty with +", dockerfile: "ARG A\nFROM alpine${A+:1}\n", want: []string{"alpine:1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			refs, refusal := BaseImageRefs([]byte(tt.dockerfile), empty, false)
			if refusal != "" || !slices.Equal(refs, tt.want) {
				t.Fatalf("refs = %q, refusal = %q, want %q", refs, refusal, tt.want)
			}
		})
	}
}

func TestBaseImageRefsArgByteBudgetBoundary(t *testing.T) {
	t.Parallel()
	// A build argument of exactly maxArgBytes fits; one more byte does not.
	refs, refusal := BaseImageRefs([]byte("ARG A\nFROM alpine\n"), map[string]string{"A": strings.Repeat("a", maxArgBytes)}, false)
	if refusal != "" || !slices.Equal(refs, []string{"alpine"}) {
		t.Fatalf("refs = %q, refusal = %q, want a build argument of exactly %d bytes accepted", refs, refusal, maxArgBytes)
	}
	// Defaults of maxExpandedLen bytes each, adding up to exactly maxArgBytes.
	lines := maxArgBytes / maxExpandedLen
	df := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "ARG a%d=%s\n", i, strings.Repeat("a", maxExpandedLen))
		}
		b.WriteString("FROM alpine\n")
		return b.String()
	}
	refs, refusal = BaseImageRefs([]byte(df(lines)), nil, false)
	if refusal != "" || !slices.Equal(refs, []string{"alpine"}) {
		t.Fatalf("refs = %q, refusal = %q, want %d defaults totalling exactly %d bytes accepted", refs, refusal, lines, maxArgBytes)
	}
	refs, refusal = BaseImageRefs([]byte(df(lines+1)), nil, false)
	if refs != nil || refusal != argsTooLarge {
		t.Fatalf("refs = %q, refusal = %q, want %q one default over", refs, refusal, argsTooLarge)
	}
}
