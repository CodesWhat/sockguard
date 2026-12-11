package dockerfileinspect

import (
	"strings"
	"testing"
)

// refusalOf runs AddSourceRefusal and turns a panic into a test failure so a
// mutant that indexes an empty slice reports cleanly.
func refusalOf(t *testing.T, dockerfile string) (r AddRefusal) {
	t.Helper()
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("AddSourceRefusal(%q) panicked: %v", dockerfile, p)
		}
	}()
	return AddSourceRefusal([]byte(dockerfile))
}

func TestMutationSurvivorsAddSourceRefusal1211(t *testing.T) {
	tests := []struct {
		name       string
		dockerfile string
		wantKind   AddRefusalKind
		wantSource string
	}{
		// heredoc body search starts after the logical line's last physical
		// line, not before it: a continuation line equal to the terminator
		// must not end the body.
		{"terminator lookalike inside the opener's continuation", "FROM a\nRUN cat <<EOF && \\\nEOF\nADD http://example.com/x /x\nEOF\n", AddRefusalNone, ""},
		// A terminator on the very next line closes the body; a later line
		// equal to it must not be mistaken for it, so the search starts at the
		// line after the opener, not two lines on.
		{"terminator right after opener, later lookalike", "FROM a\nRUN cat <<EOF\nEOF\nADD http://example.com/x /x\nEOF\n", AddRefusalRemote, "http://example.com/x"},
		{"chomped terminator right after opener, later lookalike", "FROM a\nRUN cat <<-EOF\n\tEOF\nADD http://example.com/x /x\n\tEOF\n", AddRefusalRemote, "http://example.com/x"},
		{"same shape, body really is read when no closing terminator", "FROM a\nRUN cat <<EOF && \\\nEOF\nADD http://example.com/x /x\n", AddRefusalRemote, "http://example.com/x"},

		// RUN with no arguments, or only flags, reaches the flag loop with an
		// empty slice.
		{"bare RUN", "FROM a\nRUN\n", AddRefusalNone, ""},
		{"RUN with only a flag", "FROM a\nRUN --network=none\n", AddRefusalNone, ""},
		{"bare RUN then ADD", "FROM a\nRUN\nADD http://example.com/x /x\n", AddRefusalRemote, "http://example.com/x"},

		// A JSON-looking first argument after the flags opens no heredoc, so
		// the line after it is an instruction, not a body.
		{"flag then bracket opener does not skip", "FROM a\nRUN --x [ <<EOF\nADD http://example.com/x /x\nEOF\n", AddRefusalRemote, "http://example.com/x"},
		{"bracket opener does not skip", "FROM a\nRUN [ <<EOF\nADD http://example.com/x /x\nEOF\n", AddRefusalRemote, "http://example.com/x"},
		{"flag then plain opener does skip", "FROM a\nRUN --x <<EOF\nADD http://example.com/x /x\nEOF\n", AddRefusalNone, ""},
		{"plain opener does skip", "FROM a\nRUN cat <<EOF\nADD http://example.com/x /x\nEOF\n", AddRefusalNone, ""},

		// A single-argument ADD has that argument as its source.
		{"one-arg ADD url", "FROM a\nADD https://example.com/a\n", AddRefusalRemote, "https://example.com/a"},
		{"one-arg ADD json url", "FROM a\nADD [\"https://example.com/a\"]\n", AddRefusalRemote, "https://example.com/a"},
		{"one-arg ADD local", "FROM a\nADD a.txt\n", AddRefusalNone, ""},
		{"two-arg ADD destination is not a source", "FROM a\nADD a.txt https://example.com/dest\n", AddRefusalNone, ""},
		{"three-arg ADD checks first two", "FROM a\nADD a.txt https://example.com/b /d/\n", AddRefusalRemote, "https://example.com/b"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := refusalOf(t, tc.dockerfile)
			if got.Kind != tc.wantKind || got.Source != tc.wantSource {
				t.Fatalf("AddSourceRefusal(%q) = {%v %q}, want {%v %q}", tc.dockerfile, got.Kind, got.Source, tc.wantKind, tc.wantSource)
			}
		})
	}
}

func TestMutationSurvivorsHeredocWord1211(t *testing.T) {
	tests := []struct {
		in        string
		wantName  string
		wantChomp bool
	}{
		{"<<EOF", "EOF", false},
		{"<<-EOF", "EOF", true},
		{"<<EO", "EO", false},
		{"<<E", "E", false},
		{"<<'EOF'", "EOF", false},
		{"<<\"EOF\"", "EOF", false},
		{"<<-'EOF'", "EOF", true},
		{"<<'E'", "E", false},
		{"2<<EOF", "EOF", false},
		// A word that is just a quote pair has an empty name; this is the
		// two-byte boundary of the unquote.
		{"<<''", "", false},
		{"<<\"\"", "", false},
		{"<<-''", "", true},
		// One byte of quote is not a pair.
		{"<<'", "'", false},
	}
	for _, tc := range tests {
		name, chomp := heredocWord(tc.in)
		if name != tc.wantName || chomp != tc.wantChomp {
			t.Errorf("heredocWord(%q) = (%q, %v), want (%q, %v)", tc.in, name, chomp, tc.wantName, tc.wantChomp)
		}
	}
}

func TestMutationSurvivorsIsPlainHeredocName1211(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"", false},
		{"a", true},
		{"z", true},
		{"A", true},
		{"Z", true},
		{"0", true},
		{"9", true},
		{"_", true},
		{".", true},
		{"EOF", true},
		{"a_b.C9", true},
		{"`", false},
		{"{", false},
		{"@", false},
		{"[", false},
		{"/", false},
		{":", false},
		{"-", false},
		{" ", false},
		{"\t", false},
		{"EOF ", false},
		{"E OF", false},
		{"EOF-", false},
		{"é", false},
		{"EOFé", false},
		{strings.Repeat("a", 64), true},
		{strings.Repeat("a", 63) + "!", false},
	}
	for _, tc := range tests {
		if got := isPlainHeredocName(tc.in); got != tc.want {
			t.Errorf("isPlainHeredocName(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestMutationSurvivorsEchoAddSourceLimit1211(t *testing.T) {
	a63 := strings.Repeat("a", 63)
	a64 := strings.Repeat("a", 64)
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"63 bytes", a63, a63},
		{"exactly 64 bytes", a64, a64},
		{"65 bytes", a64 + "b", a64 + "..."},
		{"much longer", a64 + strings.Repeat("b", 100), a64 + "..."},
		// n is a byte offset, so 32 two-byte runes fill the limit exactly and
		// the 33rd starts at byte 64.
		{"32 two-byte runes", strings.Repeat("é", 32), strings.Repeat("é", 32)},
		{"33 two-byte runes", strings.Repeat("é", 33), strings.Repeat("é", 32) + "..."},
		{"rune straddling byte 63", a63 + "é", a63 + "é"},
		{"rune straddling byte 63 then more", a63 + "éb", a63 + "é..."},
		{"unprintable becomes question mark", "a\x01b", "a?b"},
	}
	for _, tc := range tests {
		if got := echoAddSource(tc.in); got != tc.want {
			t.Errorf("%s: echoAddSource = %q, want %q", tc.name, got, tc.want)
		}
		r := AddRefusal{Kind: AddRefusalRemote, Source: tc.in}
		if got, want := r.Message(), "build denied: ADD "+tc.want+" fetches from the network, which require_internal_networks doesn't allow"; got != want {
			t.Errorf("%s: Message = %q, want %q", tc.name, got, want)
		}
	}
}
