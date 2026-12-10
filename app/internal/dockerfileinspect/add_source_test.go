package dockerfileinspect

import (
	"strings"
	"testing"
)

func TestAddSourceRefusal(t *testing.T) {
	tests := []struct {
		name       string
		dockerfile string
		wantKind   AddRefusalKind
		wantSource string
	}{
		// Sources the builder fetches itself.
		{"http url", "FROM a\nADD http://example.com/a.tgz /a\n", AddRefusalRemote, "http://example.com/a.tgz"},
		{"https url", "FROM a\nADD https://example.com/a.tgz /a\n", AddRefusalRemote, "https://example.com/a.tgz"},
		{"lower-case keyword", "FROM a\nadd https://example.com/a /a\n", AddRefusalRemote, "https://example.com/a"},
		{"git scheme", "FROM a\nADD git://example.com/r /a\n", AddRefusalRemote, "git://example.com/r"},
		{"ssh scheme", "FROM a\nADD ssh://git@example.com/r /a\n", AddRefusalRemote, "ssh://git@example.com/r"},
		{"unknown scheme", "FROM a\nADD ftp://example.com/r /a\n", AddRefusalRemote, "ftp://example.com/r"},
		{"scp-style git", "FROM a\nADD git@github.com:o/r.git /a\n", AddRefusalRemote, "git@github.com:o/r.git"},
		{"git ref with fragment", "FROM a\nADD https://example.com/r.git#main /a\n", AddRefusalRemote, "https://example.com/r.git#main"},
		{"bare .git suffix", "FROM a\nADD r.git /a\n", AddRefusalRemote, "r.git"},
		{"github.com shorthand", "FROM a\nADD github.com/o/r /a\n", AddRefusalRemote, "github.com/o/r"},
		{"checksum flag", "FROM a\nADD --checksum=sha256:abc https://example.com/a /a\n", AddRefusalRemote, "https://example.com/a"},
		{"onbuild", "FROM a\nONBUILD ADD https://example.com/a /a\n", AddRefusalRemote, "https://example.com/a"},
		{"json form", "FROM a\nADD [\"https://example.com/a\", \"/a\"]\n", AddRefusalRemote, "https://example.com/a"},
		{"second source", "FROM a\nADD a.tgz https://example.com/a /a/\n", AddRefusalRemote, "https://example.com/a"},
		{"continued line", "FROM a\nADD --link \\\n  https://example.com/a /a\n", AddRefusalRemote, "https://example.com/a"},
		{"variable-led source", "FROM a\nARG U=https://example.com/a\nADD $U /a\n", AddRefusalRemote, "$U"},
		{"variable scheme", "FROM a\nADD http${X}://h/a /a\n", AddRefusalRemote, "http${X}://h/a"},

		// The four bypasses a review found: each was read as local.
		{"unreadable heredoc hides an ADD", "FROM a\nCOPY <<'E\\' /x\npayload\nE\\\nADD https://example.com/a /a\n", AddRefusalUnreadable, ""},
		{"unreadable heredoc on ADD", "FROM a\nADD <<'E\\' /x\npayload\nE\\\nADD https://example.com/a /a\n", AddRefusalUnreadable, ""},
		{"unreadable heredoc under onbuild", "FROM a\nONBUILD COPY <<\"E\\\" /x\n", AddRefusalUnreadable, ""},
		{"shell quotes inside the scheme", "FROM a\nADD h\"ttps\"://example.com/a /a\n", AddRefusalNotLocal, "h\"ttps\"://example.com/a"},
		{"single quotes", "FROM a\nADD 'a.txt' /a\n", AddRefusalNotLocal, "'a.txt'"},
		{"backslash escape", "FROM a\nADD h\\ttps://example.com/a /a\n", AddRefusalNotLocal, "h\\ttps://example.com/a"},
		{"json unicode escape", "FROM a\nADD [\"\\u0068ttps://example.com/a\", \"/a\"]\n", AddRefusalRemote, "https://example.com/a"},
		{"json compact later source remote", "FROM a\nADD [\"a.txt\",\"https://example.com/a\",\"/a\"]\n", AddRefusalRemote, "https://example.com/a"},
		{"json quoted scheme", "FROM a\nADD [\"h\\\"ttps\\\"://example.com/a\",\"/a\"]\n", AddRefusalNotLocal, "h\"ttps\"://example.com/a"},
		{"json that does not parse falls back to shell form", "FROM a\nADD [\"a.txt\", /a\n", AddRefusalNotLocal, "[\"a.txt\","},
		{"json with trailing words falls back to shell form", "FROM a\nADD [\"a.txt\", \"/a\"] more\n", AddRefusalNotLocal, "[\"a.txt\","},
		{"json non-string element is a shell-form local path", "FROM a\nADD [1, \"/a\"]\n", AddRefusalNone, ""},
		{"url with a trailing variable", "FROM a\nARG F=a\nADD https://example.com/$F /a\n", AddRefusalRemote, "https://example.com/$F"},
		{"scp git with a trailing variable", "FROM a\nADD git@github.com:o/$F /a\n", AddRefusalRemote, "git@github.com:o/$F"},
		{"default-deny: local-looking path with a variable", "FROM a\nARG F=a\nADD ./src/$F /a\n", AddRefusalNotLocal, "./src/$F"},
		{"default-deny: braced variable", "FROM a\nADD ./src/${F} /a\n", AddRefusalNotLocal, "./src/${F}"},
		{"default-deny: colon", "FROM a\nADD a:b /a\n", AddRefusalNotLocal, "a:b"},
		{"default-deny: fragment", "FROM a\nADD a#b /a\n", AddRefusalNotLocal, "a#b"},

		// Sources that are plain local paths.
		{"local add", "FROM a\nADD a.tgz /a\n", AddRefusalNone, ""},
		{"local glob", "FROM a\nADD src/*.txt /a\n", AddRefusalNone, ""},
		{"local glob with class and question mark", "FROM a\nADD src/?[ab].txt /a/\n", AddRefusalNone, ""},
		{"leading character-class glob falls back to shell form", "FROM a\nADD [ab].txt /a/\n", AddRefusalNone, ""},
		{"malformed JSON with a URL falls back and is refused", "FROM a\nADD [\"https://example.com/a\" /a\n", AddRefusalNotLocal, "[\"https://example.com/a\""},
		{"local multiple sources", "FROM a\nADD a b ./c/d /a/\n", AddRefusalNone, ""},
		{"local with flags", "FROM a\nADD --chown=1:1 --chmod=644 a.txt /a\n", AddRefusalNone, ""},
		{"local json", "FROM a\nADD [\"a.txt\",\"/a\"]\n", AddRefusalNone, ""},
		{"local json with spaces", "FROM a\nADD [ \"a.txt\" , \"b.txt\" , \"/a/\" ]\n", AddRefusalNone, ""},
		{"local json after a flag", "FROM a\nADD --link [\"a.txt\", \"/a\"]\n", AddRefusalNone, ""},
		{"remote json source after a flag", "FROM a\nADD --link [\"a.txt\", \"https://x/y\", \"/a\"]\n", AddRefusalRemote, "https://x/y"},
		{"heredoc source", "FROM a\nADD <<EOF /a\ncontent\nEOF\n", AddRefusalNone, ""},
		{"quoted heredoc source", "FROM a\nADD <<'EOF' /a\ncontent\nEOF\n", AddRefusalNone, ""},
		{"onbuild local", "FROM a\nONBUILD ADD a.txt /a\n", AddRefusalNone, ""},
		{"copy url is not an add", "FROM a\nCOPY https://example.com/a /a\n", AddRefusalNone, ""},
		{"copy with a quoted source", "FROM a\nCOPY 'a b' /a\n", AddRefusalNone, ""},
		{"copy plain heredoc", "FROM a\nCOPY <<EOF /a\ncontent\nEOF\n", AddRefusalNone, ""},
		{"add inside a copy heredoc body", "FROM a\nCOPY <<EOF /x\nADD './a.txt' /a\nEOF\n", AddRefusalNone, ""},
		{"remote add inside a copy heredoc body", "FROM a\nCOPY <<EOF /x\nADD https://example.com/a /a\nEOF\n", AddRefusalNone, ""},
		{"add inside a run heredoc body", "FROM a\nRUN <<EOF\nADD https://example.com/a /a\nEOF\n", AddRefusalNone, ""},
		{"add inside a quoted heredoc body", "FROM a\nCOPY <<'EOF' /x\nADD https://example.com/a /a\nEOF\n", AddRefusalNone, ""},
		{"add inside a double-quoted heredoc body", "FROM a\nCOPY <<\"EOF\" /x\nADD https://example.com/a /a\nEOF\n", AddRefusalNone, ""},
		{"add inside a heredoc body with a blank line and comment", "FROM a\nCOPY <<EOF /x\n\n# c\nADD https://example.com/a /a\nEOF\n", AddRefusalNone, ""},
		{"add inside the body of an add heredoc", "FROM a\nADD <<EOF /x\nADD https://example.com/a /a\nEOF\n", AddRefusalNone, ""},
		{"two heredocs on one line", "FROM a\nCOPY <<A <<B /x\nADD https://x/1 /a\nA\nADD https://x/2 /a\nB\n", AddRefusalNone, ""},
		{"add after two heredoc bodies is read", "FROM a\nCOPY <<A <<B /x\na\nA\nb\nB\nADD https://x/3 /a\n", AddRefusalRemote, "https://x/3"},
		{"dash heredoc with a tab-indented terminator", "FROM a\nCOPY <<-EOF /x\nADD https://example.com/a /a\n\t\tEOF\n", AddRefusalNone, ""},
		{"plain heredoc ignores a tab-indented terminator", "FROM a\nCOPY <<EOF /x\n\tEOF\nADD https://example.com/a /a\nEOF\n", AddRefusalNone, ""},
		{"remote add after a heredoc terminator", "FROM a\nCOPY <<EOF /x\nbody\nEOF\nADD https://example.com/a /a\n", AddRefusalRemote, "https://example.com/a"},
		{"remote add after a dash heredoc terminator", "FROM a\nCOPY <<-EOF /x\nbody\n\tEOF\nADD https://example.com/a /a\n", AddRefusalRemote, "https://example.com/a"},
		{"remote add after a run heredoc", "FROM a\nRUN <<EOF\nbody\nEOF\nADD https://example.com/a /a\n", AddRefusalRemote, "https://example.com/a"},
		{"unterminated heredoc is still read as instructions", "FROM a\nCOPY <<EOF /x\nADD https://example.com/a /a\n", AddRefusalRemote, "https://example.com/a"},
		{"second heredoc unterminated is still read as instructions", "FROM a\nCOPY <<A <<B /x\nbody\nA\nADD https://example.com/a /a\n", AddRefusalRemote, "https://example.com/a"},
		{"unterminated heredoc with local body", "FROM a\nCOPY <<EOF /x\nbody\n", AddRefusalNone, ""},
		{"run with an unreadable heredoc-like word is not skipped", "FROM a\nRUN cat <<<x <<EOF\nADD https://example.com/a /a\nEOF\n", AddRefusalRemote, "https://example.com/a"},
		{"onbuild heredoc body is not skipped", "FROM a\nONBUILD COPY <<EOF /x\nADD https://example.com/a /a\nEOF\n", AddRefusalRemote, "https://example.com/a"},
		{"carriage-return terminator", "FROM a\r\nCOPY <<EOF /x\r\nADD https://example.com/a /a\r\nEOF\r\n", AddRefusalNone, ""},
		{"copy from image", "FROM a\nCOPY --from=b /x /x\n", AddRefusalNone, ""},
		{"url in a comment", "FROM a\n# ADD https://example.com/a /a\nADD a /a\n", AddRefusalNone, ""},
		{"url in the destination", "FROM a\nADD a https://example.com/\n", AddRefusalNone, ""},
		{"destination with a variable", "FROM a\nADD a ${DEST}/a\n", AddRefusalNone, ""},
		{"run mentioning a url", "FROM a\nRUN echo ADD https://example.com/a\n", AddRefusalNone, ""},
		{"no add at all", "FROM a\nRUN echo hi\n", AddRefusalNone, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := AddSourceRefusal([]byte(tt.dockerfile))
			if got.Kind != tt.wantKind || got.Source != tt.wantSource {
				t.Fatalf("AddSourceRefusal = %+v, want kind %d source %q", got, tt.wantKind, tt.wantSource)
			}
		})
	}
}

func TestAddRefusalMessage(t *testing.T) {
	tests := []struct {
		refusal AddRefusal
		want    string
	}{
		{AddRefusal{}, ""},
		{AddRefusal{Kind: AddRefusalRemote, Source: "https://x/a"}, "ADD https://x/a fetches from the network, which require_internal_networks doesn't allow"},
		{AddRefusal{Kind: AddRefusalNotLocal, Source: "a$F"}, "ADD source a$F can't be shown to be local while require_internal_networks is set"},
		{AddRefusal{Kind: AddRefusalUnreadable}, "the Dockerfile has a heredoc sockguard can't read, so its ADD sources can't be checked while require_internal_networks is set"},
	}
	for _, tt := range tests {
		got := tt.refusal.Message()
		if tt.want == "" {
			if got != "" {
				t.Fatalf("Message = %q, want empty", got)
			}
			continue
		}
		if got != "build denied: "+tt.want {
			t.Fatalf("Message = %q, want %q", got, "build denied: "+tt.want)
		}
	}

	long := AddRefusal{Kind: AddRefusalNotLocal, Source: strings.Repeat("a", 200) + "\x1b[31m"}.Message()
	if len(long) > 200 || strings.ContainsRune(long, 0x1b) || !strings.Contains(long, "...") {
		t.Fatalf("Message = %q, want a short reason with no control characters", long)
	}
	if got := (AddRefusal{Kind: AddRefusalNotLocal, Source: "a\x1b[0mb"}).Message(); strings.ContainsRune(got, 0x1b) {
		t.Fatalf("Message = %q, want control characters replaced", got)
	}
}
