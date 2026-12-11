package dockerfileinspect

import (
	"encoding/json"
	"strings"
	"testing"
)

// FuzzAddSourceRefusal feeds raw Dockerfile text to the ADD source classifier,
// which is default-deny. It must not panic and must be deterministic, and a
// source with a scheme must never be read as local, in either the shell form
// or the JSON-array form.
func FuzzAddSourceRefusal(f *testing.F) {
	f.Add([]byte("FROM a\nADD https://example.com/a /a\n"))
	f.Add([]byte("FROM a\nADD [\"https://example.com/a\", \"/a\"]\n"))
	f.Add([]byte("FROM a\nADD [\"./a b.txt\", \"/a\"]\n"))
	f.Add([]byte("FROM a\nADD [ab].txt /a\n"))
	f.Add([]byte("FROM a\nADD [\"a\",\n"))
	f.Add([]byte("FROM a\nADD --chown=1:1 git@github.com:o/r.git /a\n"))
	f.Add([]byte("FROM a\nONBUILD ADD ftp://x/y /a\n"))
	f.Add([]byte("FROM a\nADD h\"ttps\"://x /a\n"))
	f.Add([]byte("FROM a\nADD $URL/x /a\n"))
	f.Add([]byte("FROM a\nADD <<EOF /a\nbody\nEOF\n"))
	f.Add([]byte("FROM a\nADD repo.git#main /a\n"))
	f.Add([]byte("FROM a\nADD [] \n"))
	f.Add([]byte(""))

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<20 {
			t.Skip()
		}
		first := AddSourceRefusal(raw)
		if first != AddSourceRefusal(raw) {
			t.Fatalf("not deterministic for %q", raw)
		}
		_ = first.RemoteContextMessage()

		// Build a single clean ADD line from the fuzz input so a scheme in the
		// source is the only variable. Anything that could change line or word
		// structure is flattened.
		clean := strings.Map(func(r rune) rune {
			if r <= ' ' || r == 0x7f || r == '\\' || r == '"' || r == '\'' || r == '`' {
				return 'x'
			}
			return r
		}, string(raw))
		if len(clean) > 4096 {
			clean = clean[:4096]
		}
		for _, scheme := range []string{"https://", "http://", "git://", "ssh://", "ftp://", "x+y://"} {
			source := scheme + clean
			shell := AddSourceRefusal([]byte("FROM a\nADD " + source + " /dst\n"))
			if shell.Kind == AddRefusalNone {
				t.Fatalf("shell-form ADD %q was classified local", source)
			}
			encoded, err := json.Marshal([]string{source, "/dst"})
			if err != nil {
				t.Fatal(err)
			}
			jsonForm := AddSourceRefusal([]byte("FROM a\nADD " + string(encoded) + "\n"))
			if jsonForm.Kind == AddRefusalNone {
				t.Fatalf("JSON-form ADD %q was classified local", source)
			}
		}
	})
}
