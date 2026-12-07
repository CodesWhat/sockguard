package responsefilter

import "testing"

// The classic "#(nop)" marker only counts when it starts a token: at the start
// of the body or after a space, tab or newline. Anything else is image history
// text that merely contains the characters.
func TestStripClassicMetadataShellMarkerMustStartToken(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		body string
		want string
	}{
		{"at start", "#(nop) ENV A=b", "ENV A=b"},
		{"after space", "/bin/sh -c #(nop) ENV A=b", "ENV A=b"},
		{"after tab", "/bin/sh -c\t#(nop) ENV A=b", "ENV A=b"},
		{"after newline", "/bin/sh -c\n#(nop) ENV A=b", "ENV A=b"},
		{"glued to a word", "echo#(nop) ENV A=b", "echo#(nop) ENV A=b"},
		{"glued then real marker", "echo#(nop) x #(nop) ENV A=b", "ENV A=b"},
		{"no marker", "RUN make", "RUN make"},
	} {
		if got := stripClassicMetadataShell(tt.body); got != tt.want {
			t.Errorf("%s: stripClassicMetadataShell(%q) = %q, want %q", tt.name, tt.body, got, tt.want)
		}
	}
}

// Only whitespace may follow the first JSON value; offsets outside the body are
// not an error because there is nothing to read.
func TestTrailingJSONErrorOffsets(t *testing.T) {
	t.Parallel()
	body := []byte(`{} x`)
	if err := trailingJSONError(body, 2); err == nil {
		t.Error("trailing garbage after offset 2 accepted")
	}
	if err := trailingJSONError([]byte("{} \t\r\n"), 2); err != nil {
		t.Errorf("trailing whitespace rejected: %v", err)
	}
	if err := trailingJSONError(body, int64(len(body))); err != nil {
		t.Errorf("offset at end = %v, want nil", err)
	}
	if err := trailingJSONError(body, int64(len(body))+1); err != nil {
		t.Errorf("offset past end = %v, want nil", err)
	}
	if err := trailingJSONError(body, -1); err != nil {
		t.Errorf("negative offset = %v, want nil", err)
	}
	if err := trailingJSONError(body, 0); err == nil {
		t.Error("offset 0 over a non-whitespace body accepted")
	}
}
