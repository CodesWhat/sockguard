package responsefilter

import (
	"errors"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func TestHasImageNameSuffixBoundaries(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		normPath string
		want     bool
	}{
		{"simple name", "/images/x/history", true},
		{"name starting with a colon", "/images/:tag/history", true},
		{"name with slashes", "/images/reg.io/team/app/history", true},
		{"empty name", "/images//history", false},
		{"suffix directly after the prefix", "/images/history", false},
		{"name ending in the suffix", "/images/xhistory", false},
		{"prefix only", "/images/", false},
		{"suffix is not last", "/images/x/history/y", false},
		{"wrong prefix", "/containers/x/history", false},
		{"empty", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := pathRoute(tt.normPath).is(route.KindImage, "history"); got != tt.want {
				t.Fatalf("history route (%q) = %v, want %v", tt.normPath, got, tt.want)
			}
		})
	}
}

func TestTrailingJSONErrorOffsetBoundaries(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		body    string
		offset  int64
		wantErr bool
	}{
		{"offset at the end", `{"a":1}`, 7, false},
		{"offset one before the end with a stray byte", `{"a":1}x`, 7, true},
		{"offset one before the end with whitespace", "{\"a\":1}\n", 7, false},
		{"offset one past the end", `{"a":1}`, 8, false},
		{"offset one past the end with a stray byte", `x`, 2, false},
		{"offset zero over a stray byte", `x`, 0, true},
		{"offset zero over whitespace", " \t\r\n", 0, false},
		{"offset zero over an empty body", ``, 0, false},
		{"negative offset", `x`, -1, false},
		{"mixed whitespace then a stray byte", " \n x", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := trailingJSONError([]byte(tt.body), tt.offset)
			if (err != nil) != tt.wantErr {
				t.Fatalf("trailingJSONError(%q, %d) error = %v, wantErr %v", tt.body, tt.offset, err, tt.wantErr)
			}
		})
	}
}

func TestSplitBindSpecBoundaries(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		bind       string
		wantSource string
		wantRest   string
	}{
		{"empty", "", "", ""},
		{"no colon", "/host", "/host", ""},
		{"one colon", "/host:/ctr", "/host", ":/ctr"},
		{"two colons", "/host:/ctr:ro", "/host", ":/ctr:ro"},
		{"leading colon", ":/ctr", "", ":/ctr"},
		{"trailing colon", "vol:", "vol", ":"},
		{"two chars with a colon", "c:", "c", ":"},
		{"windows path without a second colon", `c:\x`, `c:\x`, ""},
		{"windows path with a second colon", `c:\x:/h`, `c:\x`, ":/h"},
		{"windows slash path with a second colon", `c:/x:/h:ro`, `c:/x`, ":/h:ro"},
		{"windows root with a colon one past the separator", `c:\:x`, `c:\`, ":x"},
		{"windows root only", `c:\`, `c:\`, ""},
		{"drive without a separator is a plain volume", `c:x:/h`, "c", `:x:/h`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			source, rest := splitBindSpec(tt.bind)
			if source != tt.wantSource || rest != tt.wantRest {
				t.Fatalf("splitBindSpec(%q) = (%q, %q), want (%q, %q)", tt.bind, source, rest, tt.wantSource, tt.wantRest)
			}
		})
	}
}

func TestStreamArrayResponseOutputIsCompact(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"empty array", `[]`, `[]`},
		{"empty array with whitespace", "[ \n ]", `[]`},
		{"one element", `[{"a":1}]`, `[{"a":1}]`},
		{"two elements", `[{"a":1},{"a":2}]`, `[{"a":1},{"a":2}]`},
		{"input newlines between elements", "[\n{\"a\":1}\n,\n{\"a\":2}\n]", `[{"a":1},{"a":2}]`},
		{"trailing newline after the array", "[{\"a\":1}]\n", `[{"a":1}]`},
		{"escaped newline in a value stays escaped", `[{"a":"x\n"}]`, `[{"a":"x\n"}]`},
		{"extra field kept", `[{"a":1,"b":2}]`, `[{"a":1,"b":2}]`},
	}
	for _, fields := range [][]string{nil, {"a"}} {
		for _, tt := range tests {
			t.Run(tt.name+"/fields="+strconv.Itoa(len(fields)), func(t *testing.T) {
				t.Parallel()
				resp := &http.Response{Body: io.NopCloser(strings.NewReader(tt.in)), Header: make(http.Header)}
				if err := streamArrayResponse(resp, func(map[string]any) error { return nil }, fields...); err != nil {
					t.Fatalf("streamArrayResponse() error = %v", err)
				}
				got, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("ReadAll: %v", err)
				}
				if string(got) != tt.want {
					t.Fatalf("body = %q, want %q", got, tt.want)
				}
				if strings.Contains(string(got), "\n") {
					t.Fatalf("body %q holds a raw newline", got)
				}
				if resp.ContentLength != int64(len(got)) || resp.Header.Get("Content-Length") != strconv.Itoa(len(got)) {
					t.Fatalf("ContentLength = %d, header %q, want %d", resp.ContentLength, resp.Header.Get("Content-Length"), len(got))
				}
			})
		}
	}

	t.Run("bytes after the array are refused", func(t *testing.T) {
		t.Parallel()
		for _, in := range []string{`[{"a":1}]x`, `[{"a":1}] []`, "[{\"a\":1}]\n{"} {
			resp := &http.Response{Body: io.NopCloser(strings.NewReader(in)), Header: make(http.Header)}
			err := streamArrayResponse(resp, func(map[string]any) error { return nil })
			if !errors.Is(err, ErrResponseRejected) {
				t.Fatalf("streamArrayResponse(%q) error = %v, want ErrResponseRejected", in, err)
			}
		}
	})
}

func TestRedactHistoryCreatedByBuildArgPrefixShapes(t *testing.T) {
	t.Parallel()
	const redacted = "<redacted>"
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"pipe alone", "|", "|"},
		{"pipe and digit, two chars", "|1", redacted},
		{"pipe and letter, two chars", "|x", "|x"},
		{"pipe and two digits, three chars", "|12", redacted},
		{"pipe digit letter, three chars", "|1x", "|1x"},
		{"pipe letter digit, three chars", "|a1", "|a1"},
		{"pipe digit then space and a command", "|1 K=v /bin/sh -c x", redacted},
		{"pipe digit then tab", "|1\tK=v", redacted},
		{"pipe digit then newline", "|1\nK=v", redacted},
		{"pipe digit then non-space", "|1K=v", "|1K=v"},
		{"RUN prefix and pipe digit", "RUN |1", redacted},
		{"RUN prefix and pipe alone", "RUN |", "RUN |"},
		{"RUN prefix and pipe digit then space", "RUN |1 K=v /bin/sh -c x", redacted},
		{"RUN prefix without a pipe", "RUN 1", "RUN 1"},
		{"digits only, no pipe", "12", "12"},
		{"empty", "", ""},
		{"ENV keyword alone", "ENV", "ENV"},
		{"ENV with a value", "ENV K=v", "ENV <redacted>"},
		{"ENV glued to a word", "ENVK=v", "ENVK=v"},
		{"ENV tab separated", "env\tK=v", "ENV <redacted>"},
		{"ARG newline separated", "ARG\nK=v", "ARG <redacted>"},
		{"ARG keyword alone", "ARG", "ARG"},
		{"nop ENV", "/bin/sh -c #(nop) ENV K=v", "ENV <redacted>"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := redactHistoryCreatedBy(tt.in); got != tt.want {
				t.Fatalf("redactHistoryCreatedBy(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}
