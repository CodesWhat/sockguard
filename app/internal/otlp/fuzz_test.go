package otlp

import (
	"testing"
)

func FuzzParseRejectedSpans(f *testing.F) {
	for _, seed := range []string{
		"",
		"{}",
		`{"partialSuccess":{"rejectedSpans":5}}`,
		`{"partialSuccess":{"rejectedSpans":"7"}}`,
		`{"partialSuccess":{"rejectedSpans":-1}}`,
		`{"partialSuccess":{"rejectedSpans":18446744073709551616}}`,
		`{"partialSuccess":{"rejectedSpans":1.5}}`,
		`{"partialSuccess":{"rejectedSpans":null}}`,
		`{"partialSuccess":null}`,
		`{"partialSuccess":{"rejectedSpans":"\" 3 \""}}`,
		`[1,2,3]`,
		`{"partialSuccess":{"rejectedSpans":`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = parseRejectedSpans(data)
	})
}

func FuzzParseRetryAfter(f *testing.F) {
	for _, seed := range []string{
		"",
		"0",
		"1",
		"-1",
		"120",
		"9223372036854775807",
		"99999999999999999999",
		"Wed, 21 Oct 2099 07:28:00 GMT",
		"Wed, 21 Oct 2015 07:28:00 GMT",
		"Sunday, 06-Nov-94 08:49:37 GMT",
		"Sun Nov  6 08:49:37 1994",
		"abc",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, v string) {
		d := parseRetryAfter(v)
		if d < 0 {
			t.Fatalf("parseRetryAfter(%q) = %v, negative", v, d)
		}
		if d > maxRetryDelay {
			t.Fatalf("parseRetryAfter(%q) = %v, exceeds cap %v", v, d, maxRetryDelay)
		}
	})
}
