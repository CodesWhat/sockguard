package route

import "strings"

// Sample is one concrete request built from a table row. The parity tests in
// each consumer package run their own classifier over every Sample and compare
// the answer with what the table says.
type Sample struct {
	// ID is the row the sample was built from. The row Lookup finds for Path
	// can differ from it: an identifier such as "a/b" on a one-segment route
	// builds a path no route owns, and "json" on a greedy route can read as
	// a different route.
	ID     ID
	Method string
	// Path is the URL path a handler sees (already percent-decoded once):
	// Prefix + the template with its parameters filled + a trailing slash when
	// TrailingSlash is set. It is not normalized; run it through the package's
	// own normalizer first.
	Path          string
	Prefix        string
	Identifier    string // the first parameter's value; empty when the row has none
	TrailingSlash bool
}

// SampleIdentifiers are the values substituted for a row's first parameter.
// "a%2Fb" is a literal percent sign in the decoded path, which no layer may
// decode a second time.
var SampleIdentifiers = []string{"sockguard-test", "a/b", "json", "create", "x/json", "a%2Fb"}

// SamplePrefixes are the API version prefixes put in front of each path.
var SamplePrefixes = []string{"", "/v1.45", "/v5.8.1-dev"}

// sampleSecond fills a template's second parameter.
const sampleSecond = "dest"

// Samples expands every table row into concrete requests: each identifier
// variant (once, for a row with no parameter) under each version prefix, with
// and without a trailing slash.
func Samples() []Sample {
	var out []Sample
	for i, e := range table {
		ids := SampleIdentifiers
		if !strings.Contains(e.Pattern, "{") {
			ids = []string{""}
		}
		for _, id := range ids {
			body := fill(e.Pattern, id)
			for _, prefix := range SamplePrefixes {
				for _, trailing := range []bool{false, true} {
					path := prefix + body
					if trailing {
						path += "/"
					}
					out = append(out, Sample{ID: ID(i), Method: e.Method, Path: path, Prefix: prefix, Identifier: id, TrailingSlash: trailing})
				}
			}
		}
	}
	return out
}

// fill replaces the template's first parameter with first and any other with
// sampleSecond.
func fill(pattern, first string) string {
	var b strings.Builder
	seen := false
	for {
		open := strings.IndexByte(pattern, '{')
		if open < 0 {
			b.WriteString(pattern)
			return b.String()
		}
		closeAt := strings.IndexByte(pattern, '}')
		b.WriteString(pattern[:open])
		if seen {
			b.WriteString(sampleSecond)
		} else {
			b.WriteString(first)
			seen = true
		}
		pattern = pattern[closeAt+1:]
	}
}
