// Copyright The BuildKit Authors. Licensed under the Apache License, Version 2.0.
// http://www.apache.org/licenses/LICENSE-2.0
//
// Vendored from github.com/moby/buildkit v0.32.2,
// frontend/dockerfile/parser/directives.go, for differential fuzzing only
// (see FuzzSyntaxFrontendMatchesBuildkit). It lives in a _test.go file so the
// module graph and the shipped binary don't pick up BuildKit.
//
// The body is verbatim except for mechanical adaptations: package name, every
// top-level identifier prefixed with "bk" to avoid collisions
// (parseDirective becomes bkParseDirectiveKey), github.com/pkg/errors
// replaced by fmt.Errorf, the Range and Position types from parser.go
// declared below, and the exported ParseDirective wrapper dropped as unused.
//
// To refresh on a BuildKit bump:
//   gh api 'repos/moby/buildkit/contents/frontend/dockerfile/parser/directives.go?ref=<tag>' --jq .content | base64 -d
// re-apply the adaptations above, update the version in this header, and
// re-run the fuzz target. Also compare syntaxDirective in dockerfileinspect.go.

package dockerfileinspect

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"unicode"
)

const (
	bkKeySyntax = "syntax"
	bkKeyCheck  = "check"
	bkKeyEscape = "escape"
)

var bkValidDirectives = map[string]struct{}{
	bkKeySyntax: {},
	bkKeyEscape: {},
	bkKeyCheck:  {},
}

type bkDirective struct {
	Name     string
	Value    string
	Location []bkRange
}

// bkDirectiveParser is a parser for Dockerfile directives that enforces the
// quirks of the directive parser.
type bkDirectiveParser struct {
	line    int
	comment *string
	seen    map[string]struct{}
	done    bool
}

var bkDirectiveRegexp = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9]*)\s*=\s*(.+?)\s*$`)
})

func (d *bkDirectiveParser) SetComment(comment string) {
	d.comment = &comment
}

func (d *bkDirectiveParser) ParseLine(line []byte) (*bkDirective, error) {
	d.line++
	if d.done {
		return nil, nil
	}
	if d.comment == nil {
		d.SetComment("#")
	}

	line, ok := bytes.CutPrefix(line, []byte(*d.comment))
	if !ok {
		d.done = true
		return nil, nil
	}
	line = bytes.TrimLeftFunc(line, unicode.IsSpace)

	match := bkDirectiveRegexp().FindSubmatch(line)
	if len(match) == 0 {
		d.done = true
		return nil, nil
	}

	k := strings.ToLower(string(match[1]))
	if _, ok := bkValidDirectives[k]; !ok {
		d.done = true
		return nil, nil
	}
	if d.seen == nil {
		d.seen = map[string]struct{}{}
	}
	if _, ok := d.seen[k]; ok {
		return nil, fmt.Errorf("only one %s parser directive can be used", k)
	}
	d.seen[k] = struct{}{}

	v := string(match[2])

	directive := bkDirective{
		Name:  k,
		Value: v,
		Location: []bkRange{{
			Start: bkPosition{Line: d.line},
			End:   bkPosition{Line: d.line},
		}},
	}
	return &directive, nil
}

func (d *bkDirectiveParser) ParseAll(data []byte) ([]*bkDirective, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	var directives []*bkDirective
	for scanner.Scan() {
		if d.done {
			break
		}

		d, err := d.ParseLine(scanner.Bytes())
		if err != nil {
			return directives, err
		}
		if d != nil {
			directives = append(directives, d)
		}
	}
	return directives, nil
}

// bkDetectSyntax returns the syntax of provided input.
//
// The traditional dockerfile directives '# syntax = ...' are used by default,
// however, the function will also fallback to c-style directives '// syntax = ...'
// and json-encoded directives '{ "syntax": "..." }'. Finally, starting lines
// with '#!' are treated as shebangs and ignored.
//
// This allows for a flexible range of input formats, and appropriate syntax
// selection.
func bkDetectSyntax(dt []byte) (string, string, []bkRange, bool) {
	return bkParseDirectiveKey(bkKeySyntax, dt, true)
}

func bkParseDirectiveKey(key string, dt []byte, anyFormat bool) (string, string, []bkRange, bool) {
	dt = bkDiscardBOM(dt)
	dt, hadShebang, err := bkDiscardShebang(dt)
	if err != nil {
		return "", "", nil, false
	}
	line := 0
	if hadShebang {
		line++
	}

	// use default directive parser, and search for #key=
	directiveParser := bkDirectiveParser{line: line}
	if syntax, cmdline, loc, ok := bkDetectDirectiveFromParser(key, dt, directiveParser); ok {
		return syntax, cmdline, loc, true
	}

	if !anyFormat {
		return "", "", nil, false
	}

	// use directive with different comment prefix, and search for //key=
	directiveParser = bkDirectiveParser{line: line}
	directiveParser.SetComment("//")
	if syntax, cmdline, loc, ok := bkDetectDirectiveFromParser(key, dt, directiveParser); ok {
		return syntax, cmdline, loc, true
	}

	// use json directive, and search for { "key": "..." }
	jsonDirective := map[string]any{}
	if err := json.Unmarshal(dt, &jsonDirective); err == nil {
		if vAny, ok := jsonDirective[key]; ok {
			if v, ok := vAny.(string); ok {
				loc := []bkRange{{
					Start: bkPosition{Line: line},
					End:   bkPosition{Line: line},
				}}
				return v, v, loc, true
			}
		}
	}

	return "", "", nil, false
}

func bkDetectDirectiveFromParser(key string, dt []byte, parser bkDirectiveParser) (string, string, []bkRange, bool) {
	directives, _ := parser.ParseAll(dt)
	for _, d := range directives {
		if d.Name == key {
			p, _, _ := strings.Cut(d.Value, " ")
			return p, d.Value, d.Location, true
		}
	}
	return "", "", nil, false
}

func bkDiscardShebang(dt []byte) ([]byte, bool, error) {
	line, rest, _ := bytes.Cut(dt, []byte("\n"))
	if bytes.HasPrefix(line, []byte("#!")) {
		return rest, true, nil
	}
	return dt, false, nil
}

func bkDiscardBOM(dt []byte) []byte {
	return bytes.TrimPrefix(dt, []byte{0xEF, 0xBB, 0xBF})
}

// bkPosition and bkRange mirror the types in BuildKit's parser.go.
type bkPosition struct {
	Line      int
	Character int
}

type bkRange struct {
	Start bkPosition
	End   bkPosition
}
