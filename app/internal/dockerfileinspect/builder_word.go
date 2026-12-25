package dockerfileinspect

import (
	"errors"
	"path"
	"strings"
	"unicode"
)

// This file follows how Podman's builder reads a word (imagebuilder v1.2.19
// shell_parser.go and dockerfile/parser/split_command.go), including the forms
// BuildKit doesn't have, ${V#prefix}, ${V%suffix} and ${V/old/new}.

// errWordRejected is a word the builder fails on, which fails the build.
var errWordRejected = errors.New("the builder rejects this word")

// errWordTooBig is a word this scan won't expand.
var errWordTooBig = errors.New("the word expands too far")

// errUnknownValue is a pattern on a value that isn't in the request, so what
// comes out can't be told.
var errUnknownValue = errors.New("it edits a value only the builder or the base image knows")

// unknownValue stands for a value set by the builder or the base image. The
// character isn't assigned, so no real value holds it.
const unknownValue = "\U000F5A5A"

// wordSpecials are the characters that expanding a word treats differently.
const wordSpecials = "$\"'\\\uFEFF"

// builderSpace is the whitespace the builder splits an instruction on.
const builderSpace = "\t\v\f\r "

// maxPatternValue bounds a value matched against a pattern, which takes more
// than linear time.
const maxPatternValue = 256

const endOfWord = rune(-1)

// wordBudget is the work left for expanding words, counted in characters read
// and compared.
type wordBudget int

func (b *wordBudget) spend(n int) error {
	if *b -= wordBudget(n); *b < 0 {
		return errWordTooBig
	}
	return nil
}

type builderWord struct {
	budget *wordBudget
	in     []rune
	pos    int
	getenv func(name string) (string, error)
}

// expandBuilderWord expands word the way the builder's ProcessWord does.
func expandBuilderWord(word string, budget *wordBudget, getenv func(string) (string, error)) (string, error) {
	if err := budget.spend(1 + len(word)); err != nil {
		return "", err
	}
	// The builder's scanner skips a byte order mark at the start.
	w := &builderWord{budget: budget, in: []rune(strings.TrimPrefix(word, "\uFEFF")), getenv: getenv}
	_, out, err := w.until()
	return out, err
}

func (w *builderWord) peek() rune {
	if w.pos >= len(w.in) {
		return endOfWord
	}
	return w.in[w.pos]
}

func (w *builderWord) next() rune {
	r := w.peek()
	if r != endOfWord {
		w.pos++
	}
	return r
}

// until expands up to the first of stops, or to the end when there are none.
func (w *builderWord) until(stops ...rune) (rune, string, error) {
	var out strings.Builder
	for {
		if out.Len() > maxExpandedLen {
			return 0, "", errWordTooBig
		}
		r := w.next()
		for _, stop := range stops {
			if r == stop {
				return r, out.String(), nil
			}
		}
		var part string
		var err error
		switch r {
		case endOfWord:
			if len(stops) > 0 {
				return 0, "", errWordRejected
			}
			return r, out.String(), nil
		case '\'':
			part, err = w.singleQuoted()
		case '"':
			part, err = w.doubleQuoted()
		case '$':
			part, err = w.variable()
		case '\\':
			if r = w.next(); r != endOfWord {
				part = string(r)
			}
		default:
			part = string(r)
		}
		if err != nil {
			return 0, "", err
		}
		out.WriteString(part)
	}
}

func (w *builderWord) singleQuoted() (string, error) {
	start := w.pos
	for {
		switch w.next() {
		case '\'':
			return string(w.in[start : w.pos-1]), nil
		case endOfWord:
			return "", errWordRejected
		}
	}
}

func (w *builderWord) doubleQuoted() (string, error) {
	var out strings.Builder
	for {
		if out.Len() > maxExpandedLen {
			return "", errWordTooBig
		}
		switch r := w.next(); r {
		case '"':
			return out.String(), nil
		case endOfWord:
			return "", errWordRejected
		case '$':
			part, err := w.variable()
			if err != nil {
				return "", err
			}
			out.WriteString(part)
		case '\\':
			switch w.peek() {
			case endOfWord:
				continue
			case '"', '$', '\\':
				r = w.next()
			}
			out.WriteRune(r)
		default:
			out.WriteRune(r)
		}
	}
}

func (w *builderWord) name() string {
	start := w.pos
	if unicode.IsDigit(w.peek()) {
		w.pos++
		return string(w.in[start:w.pos])
	}
	for r := w.peek(); unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_'; r = w.peek() {
		w.pos++
	}
	return string(w.in[start:w.pos])
}

// variable expands what follows a $.
func (w *builderWord) variable() (string, error) {
	if w.peek() != '{' {
		name := w.name()
		if name == "" {
			return "$", nil
		}
		return w.getenv(name)
	}
	w.pos++
	name := w.name()
	switch r := w.next(); r {
	case '}':
		return w.getenv(name)
	case ':':
		return w.withDefault(name)
	case '#', '%':
		greedy := w.peek() == r
		if greedy {
			w.pos++
		}
		_, pattern, err := w.until('}')
		if err != nil {
			return "", err
		}
		if pattern == "" {
			return "", errWordRejected
		}
		value, err := w.patternValue(name, pattern)
		if err != nil {
			return "", err
		}
		// strip compares the pattern with up to every prefix or suffix.
		if err := budgetFor(w.budget, len(value), pattern, value); err != nil {
			return "", err
		}
		return strip(value, pattern, r == '#', greedy), nil
	case '/':
		return w.replaced(name)
	}
	return "", errWordRejected
}

func (w *builderWord) withDefault(name string) (string, error) {
	modifier := w.next()
	_, word, err := w.until('}')
	if err != nil {
		return "", err
	}
	value, err := w.getenv(name)
	if err != nil {
		return "", err
	}
	switch modifier {
	case '+':
		if value != "" {
			value = word
		}
	case '-', '?':
		if value == "" {
			value = word
		}
		if value == "" && modifier == '?' {
			return "", errWordRejected
		}
	default:
		return "", errWordRejected
	}
	return value, nil
}

func (w *builderWord) patternValue(name, pattern string) (string, error) {
	value, err := w.getenv(name)
	switch {
	case err != nil:
		return "", err
	case value == "":
		return "", nil
	case strings.Contains(value, unknownValue) || strings.Contains(pattern, unknownValue):
		return "", errUnknownValue
	case len(value) > maxPatternValue:
		return "", errWordTooBig
	}
	return value, nil
}

// budgetFor pays for comparing pattern with n parts of value.
func budgetFor(budget *wordBudget, n int, pattern, value string) error {
	return budget.spend(n * (1 + len(pattern)*len(value)))
}

func matches(pattern, s string) bool {
	ok, err := path.Match(pattern, s)
	return err == nil && ok
}

// strip keeps the builder's own loop bounds, which leave some matches out.
func strip(value, pattern string, prefix, greedy bool) string {
	cut := func(i int) (string, bool) {
		if prefix {
			return value[i:], matches(pattern, value[:i])
		}
		return value[:i], matches(pattern, value[i:])
	}
	if prefix != greedy {
		for i := 0; i < len(value)-1; i++ {
			if rest, ok := cut(i); ok {
				return rest
			}
		}
		return value
	}
	for i := len(value) - 1; i >= 0; i-- {
		if rest, ok := cut(i); ok {
			return rest
		}
	}
	return value
}

func (w *builderWord) replaced(name string) (string, error) {
	mode := w.peek()
	switch mode {
	case '/', '#', '%':
		w.pos++
	}
	stop, pattern, err := w.until('/', '}')
	if err != nil {
		return "", err
	}
	if pattern == "" {
		return "", errWordRejected
	}
	var replacement string
	if stop == '/' {
		if _, replacement, err = w.until('}'); err != nil {
			return "", err
		}
	}
	value, err := w.patternValue(name, pattern)
	if err != nil {
		return "", err
	}
	for i := 0; i < len(value); i++ {
		if err := budgetFor(w.budget, len(value)-i, pattern, value[i:]); err != nil {
			return "", err
		}
		for j := len(value); j > i; j-- {
			if mode == '#' && i != 0 || mode == '%' && j != len(value) || !matches(pattern, value[i:j]) {
				continue
			}
			value = value[:i] + replacement + value[j:]
			if mode != '/' {
				return value, nil
			}
			if len(value) > maxPatternValue {
				return "", errWordTooBig
			}
			i += len(replacement) - 1
			break
		}
	}
	return value, nil
}

// splitFields splits word at the commas that no quote or expansion holds, so
// that its parts expand separately to what the whole word does.
func splitFields(word string, budget *wordBudget) []string {
	w := &builderWord{in: []rune(word), budget: budget, getenv: func(string) (string, error) { return "x", nil }}
	var fields []string
	for {
		start := w.pos
		stop, _, err := w.until(',', endOfWord)
		if err != nil {
			return []string{word}
		}
		if stop == endOfWord {
			return append(fields, string(w.in[start:]))
		}
		fields = append(fields, string(w.in[start:w.pos-1]))
	}
}

// builderFlags splits the flags in front of an instruction from the rest the
// way the builder's extractBuilderFlags does, byte by byte.
func builderFlags(line string) (flags []string, tail string) {
	pos := 0
	for {
		for pos < len(line) && unicode.IsSpace(rune(line[pos])) {
			pos++
		}
		if !strings.HasPrefix(line[pos:], "--") {
			return flags, line[pos:]
		}
		var word strings.Builder
		var quote byte
		quoted := false
	scan:
		for ; pos < len(line); pos++ {
			c := line[pos]
			switch {
			case quote == 0 && unicode.IsSpace(rune(c)):
				break scan
			case quote != 0 && c == quote:
				quote = 0
				continue
			case quote == 0 && (c == '\'' || c == '"'):
				quote, quoted = c, true
				continue
			case c == '\\':
				if pos++; pos == len(line) {
					break scan
				}
				c = line[pos]
			}
			word.WriteRune(rune(c))
		}
		if word.String() == "--" {
			return flags, line[pos:]
		}
		if quoted || word.Len() > 0 {
			flags = append(flags, word.String())
		}
	}
}

// assignmentWords splits the words of an ARG or ENV, keeping quotes and escapes
// (the builder's parseWords). escape is the Dockerfile's escape character.
func assignmentWords(s string, escape rune) []string {
	var words []string
	var word strings.Builder
	var quote rune
	in := []rune(s)
	for i := 0; i < len(in); i++ {
		r := in[i]
		switch {
		case quote == 0 && unicode.IsSpace(r):
			if word.Len() > 0 {
				words = append(words, word.String())
				word.Reset()
			}
			continue
		case r == escape && quote != '\'':
			if i+1 == len(in) {
				continue
			}
			word.WriteRune(r)
			i++
			r = in[i]
		case quote != 0 && r == quote:
			quote = 0
		case quote == 0 && (r == '\'' || r == '"'):
			quote = r
		}
		word.WriteRune(r)
	}
	if word.Len() > 0 {
		words = append(words, word.String())
	}
	return words
}
