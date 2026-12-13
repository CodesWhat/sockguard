package route

import (
	"fmt"
	"strings"
)

// The matcher is compiled once at init from the table. Lookup never builds a
// regexp, never splits the path, and never allocates: map lookups key on
// substrings of the path, and template checks walk the path with IndexByte.

// compiled is the matcher built from table.
var compiled *matcher

func init() {
	for i := range table {
		table[i].Order = int16(i)
	}
	m, err := compile(table)
	if err != nil {
		panic("route: " + err.Error())
	}
	compiled = m
}

// methods the table can hold. An unknown method matches nothing.
const (
	mGet = iota
	mHead
	mPost
	mPut
	mDelete
	methodCount
)

func methodIndex(method string) int {
	switch method {
	case "GET":
		return mGet
	case "HEAD":
		return mHead
	case "POST":
		return mPost
	case "PUT":
		return mPut
	case "DELETE":
		return mDelete
	}
	return -1
}

type matcher struct {
	byMethod [methodCount]methodSet
}

// methodSet holds one method's routes. exact maps a full literal path to its
// row. families holds the templates, keyed by familyKey of their literal head.
type methodSet struct {
	exact    map[string]ID
	families map[string]*family
}

// family is the templates that share a first literal segment (the first two
// for /libpod, which holds most of the table). Fixed templates are checked
// before greedy ones; greedy ones are kept in Order.
type family struct {
	fixed  []fixedTemplate
	greedy []greedyTemplate
}

type segment struct {
	lit   string
	param bool
}

// fixedTemplate is a path where every parameter is exactly one segment.
type fixedTemplate struct {
	id   ID
	segs []segment
}

// greedyTemplate is a path with one or two greedy parameters. lits holds the
// literal text around them: lits[0] is the prefix, lits[i] sits after the
// i-th parameter, and the last one is the suffix. A template with one
// parameter is prefix + name + suffix; with two it is
// prefix + name + lits[1] + second + lits[2].
type greedyTemplate struct {
	id    ID
	order int16
	lits  []string
}

// familyKey is the prefix of path through its first segment, or through its
// second when the first is "libpod". It is a substring of path.
func familyKey(path string) string {
	if len(path) < 2 || path[0] != '/' {
		return ""
	}
	i := strings.IndexByte(path[1:], '/')
	if i < 0 {
		return path
	}
	end := 1 + i
	if path[1:end] != "libpod" {
		return path[:end]
	}
	j := strings.IndexByte(path[end+1:], '/')
	if j < 0 {
		return path
	}
	return path[:end+1+j]
}

func (m *matcher) lookup(method, path string) (Match, bool) {
	mi := methodIndex(method)
	if mi < 0 {
		return Match{}, false
	}
	set := &m.byMethod[mi]
	if id, ok := set.exact[path]; ok {
		return Match{ID: id}, true
	}
	fam := set.families[familyKey(path)]
	if fam == nil {
		return Match{}, false
	}
	for i := range fam.fixed {
		t := &fam.fixed[i]
		if lo, hi, ok := t.match(path); ok {
			return Match{ID: t.id, nameLo: lo, nameHi: hi}, true
		}
	}
	for i := range fam.greedy {
		t := &fam.greedy[i]
		if lo, hi, ok := t.match(path); ok {
			return Match{ID: t.id, nameLo: lo, nameHi: hi}, true
		}
	}
	return Match{}, false
}

// match checks the path segment by segment. lo and hi bound the first
// parameter's segment.
func (t *fixedTemplate) match(path string) (lo, hi int, ok bool) {
	if len(path) == 0 || path[0] != '/' {
		return 0, 0, false
	}
	pos := 1
	named := false
	last := len(t.segs) - 1
	for i := range t.segs {
		seg := &t.segs[i]
		end := len(path)
		if i < last {
			j := strings.IndexByte(path[pos:], '/')
			if j < 0 {
				return 0, 0, false
			}
			end = pos + j
		} else if strings.IndexByte(path[pos:], '/') >= 0 {
			return 0, 0, false
		}
		if end == pos {
			return 0, 0, false
		}
		if seg.param {
			if !named {
				lo, hi, named = pos, end, true
			}
		} else if path[pos:end] != seg.lit {
			return 0, 0, false
		}
		pos = end + 1
	}
	return lo, hi, true
}

// match checks prefix and suffix literals around a non-empty middle. A
// captured run holds no LF, since the regexp "." the pattern stands for does not
// match one. With two
// parameters the first takes as much as it can, like a greedy regexp group, so
// the separator is the last one that still leaves both parameters non-empty.
func (t *greedyTemplate) match(path string) (lo, hi int, ok bool) {
	prefix := t.lits[0]
	if !strings.HasPrefix(path, prefix) {
		return 0, 0, false
	}
	rest := path[len(prefix):]
	if len(t.lits) == 2 {
		suffix := t.lits[1]
		if len(rest) <= len(suffix) || !strings.HasSuffix(rest, suffix) {
			return 0, 0, false
		}
		if strings.IndexByte(rest[:len(rest)-len(suffix)], '\n') >= 0 {
			return 0, 0, false
		}
		return len(prefix), len(path) - len(suffix), true
	}
	sep, tail := t.lits[1], t.lits[2]
	if !strings.HasSuffix(rest, tail) {
		return 0, 0, false
	}
	rest = rest[:len(rest)-len(tail)]
	if strings.IndexByte(rest, '\n') >= 0 {
		return 0, 0, false
	}
	for end := len(rest); end > 0; {
		i := strings.LastIndex(rest[:end], sep)
		if i < 0 {
			return 0, 0, false
		}
		if i > 0 && i+len(sep) < len(rest) {
			return len(prefix), len(prefix) + i, true
		}
		end = i + len(sep) - 1
	}
	return 0, 0, false
}

// parsed is a pattern split into its parts.
type parsed struct {
	segs    []segment // fixed and exact templates
	lits    []string  // greedy templates
	params  int
	greedy  bool
	nGreedy int  // parameters written {name:.*} or {name:.+}
	literal bool // no parameters
}

// parsePattern splits a gorilla/mux-style template. Parameters must start a
// segment. A parameter is {name} (one segment) or {name:.*} / {name:.+} (a
// non-empty run of segments); any other regexp is refused.
func parsePattern(pattern string) (parsed, error) {
	var p parsed
	if !strings.HasPrefix(pattern, "/") {
		return p, fmt.Errorf("pattern %q does not start with /", pattern)
	}
	var lits []string
	var cur strings.Builder
	rest := pattern
	for {
		open := strings.IndexByte(rest, '{')
		if open < 0 {
			cur.WriteString(rest)
			break
		}
		closeAt := strings.IndexByte(rest, '}')
		if closeAt < open {
			return p, fmt.Errorf("pattern %q has an unbalanced brace", pattern)
		}
		cur.WriteString(rest[:open])
		if !strings.HasSuffix(cur.String(), "/") {
			return p, fmt.Errorf("pattern %q: a parameter must start a segment", pattern)
		}
		body := rest[open+1 : closeAt]
		name, expr, hasExpr := strings.Cut(body, ":")
		if name == "" || strings.ContainsAny(name, "{}/") {
			return p, fmt.Errorf("pattern %q has a malformed parameter %q", pattern, body)
		}
		switch {
		case !hasExpr:
		case expr == ".*" || expr == ".+":
			p.greedy = true
			p.nGreedy++
		default:
			return p, fmt.Errorf("pattern %q: unsupported parameter expression %q", pattern, expr)
		}
		p.params++
		lits = append(lits, cur.String())
		cur.Reset()
		rest = rest[closeAt+1:]
		if rest != "" && rest[0] != '/' {
			return p, fmt.Errorf("pattern %q: a parameter must fill its segment", pattern)
		}
		if !hasExpr && p.greedy {
			return p, fmt.Errorf("pattern %q mixes one-segment and greedy parameters", pattern)
		}
	}
	lits = append(lits, cur.String())
	p.literal = p.params == 0
	if p.literal {
		return p, nil
	}
	if p.greedy {
		// A one-segment parameter before a greedy one is also a mix.
		if p.nGreedy != p.params {
			return p, fmt.Errorf("pattern %q mixes one-segment and greedy parameters", pattern)
		}
		if p.params > 2 {
			return p, fmt.Errorf("pattern %q has more than two greedy parameters", pattern)
		}
		p.lits = lits
		return p, nil
	}
	for i, s := range strings.Split(pattern[1:], "/") {
		if s == "" {
			return p, fmt.Errorf("pattern %q has an empty segment", pattern)
		}
		isParam := strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}")
		if !isParam && strings.ContainsAny(s, "{}") {
			return p, fmt.Errorf("pattern %q: segment %d mixes literal text and a parameter", pattern, i)
		}
		p.segs = append(p.segs, segment{lit: s, param: isParam})
	}
	return p, nil
}

// compile builds the matcher. It refuses a malformed pattern, an unknown
// method, a duplicate (method, pattern), and a template whose literal head
// does not name a family.
func compile(entries []Entry) (*matcher, error) {
	m := &matcher{}
	for i := range m.byMethod {
		m.byMethod[i] = methodSet{exact: map[string]ID{}, families: map[string]*family{}}
	}
	seen := make(map[string]struct{}, len(entries))
	if len(entries) > 1<<15 {
		return nil, fmt.Errorf("table has %d rows, more than an ID can address", len(entries))
	}
	for i := range entries {
		e := &entries[i]
		mi := methodIndex(e.Method)
		if mi < 0 {
			return nil, fmt.Errorf("row %d: unknown method %q", i, e.Method)
		}
		key := e.Method + " " + e.Pattern
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("row %d: duplicate route %s", i, key)
		}
		seen[key] = struct{}{}
		if e.Hook >= hookEnd {
			return nil, fmt.Errorf("row %d (%s): unknown hook %d", i, key, e.Hook)
		}
		p, err := parsePattern(e.Pattern)
		if err != nil {
			return nil, fmt.Errorf("row %d: %w", i, err)
		}
		id := ID(i)
		set := &m.byMethod[mi]
		if p.literal {
			set.exact[e.Pattern] = id
			// Normalization drops a trailing slash, so a row registered with one
			// (moby's /debug/pprof/) is reached by the form without it too.
			if trimmed := strings.TrimSuffix(e.Pattern, "/"); trimmed != "" && trimmed != e.Pattern {
				if _, taken := set.exact[trimmed]; !taken {
					set.exact[trimmed] = id
				}
			}
			continue
		}
		head := p.lits0(e.Pattern)
		fk := familyKey(head)
		if fk == "" || strings.ContainsAny(fk, "{}") || fk == head {
			return nil, fmt.Errorf("row %d (%s): the literal head does not name a route family", i, key)
		}
		fam := set.families[fk]
		if fam == nil {
			fam = &family{}
			set.families[fk] = fam
		}
		if p.greedy {
			fam.greedy = append(fam.greedy, greedyTemplate{id: id, order: int16(i), lits: p.lits})
		} else {
			fam.fixed = append(fam.fixed, fixedTemplate{id: id, segs: p.segs})
		}
	}
	for _, set := range m.byMethod {
		for _, fam := range set.families {
			sortGreedy(fam.greedy)
		}
	}
	return m, nil
}

// lits0 is the literal text before the first parameter.
func (p parsed) lits0(pattern string) string {
	if i := strings.IndexByte(pattern, '{'); i >= 0 {
		return pattern[:i]
	}
	return pattern
}

// sortGreedy orders templates by Order (insertion sort: the lists are short
// and arrive almost sorted).
func sortGreedy(ts []greedyTemplate) {
	for i := 1; i < len(ts); i++ {
		for j := i; j > 0 && ts[j].order < ts[j-1].order; j-- {
			ts[j], ts[j-1] = ts[j-1], ts[j]
		}
	}
}
