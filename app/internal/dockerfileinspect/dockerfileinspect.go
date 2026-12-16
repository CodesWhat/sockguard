// Package dockerfileinspect holds the Dockerfile-content heuristics classic
// POST /build inspection (internal/filter/build.go) and BuildKit gRPC
// mediation's Dockerfile hold-and-inspect (internal/buildkitproxy, issue
// #185 phase 5) both need: detecting a BuildKit syntax frontend override,
// and detecting a RUN (or ONBUILD RUN) instruction.
//
// This logic used to live as unexported functions in internal/filter/build.go
// alone. Phase 5's synthesis requires BuildKit's Dockerfile hold-and-inspect
// path to "run the same RUN-instruction / policy inspection the classic
// /build path applies... reuse that logic — do not duplicate the parser" —
// but internal/buildkitproxy is a dependency-light leaf package that must
// never import internal/filter (see buildkitproxy/registry.go's package doc
// and solve.go's registryHostFromImageRef comment for the same constraint
// applied to other internal/filter-owned logic). Extracting the parser into
// this standalone, stdlib-only leaf package lets both sides depend on ONE
// implementation without either importing the other: internal/filter's
// build.go now delegates its three unexported wrapper functions here instead
// of implementing the logic itself, and internal/buildkitproxy imports this
// package directly.
package dockerfileinspect

import (
	"bufio"
	"bytes"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

var syntaxDirectivePattern = regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9]*)\s*=\s*(.+?)\s*$`)

// SyntaxFrontend returns the frontend selected by BuildKit v0.32.0's
// DetectSyntax, or "" when no nonempty frontend is selected. It recognizes
// leading # and // directive blocks and complete JSON objects, after removing
// one initial UTF-8 BOM and shebang. Blank lines, ordinary comments,
// instructions, malformed or unknown directives, and duplicate keys end a
// directive block. A selected frontend can interpret arbitrary input, so
// callers restricting RUN must reject it before inspecting instructions. The
// JSON form's key is matched in any letter case.
func SyntaxFrontend(raw []byte) string {
	frontend, _, _ := detectSyntax(raw)
	return frontend
}

// SyntaxValue is SyntaxFrontend plus what BuildKit hands the frontend as its
// command line: the whole directive value, which can carry more after the
// first space than the reference. viaJSON is set when the selection came from
// the JSON form, which BuildKit versions read with different key matching.
func SyntaxValue(raw []byte) (frontend, value string, viaJSON bool) {
	return detectSyntax(raw)
}

func detectSyntax(raw []byte) (frontend, value string, viaJSON bool) {
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	if bytes.HasPrefix(raw, []byte("#!")) {
		_, raw, _ = bytes.Cut(raw, []byte("\n"))
	}
	for _, prefix := range []string{"#", "//"} {
		if value := syntaxDirective(raw, prefix); value != "" {
			frontend, _, _ := strings.Cut(value, " ")
			return frontend, value, false
		}
	}
	// Decode values lazily: BuildKit v0.11 to v0.13 (Docker 24 to 26) decode
	// the object into a struct with a `json:"syntax"` tag, so a sibling key
	// whose value doesn't fit a Go type (1e999) is skipped there and must not
	// fail the whole document here. That struct tag also matches the key in
	// any letter case. Go through the keys in sorted order so a document with
	// several spellings answers the same way every time.
	//
	// The struct decode itself runs first, because it applies keys in document
	// order and leaves the field alone on null, so a string followed by the
	// same key as null still selects the frontend there.
	var tagged struct {
		Syntax string `json:"syntax"`
	}
	if err := json.Unmarshal(raw, &tagged); err == nil && tagged.Syntax != "" {
		return tagged.Syntax, tagged.Syntax, true
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(raw, &document); err == nil {
		for _, key := range slices.Sorted(maps.Keys(document)) {
			if !strings.EqualFold(key, "syntax") {
				continue
			}
			var frontend string
			if err := json.Unmarshal(document[key], &frontend); err == nil && frontend != "" {
				return frontend, frontend, true
			}
		}
	}
	return "", "", false
}

// syntaxDirective returns the whole value of the first syntax directive in
// the leading directive block, or "".
func syntaxDirective(raw []byte, prefix string) string {
	// Keep the scanner and expression boundaries aligned with BuildKit's
	// frontend/dockerfile/parser/directives.go at v0.32.0.
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	seen := make(map[string]bool, 3)
	for scanner.Scan() {
		line, ok := bytes.CutPrefix(scanner.Bytes(), []byte(prefix))
		if !ok {
			return ""
		}
		match := syntaxDirectivePattern.FindSubmatch(bytes.TrimLeftFunc(line, unicode.IsSpace))
		if len(match) == 0 {
			return ""
		}
		key := strings.ToLower(string(match[1]))
		switch key {
		case "syntax", "escape", "check":
		default:
			return ""
		}
		if seen[key] {
			return ""
		}
		seen[key] = true
		if key == "syntax" {
			return string(match[2])
		}
	}
	return ""
}

// ContainsRunInstruction reports whether raw (a Dockerfile's raw bytes)
// contains a RUN or ONBUILD RUN instruction. It assembles logical lines the
// way BuildKit's Dockerfile parser does before classifying each one, because
// a line the two assemble differently is a RUN BuildKit runs and this scan
// never sees:
//
//   - One leading UTF-8 BOM is dropped.
//   - A line that is blank, or whose first non-space character is #, is
//     dropped wherever it falls, including inside a continuation.
//   - The escape character continues a line when it is the last character
//     before optional trailing spaces and tabs and is not itself escaped.
//     The escape and what follows it are removed and the next kept line is
//     appended with no separator, so a keyword split across the escape
//     (R, escape, newline, UN) reads back as RUN.
//   - The first line of an instruction has its leading whitespace removed. A
//     continuation line keeps its own, so RUN, escape, newline, " id" is
//     "RUN id".
//
// A heredoc on ADD or COPY is followed as long as its terminator is made of
// word characters: such a terminator can't be blank, read as a comment or end
// in the escape, so the line after it starts a fresh instruction here just as
// it does for the builder, and a builder with no heredoc support reads the
// body as instructions, which this scan does too. Any other spelling of a
// heredoc word (an escape or a quote inside it, a terminator with other
// characters) can make the builder and this scan disagree about where the
// body ends, so such a file is reported as containing a RUN.
//
// Builders disagree on three more things, and the scan runs once per reading
// and reports a RUN if any of them finds one:
//
//   - which escape character is in force (see escapeChars);
//   - whether a line ending in several carriage returns loses all of them
//     (BuildKit) or one (the parser Podman's builder descends from), which
//     decides whether an escape before them continues the line;
//   - whether a doubled escape at the end of a line is an escaped escape
//     (BuildKit) or a continuation (Podman's builder).
func ContainsRunInstruction(raw []byte) bool {
	return scanLogicalLines(raw, func(logical string) bool {
		return isRunInstruction(logical) || hasUnreadableHeredoc(logical)
	}, false)
}

// scanLogicalLines assembles raw into logical instruction lines under every
// reading ContainsRunInstruction documents and reports whether match returns
// true for any line under any of them.
//
// With skipHeredocs, the body lines of a readable heredoc are passed over
// instead of being read as instructions. ContainsRunInstruction leaves it off,
// because a RUN in a body is one a builder without heredoc support runs.
func scanLogicalLines(raw []byte, match func(logical string) bool, skipHeredocs bool) bool {
	return scanReadings(raw, func() func(string) bool { return match }, skipHeredocs)
}

// scanReadings is scanLogicalLines for a scan that carries state from one
// line to the next. newMatch is called once per reading, so each reading
// starts from a clean slate instead of inheriting what another reading left.
func scanReadings(raw []byte, newMatch func() func(string) bool, skipHeredocs bool) bool {
	raw = bytes.TrimPrefix(raw, utf8BOM)
	lines := strings.Split(string(raw), "\n")

	carriageReadings := []bool{false}
	if slices.ContainsFunc(lines, func(line string) bool { return strings.HasSuffix(line, "\r\r") }) {
		carriageReadings = append(carriageReadings, true)
	}

	for _, escape := range escapeChars(lines) {
		doubledReadings := []bool{false}
		if slices.ContainsFunc(lines, func(line string) bool {
			return strings.HasSuffix(strings.TrimRight(line, " \t\r"), escape+escape)
		}) {
			doubledReadings = append(doubledReadings, true)
		}
		for _, singleCR := range carriageReadings {
			for _, doubledContinues := range doubledReadings {
				if scanWithEscape(lines, escape, singleCR, doubledContinues, skipHeredocs, newMatch()) {
					return true
				}
			}
		}
	}
	return false
}

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

func scanWithEscape(lines []string, escape string, singleCR, doubledContinues, skipHeredocs bool, match func(string) bool) bool {
	var logical strings.Builder
	continued := false

	trimCR := func(line string) string {
		if singleCR {
			return strings.TrimSuffix(line, "\r")
		}
		return strings.TrimRight(line, "\r")
	}

	var terminators *terminatorIndex
	if skipHeredocs {
		terminators = &terminatorIndex{lines: lines, trimCR: trimCR}
	}

	for i := 0; i < len(lines); i++ {
		line := trimCR(lines[i])
		leading := strings.TrimLeftFunc(line, unicode.IsSpace)
		if leading == "" || strings.HasPrefix(leading, "#") {
			continue
		}
		if !continued {
			line = leading
		}

		fragment, more := trimContinuation(line, escape, doubledContinues)
		logical.WriteString(fragment)
		if more {
			continued = true
			continue
		}

		if match(logical.String()) {
			return true
		}
		if skipHeredocs {
			if end, ok := heredocBodyEnd(terminators, i+1, logical.String(), escape); ok {
				i = end
			}
		}
		logical.Reset()
		continued = false
	}

	// A continuation left open at EOF is still whatever instruction it began.
	return match(logical.String())
}

// trimContinuation removes a trailing line continuation from line and reports
// whether there was one. Two escape characters in a row are an escaped
// escape, not a continuation, unless doubledContinues selects the reading of
// a parser that has no such exception.
func trimContinuation(line, escape string, doubledContinues bool) (string, bool) {
	body, ok := strings.CutSuffix(strings.TrimRight(line, " \t"), escape)
	if !ok || (!doubledContinues && strings.HasSuffix(body, escape)) {
		return line, false
	}
	return body, true
}

func isRunInstruction(logical string) bool {
	instruction := Instruction(logical)
	return instruction == "RUN" || instruction == "ONBUILD RUN"
}

// plainHeredocWord matches a heredoc word whose terminator is made of word
// characters, bare or wrapped whole in one pair of quotes.
var plainHeredocWord = regexp.MustCompile(`^[0-9]*<<-?(?:[A-Za-z0-9_.]+|'[A-Za-z0-9_.]+'|"[A-Za-z0-9_.]+")$`)

// hasUnreadableHeredoc reports whether logical is an ADD or COPY instruction
// carrying a word that might be a heredoc this scan can't follow. The builder
// lexes the line into words by shell rules and unquotes the terminator name,
// so any argument holding a `<` that isn't exactly a plain heredoc word is
// treated as one.
//
// An ONBUILD line is checked whatever follows the keyword: the builders find
// the sub-instruction only after skipping flags, and they lower-case the
// keyword where Instruction upper-cases it, so the second field doesn't
// reliably name it.
func hasUnreadableHeredoc(logical string) bool {
	if !strings.Contains(logical, "<") {
		return false
	}
	fields := strings.Fields(logical)
	if len(fields) == 0 {
		return false
	}
	switch keyword := fields[0]; {
	case strings.ToUpper(keyword) == "ONBUILD", strings.ToLower(keyword) == "onbuild":
	case strings.ToUpper(keyword) == "ADD", strings.ToLower(keyword) == "add":
	case strings.ToUpper(keyword) == "COPY", strings.ToLower(keyword) == "copy":
	default:
		return false
	}
	for _, field := range fields {
		if strings.Contains(field, "<") && !plainHeredocWord.MatchString(field) {
			return true
		}
	}
	return false
}

// heredocWord splits a plain heredoc word (see plainHeredocWord) into its
// terminator and whether it is the tab-stripping `<<-` form.
func heredocWord(word string) (name string, chomp bool) {
	word = strings.TrimLeft(word, "0123456789")
	word = strings.TrimPrefix(word, "<<")
	word, chomp = strings.CutPrefix(word, "-")
	if len(word) >= 2 && (word[0] == '\'' || word[0] == '"') {
		word = word[1 : len(word)-1]
	}
	return word, chomp
}

// terminatorIndex maps each line that could be a heredoc terminator to the
// ascending indices it appears at, so a terminator lookup is a binary search
// instead of a walk to the end of the file. One is built per reading, lazily,
// because an unterminated opener otherwise rescans every line after it and a
// file of such openers costs quadratic time.
//
// Two keys are kept per line: the line as the reading trims it (a plain
// heredoc compares that to its name) and the same with leading tabs removed
// (`<<-`). Only lines made of the characters a plain heredoc word allows are
// indexed, since nothing else can equal a terminator name.
type terminatorIndex struct {
	lines    []string
	trimCR   func(string) string
	built    bool
	exact    map[string][]int
	stripped map[string][]int
}

func (x *terminatorIndex) build() {
	x.built = true
	x.exact = make(map[string][]int)
	x.stripped = make(map[string][]int)
	for i, raw := range x.lines {
		line := x.trimCR(raw)
		if isPlainHeredocName(line) {
			x.exact[line] = append(x.exact[line], i)
		}
		if tabless := strings.TrimLeft(line, "\t"); isPlainHeredocName(tabless) {
			x.stripped[tabless] = append(x.stripped[tabless], i)
		}
	}
}

// next returns the first index at or after from whose line is name, compared
// as `<<-` does when chomp is set.
func (x *terminatorIndex) next(name string, chomp bool, from int) (int, bool) {
	if !x.built {
		x.build()
	}
	positions := x.exact[name]
	if chomp {
		positions = x.stripped[name]
	}
	at, _ := slices.BinarySearch(positions, from)
	if at == len(positions) {
		return 0, false
	}
	return positions[at], true
}

// isPlainHeredocName reports whether s is non-empty and made only of the
// characters plainHeredocWord allows in a terminator name.
func isPlainHeredocName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

// heredocBodyEnd returns the index of the last body line of the heredocs the
// RUN, COPY or ADD instruction logical opens, reading from index start of the
// lines terminators was built over. A body runs to the first line equal to its
// terminator (with leading tabs removed for `<<-`), in the order the heredocs
// were opened, and its lines aren't instructions. It reports false when
// logical opens no heredoc, when any word looks like a heredoc this scan can't
// follow, or when a terminator is missing, so every one of those is read line
// by line as before. JSON-form arguments (a `[` after the flags) open no
// heredoc in the builder and are read line by line too.
// ONBUILD is left out: the builder's heredoc handling of it isn't followed.
//
// The line is split on whitespace, not by shell rules, so a heredoc word inside
// a quoted argument (RUN echo 'x <<EOF y') looks like an opener here and opens
// nothing in the builder. The skip applies only when the rest of the line, once
// the plain heredoc words are set aside, holds no quote, backslash, backtick, $ or
// escape character ($ because the builder expands variables before it
// splits words); otherwise it reports false and the lines are read one by
// one. Quotes that wrap the heredoc word itself (<<'EOF') belong to the word.
func heredocBodyEnd(terminators *terminatorIndex, start int, logical, escape string) (int, bool) {
	fields := strings.Fields(logical)
	if len(fields) == 0 {
		return 0, false
	}
	switch strings.ToUpper(fields[0]) {
	case "RUN", "COPY", "ADD":
	default:
		return 0, false
	}
	args := fields[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "--") {
		args = args[1:]
	}
	if len(args) > 0 && strings.HasPrefix(args[0], "[") {
		return 0, false
	}
	type terminator struct {
		name  string
		chomp bool
	}
	var wanted []terminator
	for _, field := range fields {
		if strings.Contains(field, "<<") && plainHeredocWord.MatchString(field) {
			name, chomp := heredocWord(field)
			wanted = append(wanted, terminator{name, chomp})
			continue
		}
		if strings.Contains(field, "<<") || strings.ContainsAny(field, "'\"\\`$") || strings.Contains(field, escape) {
			return 0, false
		}
	}
	if len(wanted) == 0 {
		return 0, false
	}
	cursor := start
	for _, t := range wanted {
		at, found := terminators.next(t.name, t.chomp, cursor)
		if !found {
			return 0, false
		}
		cursor = at + 1
	}
	return cursor - 1, true
}

// escapeChars returns every line-continuation character a supported builder
// could have in force for lines: the backslash Docker uses by default, or a
// backtick when a leading `# escape=` parser directive selects it. The
// directive counts only in the top-of-file directive block, which ends at the
// first line that isn't a directive the parser knows, and builders differ on
// which directives those are:
//
//   - the parser Podman's builder descends from knows only `escape`;
//   - BuildKit also knows `syntax`;
//   - newer BuildKit also knows `check`.
//
// An escape directive that follows a `syntax` or `check` line is therefore in
// force on some builders only. Every distinct reading is returned.
func escapeChars(lines []string) []string {
	readings := []string{
		escapeChar(lines),
		escapeChar(lines, "syntax"),
		escapeChar(lines, "syntax", "check"),
	}
	// escapeChar accepts looser spellings of the directive than any one
	// parser does (Unicode whitespace around `#`, the key and `=`). A parser
	// that rejects the spelling keeps the backslash, so backslash stays a
	// reading unless the first line is the form every parser accepts.
	if len(lines) == 0 || !strictBacktickEscapeDirective.MatchString(lines[0]) {
		readings = append(readings, `\`)
	}
	slices.Sort(readings)
	return slices.Compact(readings)
}

// strictBacktickEscapeDirective matches a first line that selects the
// backtick escape on every parser: only spaces and tabs as padding, the key
// in ASCII letters.
var strictBacktickEscapeDirective = regexp.MustCompile("^[ \\t]*#[ \\t]*[eE][sS][cC][aA][pP][eE][ \\t]*=[ \\t]*`")

// escapeChar reads the escape directive from the leading directive block,
// treating the named directives as ones the parser knows and skips over. The
// value's first character decides: the older parser reads exactly one
// character and ignores the rest of the line, and BuildKit rejects a value
// with anything after it, so no builder reads "`x" as a backslash.
func escapeChar(lines []string, known ...string) string {
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "#") {
			return `\`
		}
		key, value, ok := strings.Cut(strings.TrimSpace(strings.TrimPrefix(trimmed, "#")), "=")
		if !ok {
			return `\`
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "escape" {
			if strings.HasPrefix(strings.TrimSpace(value), "`") {
				return "`"
			}
			return `\`
		}
		if !slices.Contains(known, key) {
			return `\`
		}
	}
	return `\`
}

// Instruction returns the uppercased Dockerfile instruction keyword line
// begins with ("RUN", "FROM", "ONBUILD RUN", ...), or "" for a blank/comment
// line.
func Instruction(line string) string {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return ""
	}

	fields := strings.Fields(trimmed)
	first := strings.ToUpper(fields[0])
	if first != "ONBUILD" || len(fields) < 2 {
		return first
	}
	return first + " " + strings.ToUpper(fields[1])
}

// AddRefusalKind says why AddSourceRefusal refused a Dockerfile.
type AddRefusalKind int

const (
	// AddRefusalNone means every ADD source was shown to be local.
	AddRefusalNone AddRefusalKind = iota
	// AddRefusalRemote means an ADD source is one the builder fetches itself.
	AddRefusalRemote
	// AddRefusalNotLocal means an ADD source isn't provably remote but can't be
	// shown to be a plain local path either.
	AddRefusalNotLocal
	// AddRefusalUnreadable means a heredoc this scan can't follow makes the
	// ADD instructions after it unreliable to read.
	AddRefusalUnreadable
)

// AddRefusal is the verdict AddSourceRefusal reaches. Source is the offending
// ADD source for the Remote and NotLocal kinds.
type AddRefusal struct {
	Kind   AddRefusalKind
	Source string
}

// Message is the denial reason for a refusal, or "" for AddRefusalNone. The
// source is client data, so it is cut short and stripped of anything that
// isn't printable before it goes into a reason.
func (r AddRefusal) Message() string {
	source := echoAddSource(r.Source)
	switch r.Kind {
	case AddRefusalRemote:
		return "build denied: ADD " + source + " fetches from the network, which require_internal_networks doesn't allow"
	case AddRefusalNotLocal:
		return "build denied: ADD source " + source + " can't be shown to be local while require_internal_networks is set"
	case AddRefusalUnreadable:
		return "build denied: the Dockerfile has a heredoc sockguard can't read, so its ADD sources can't be checked while require_internal_networks is set"
	}
	return ""
}

// RemoteContextMessage is Message for a refusal made because the profile
// doesn't allow remote build contexts (allow_remote_context off), where ADD
// <url> is the daemon fetching from a host the caller named.
func (r AddRefusal) RemoteContextMessage() string {
	source := echoAddSource(r.Source)
	switch r.Kind {
	case AddRefusalRemote:
		return "build denied: ADD " + source + " fetches from the network, which allow_remote_context doesn't allow"
	case AddRefusalNotLocal:
		return "build denied: ADD source " + source + " can't be shown to be local while allow_remote_context is off"
	case AddRefusalUnreadable:
		return "build denied: the Dockerfile has a heredoc sockguard can't read, so its ADD sources can't be checked while allow_remote_context is off"
	}
	return ""
}

const addSourceEchoLimit = 64

func echoAddSource(source string) string {
	var b strings.Builder
	for n, r := range source {
		if n >= addSourceEchoLimit {
			b.WriteString("...")
			break
		}
		if !unicode.IsPrint(r) {
			r = '?'
		}
		b.WriteRune(r)
	}
	return b.String()
}

var (
	// remoteSchemePattern matches any scheme:// prefix. BuildKit only treats
	// http, https, git and ssh as remote sources, but a scheme it doesn't know
	// is no reason to let the source through.
	remoteSchemePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)
	// scpGitPattern is BuildKit's sshutil.IsImplicitSSHTransport: user@host:path.
	scpGitPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]+@[a-zA-Z0-9.-]+:`)
	// scpGitPrefixPattern is a prefix a variable could complete into scpGitPattern.
	scpGitPrefixPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]+@[a-zA-Z0-9.-]*$`)
	// schemePrefixPattern is a prefix a variable could complete into a scheme.
	schemePrefixPattern = regexp.MustCompile(`^[A-Za-z0-9+.-]*$`)
	// plainLocalSourcePattern is the only spelling of an ADD source treated as
	// a local path: word characters and the usual path and glob characters.
	// Quotes, backslashes, $, :, @, # and whitespace are all left out, because
	// each is something the builder's word processing can turn into a different
	// source (h"ttps"://..., https://x/$F, a:b@c) than the one read here.
	plainLocalSourcePattern = regexp.MustCompile(`^[A-Za-z0-9._/*?\[\]{}+=,~-]+$`)
	// jsonLocalSourcePattern is plainLocalSourcePattern plus the space, for a
	// source taken from a JSON-array ADD, where the elements are not split on
	// whitespace.
	jsonLocalSourcePattern = regexp.MustCompile(`^[A-Za-z0-9._/*?\[\]{}+=,~ -]+$`)
)

// AddSourceRefusal reports whether raw has an ADD source (including inside
// ONBUILD) that require_internal_networks has to refuse, and which one. It is
// default-deny: the builder fetches an http or https URL, a git reference and
// any other scheme:// source by itself, and processes every source's quotes
// and variables before it uses it, so a source counts as local only when it
// is a plain path (plainLocalSourcePattern) that isn't spelled like a git
// reference. A heredoc source (ADD <<EOF) is inline content and is local.
// COPY can't fetch, so it is never refused.
//
// The body of a readable heredoc (<<EOF, <<-EOF, <<"EOF", <<'EOF') opened by
// RUN, COPY or ADD is content, not instructions, so an ADD inside one isn't
// read. A heredoc with no terminator is not skipped, so what follows it is
// still read as instructions.
//
// A logical line holding a heredoc this scan can't follow (hasUnreadableHeredoc)
// is refused outright: the builder and this scan may disagree about where its
// body ends, and then an ADD after it is read as part of something else.
func AddSourceRefusal(raw []byte) AddRefusal {
	var found AddRefusal
	scanLogicalLines(raw, func(logical string) bool {
		if hasUnreadableHeredoc(logical) {
			found = AddRefusal{Kind: AddRefusalUnreadable}
			return true
		}
		if refusal := addRefusalIn(logical); refusal.Kind != AddRefusalNone {
			found = refusal
			return true
		}
		return false
	}, true)
	return found
}

// nextWord splits the first whitespace-delimited word off s.
func nextWord(s string) (word, rest string) {
	s = strings.TrimLeftFunc(s, unicode.IsSpace)
	end := strings.IndexFunc(s, unicode.IsSpace)
	if end < 0 {
		return s, ""
	}
	return s[:end], strings.TrimLeftFunc(s[end:], unicode.IsSpace)
}

func addRefusalIn(logical string) AddRefusal {
	keyword, rest := nextWord(logical)
	if strings.EqualFold(keyword, "ONBUILD") {
		for {
			keyword, rest = nextWord(rest)
			if !strings.HasPrefix(keyword, "--") {
				break
			}
		}
	}
	if !strings.EqualFold(keyword, "ADD") {
		return AddRefusal{}
	}
	for strings.HasPrefix(rest, "--") {
		_, rest = nextWord(rest)
	}

	var args []string
	jsonForm := false
	if strings.HasPrefix(rest, "[") {
		// JSON form. The builder reads anything that isn't a JSON array of
		// strings as the shell form, so a failed decode falls back to the
		// shell split, where a leftover quote or colon fails the local-path
		// check below and `[ab].txt` stays a plain glob.
		if err := json.Unmarshal([]byte(rest), &args); err != nil {
			args = strings.Fields(rest)
		} else {
			jsonForm = true
		}
	} else {
		args = strings.Fields(rest)
	}
	sources := args
	if len(args) > 1 {
		sources = args[:len(args)-1]
	}
	for _, source := range sources {
		if plainHeredocWord.MatchString(source) {
			continue
		}
		if isRemoteAddSource(source) {
			return AddRefusal{Kind: AddRefusalRemote, Source: source}
		}
		// A decoded JSON element is one source whatever whitespace it holds,
		// so a space is part of the file name there, not a word break.
		if jsonForm && jsonLocalSourcePattern.MatchString(source) {
			continue
		}
		if !plainLocalSourcePattern.MatchString(source) {
			return AddRefusal{Kind: AddRefusalNotLocal, Source: source}
		}
	}
	return AddRefusal{}
}

// isRemoteAddSource reports whether source is spelled like something the
// builder fetches. The explicit URL and git spellings are checked first, so a
// variable later in the source can't hide them, and a source a variable could
// complete into one is counted too.
func isRemoteAddSource(source string) bool {
	if remoteSchemePattern.MatchString(source) || scpGitPattern.MatchString(source) || strings.HasPrefix(source, "github.com/") {
		return true
	}
	if before, _, found := strings.Cut(source, "$"); found {
		return before == "" || schemePrefixPattern.MatchString(before) || scpGitPrefixPattern.MatchString(before)
	}
	path, _, _ := strings.Cut(source, "#")
	return strings.HasSuffix(path, ".git") || strings.Contains(source, ".git#")
}
