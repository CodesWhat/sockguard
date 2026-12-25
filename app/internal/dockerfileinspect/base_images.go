package dockerfileinspect

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// maxExpansionDepth bounds how deep a ${VAR:-${OTHER:-...}} default nests.
const maxExpansionDepth = 8

// maxExpandedLen caps every expanded value. An image reference can't be longer,
// and an ARG value only matters as far as it feeds a reference. Without it a
// chain of ARG lines that each repeat the one before doubles in size per line.
const maxExpandedLen = 4096

const expansionTooLong = "build arguments expand too long"

// maxArgBytes and maxArgs bound what the global ARG lines of one reading can
// hold in total. The cap on a single value isn't enough: every ARG that reads
// another stores its own copy, so a long file of them adds up. 256 KiB is far
// more than any real set of build arguments, and so is 1024 declarations.
const (
	maxArgBytes = 256 << 10
	maxArgs     = 1024

	argsTooLarge = "build arguments are too large"
	argsTooMany  = "the Dockerfile declares too many build arguments"
)

// builderSetArgs are the build arguments BuildKit fills in itself (its
// defaultArgs: the build and target platform and the target stage name). A FROM
// may use them without declaring them, and their value isn't in the request, so
// a reference built from one can't be resolved here.
var builderSetArgs = map[string]struct{}{
	"BUILDPLATFORM": {}, "BUILDOS": {}, "BUILDOSVERSION": {}, "BUILDARCH": {}, "BUILDVARIANT": {},
	"TARGETPLATFORM": {}, "TARGETOS": {}, "TARGETOSVERSION": {}, "TARGETARCH": {}, "TARGETVARIANT": {},
	"TARGETSTAGE": {},
}

const builderSetReason = "the builder sets it from the build platform or target, so its value isn't known here"

// builderSet reports whether name is one BuildKit sets. A name BuildKit sets
// today is listed; an undeclared BUILD* or TARGET* name is treated the same, in
// case a later BuildKit adds one. A declared one is an ordinary ARG.
func builderSet(name string, declared bool) bool {
	if _, ok := builderSetArgs[name]; ok {
		return true
	}
	return !declared && (strings.HasPrefix(name, "BUILD") || strings.HasPrefix(name, "TARGET"))
}

var (
	argNamePattern   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	stageNamePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*$`)
	digitsPattern    = regexp.MustCompile(`^[0-9]+$`)
)

// BaseImageRefs returns every image a build of raw would pull, and a refusal
// when it can't say which. The references come from FROM, from COPY --from=
// and from the from= key of a RUN --mount flag. A reference that names an
// earlier stage (by name or by index) and `scratch` are not images and are
// left out. BuildKit looks a stage name up in lower case, so with podman false
// `AS Alpine` followed by `FROM alpine` is the stage. Podman's builder
// (buildah) compares names exactly, so with podman true it is an image and
// comes back as one. The result is de-duplicated, in first-seen order.
//
// Variables are resolved the way a FROM sees them: only ARG instructions
// before the first FROM count, an ARG takes the build argument of the same
// name from buildArgs before its own default, and a build argument that no
// ARG declares is ignored. A reference that can't be fully resolved is a
// refusal, not a guess: a variable with no value, one the builder sets from
// the build platform or target, an expansion form other than $VAR, ${VAR}, ${VAR:-w},
// ${VAR-w}, ${VAR:+w} and ${VAR+w}, any variable in a COPY --from or
// --mount from= (those see stage scope, which isn't tracked here), and a value
// that grows past maxExpandedLen, and ARG lines that together pass maxArgs
// declarations or maxArgBytes of stored values. A build argument the Dockerfile
// declares counts toward maxArgBytes at the length the request gave it.
//
// A syntax frontend is itself an image the build pulls, and it parses the
// Dockerfile in place of this scan, so it is refused unless it is the official
// docker/dockerfile frontend at a stable tag or by digest (see
// officialFrontendReason). That one is returned with the images, for the
// caller to hold to its allowlist. The BUILDKIT_SYNTAX build argument wins over
// a directive, as it does in BuildKit, and then the directive is never read.
// A directive in JSON form is refused, since BuildKit versions match its key
// differently. A heredoc on COPY or ADD that this scan can't follow,
// because the instructions after it may be read differently by the builder.
// The flags in front of a FROM, COPY, ADD or RUN are refused when a word holds
// a quote, an escape character or a byte outside ASCII: the builder unquotes
// and unescapes a flag name and splits on bytes this scan doesn't, so it could
// read a flag this scan never sees.
//
// An ONBUILD instruction is read as if it ran. A later stage that starts FROM
// a stage with ONBUILD COPY --from= runs that trigger in the same build, and
// which stage does isn't tracked here. What an ONBUILD trigger stored inside
// an image carries is not in the Dockerfile and is not checked: an allowed
// image is trusted with its own triggers.
//
// The refusal is a clause for the caller to put after its own prefix.
func BaseImageRefs(raw []byte, buildArgs map[string]string, podman bool) (refs []string, refusal string) {
	scan, refusal := ScanBaseImages(raw, buildArgs, podman)
	if refusal != "" {
		return nil, refusal
	}
	if scan.Frontend != "" {
		return append([]string{scan.Frontend}, scan.Refs...), ""
	}
	return scan.Refs, ""
}

// BaseImages is what ScanBaseImages found: the official syntax frontend the
// build would pull, or "", and the images named by the Dockerfile itself.
type BaseImages struct {
	Frontend string
	Refs     []string
}

// ScanBaseImages is BaseImageRefs with the syntax frontend kept apart from the
// images. A BUILDKIT_SYNTAX entry in buildArgs selects the frontend; like any
// build argument it is also what a matching global ARG reads.
func ScanBaseImages(raw []byte, buildArgs map[string]string, podman bool) (result BaseImages, refusal string) {
	frontend, refusal := syntaxFrontendRef(raw, buildArgs)
	if refusal != "" {
		return BaseImages{}, refusal
	}
	result.Frontend = frontend
	refs := []string(nil)
	seen := make(map[string]struct{})
	scanReadings(raw, func() func(string) bool {
		scan := &baseImageScan{
			buildArgs: buildArgs,
			podman:    podman,
			args:      make(map[string]argState),
			stages:    make(map[string]struct{}),
		}
		return func(logical string) bool {
			found, reason := scan.line(logical)
			if reason != "" {
				refusal = reason
				return true
			}
			for _, ref := range found {
				if _, dup := seen[ref]; !dup {
					seen[ref] = struct{}{}
					refs = append(refs, ref)
				}
			}
			return false
		}
	}, true)
	if refusal != "" {
		return BaseImages{}, refusal
	}
	result.Refs = refs
	return result, ""
}

// syntaxFrontendRef returns the official frontend the build selects, "" when
// it selects none, or why it can't be accepted. BuildKit asks for the
// BUILDKIT_SYNTAX build argument first and reads the Dockerfile's directive
// only when there is none (frontend/dockerfile/builder/build.go).
func syntaxFrontendRef(raw []byte, buildArgs map[string]string) (string, string) {
	if syntaxLineCount(raw) > 1 {
		return "", multipleSyntaxReason
	}
	if value, ok := buildArgs[syntaxBuildArg]; ok {
		value = strings.TrimSpace(value)
		if reason := officialFrontendReason(value, "the BUILDKIT_SYNTAX build argument"); reason != "" {
			return "", reason
		}
		return value, ""
	}
	_, value, viaJSON := SyntaxValue(raw)
	if value == "" {

		return "", ""
	}
	if viaJSON {
		return "", fmt.Sprintf("the BuildKit syntax frontend %q is set in JSON form, which BuildKit versions read differently", echoAddSource(value))
	}
	if reason := officialFrontendReason(value, "the syntax directive"); reason != "" {
		return "", reason
	}
	return value, ""
}

const multipleSyntaxReason = "the Dockerfile has more than one syntax directive, and older BuildKit may load a different one from the one this check read"

// syntaxBuildArg is the build argument BuildKit reads a frontend from.
const syntaxBuildArg = "BUILDKIT_SYNTAX"

// maxReasonLen caps a stored refusal reason. A reason is built once, from the
// root cause, and never wraps another variable's reason, so a chain of ARG lines
// that each depend on the one before can't grow what the scan holds.
const maxReasonLen = 256

func clipReason(s string) string {
	if len(s) <= maxReasonLen {
		return s
	}
	end := maxReasonLen
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end] + "..."
}

// argState is what a global ARG resolved to. bad is set when the value can't
// be known here. It holds the root cause only, and via names the variable the
// cause started at, so that a variable which depends on a failed one reports
// the same root instead of nesting the reason it was given.
type argState struct {
	value string
	set   bool
	bad   string
	via   string
}

type baseImageScan struct {
	buildArgs map[string]string
	// podman reads stage names exactly, as buildah does. Otherwise they are
	// lower-cased, as BuildKit does.
	podman bool
	args   map[string]argState
	// tainted is set by a global ARG line this scan couldn't read, after which
	// no variable is trusted.
	tainted bool
	// failVia and failRoot are set by expand when it fails on a variable that
	// can't be resolved: the variable the cause started at, and the cause.
	failVia, failRoot string
	// argBytes and argCount total what the global ARG lines have stored so far.
	argBytes, argCount int
	// stages holds the name of each stage seen so far, as stageKey spells it;
	// stageCount counts every FROM, named or not.
	stages     map[string]struct{}
	stageCount int
}

// line reads one logical instruction and returns the image references it
// names, or a refusal.
func (s *baseImageScan) line(logical string) ([]string, string) {
	if hasUnreadableHeredoc(logical) {
		return nil, "the Dockerfile has a heredoc sockguard can't read, so the instructions after it can't be checked"
	}
	keyword, rest := nextWord(logical)
	keyword = strings.ToUpper(keyword)
	if keyword == "ONBUILD" {
		return s.onbuild(rest)
	}
	switch keyword {
	case "ARG":
		if s.stageCount == 0 {
			return nil, s.declareArgs(rest)
		}
		return nil, ""
	case "FROM":
		return s.from(rest)
	case "COPY", "ADD":
		return s.copyFrom(rest)
	case "RUN":
		return s.runMounts(rest)
	}
	return nil, ""
}

// onbuild reads the trigger of an ONBUILD instruction the way its own
// instruction would be read. BuildKit runs the triggers of a stage in each
// stage that starts FROM it, so a COPY --from= or RUN --mount from= in one
// pulls an image in this build. ONBUILD ARG sets no global argument. ONBUILD
// ONBUILD and ONBUILD FROM are errors in BuildKit and refused here, so a
// builder that read them differently has nothing to run.
func (s *baseImageScan) onbuild(rest string) ([]string, string) {
	// The builders find the trigger only after skipping flag words.
	for strings.HasPrefix(rest, "--") {
		_, rest = nextWord(rest)
	}
	keyword, rest := nextWord(rest)
	switch strings.ToUpper(keyword) {
	case "ONBUILD", "FROM":
		return nil, fmt.Sprintf("ONBUILD %s is not a trigger BuildKit accepts", echoAddSource(strings.ToUpper(keyword)))
	case "COPY", "ADD":
		return s.copyFrom(rest)
	case "RUN":
		return s.runMounts(rest)
	}
	return nil, ""
}

// leadingFlags splits the run of --flag words off the front of rest. A flag
// word that holds a quote, an escape character or a byte outside ASCII is a
// refusal. The builder strips quotes and escapes from a flag, so
// `--fr"om"=x` is --from, and quoted whitespace joins words this scan would
// split. It also treats the bytes 0x85 and 0xA0 as spaces wherever they fall,
// including inside a UTF-8 sequence, where this scan sees one word.
func leadingFlags(rest string) (flags []string, tail, refusal string) {
	for strings.HasPrefix(rest, "--") {
		var word string
		word, rest = nextWord(rest)
		if i := strings.IndexFunc(word, func(r rune) bool { return r >= utf8.RuneSelf || strings.ContainsRune("\"'\\`", r) }); i >= 0 {
			return nil, "", fmt.Sprintf("the flag %q has a quote, an escape or a non-ASCII character, so it can't be read the way the builder reads it", echoAddSource(word))
		}
		if key, _, _ := strings.Cut(word, "="); strings.Contains(key, "$") {
			return nil, "", fmt.Sprintf("the flag %q has a variable in its name, which the builder expands", echoAddSource(word))
		}
		flags = append(flags, word)
	}
	return flags, rest, ""
}

func (s *baseImageScan) from(rest string) ([]string, string) {
	flags, tail, refusal := leadingFlags(rest)
	if refusal != "" {
		return nil, refusal
	}
	for _, flag := range flags {
		if !strings.Contains(flag, "=") {
			return nil, fmt.Sprintf("FROM flag %q has no value", echoAddSource(flag))
		}
	}
	words := strings.Fields(tail)
	if len(words) == 0 {
		return nil, "a FROM names no image"
	}
	name := ""
	switch {
	case len(words) == 1:
	case len(words) == 3 && strings.EqualFold(words[1], "AS"):
		name = words[2]
		if !stageNamePattern.MatchString(name) {
			return nil, fmt.Sprintf("the stage name %q is not valid", echoAddSource(name))
		}
	default:
		return nil, fmt.Sprintf("FROM %q is not `FROM [--platform=...] image [AS name]`", echoAddSource(tail))
	}

	ref, reason := s.expand(words[0], 0)
	if reason != "" {
		return nil, fmt.Sprintf("FROM %q can't be resolved: %s", echoAddSource(words[0]), reason)
	}
	if ref == "" {
		return nil, fmt.Sprintf("FROM %q resolves to nothing", echoAddSource(words[0]))
	}
	var refs []string
	if !s.isStageOrScratch(ref) {
		refs = []string{ref}
	}
	s.stageCount++
	if name != "" {
		s.stages[s.stageKey(name)] = struct{}{}
	}
	return refs, ""
}

// stageKey is how a stage name is compared: BuildKit lower-cases it, buildah
// keeps it as written.
func (s *baseImageScan) stageKey(name string) string {
	if s.podman {
		return name
	}
	return strings.ToLower(name)
}

// isStageOrScratch reports whether a FROM reference is the empty image or
// names an earlier stage.
func (s *baseImageScan) isStageOrScratch(ref string) bool {
	if ref == "scratch" {
		return true
	}
	_, ok := s.stages[s.stageKey(ref)]
	return ok
}

func (s *baseImageScan) copyFrom(rest string) ([]string, string) {
	flags, _, refusal := leadingFlags(rest)
	if refusal != "" {
		return nil, refusal
	}
	var refs []string
	for _, flag := range flags {
		key, value, _ := strings.Cut(flag, "=")
		if !strings.EqualFold(key, "--from") {
			// buildah pulls the image of any COPY flag that has --from in it
			// before it refuses the flag.
			if strings.Contains(strings.ToLower(flag), "--from") {
				return nil, fmt.Sprintf("the flag %q has --from inside it", echoAddSource(flag))
			}
			continue
		}
		ref, reason := s.fromValue(value, true)
		if reason != "" {
			return nil, reason
		}
		if ref != "" {
			refs = append(refs, ref)
		}
	}
	return refs, ""
}

func (s *baseImageScan) runMounts(rest string) ([]string, string) {
	flags, _, refusal := leadingFlags(rest)
	if refusal != "" {
		return nil, refusal
	}
	var refs []string
	for _, flag := range flags {
		key, value, _ := strings.Cut(flag, "=")
		if !strings.EqualFold(key, "--mount") {
			continue
		}
		for _, field := range strings.Split(value, ",") {
			k, v, ok := strings.Cut(field, "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(k), "from") {
				continue
			}
			ref, reason := s.fromValue(strings.TrimSpace(v), false)
			if reason != "" {
				return nil, reason
			}
			if ref != "" {
				refs = append(refs, ref)
			}
		}
	}
	return refs, ""
}

// fromValue classifies the value of a COPY --from or --mount from=: it
// returns the image reference, or "" when the value names an earlier stage.
// Digits are a stage index only for COPY --from. BuildKit resolves a RUN
// --mount from= by name alone, so there digits are an image name.
func (s *baseImageScan) fromValue(value string, indexAllowed bool) (string, string) {
	if strings.ContainsAny(value, "$\"'\\`") {
		return "", fmt.Sprintf("--from %q uses a variable or quoting, which can't be resolved in stage scope", echoAddSource(value))
	}
	if value == "" {
		// BuildKit reads an empty from as no from at all: the build context for
		// COPY and for a bind mount, an empty directory for a cache mount.
		return "", ""
	}
	if indexAllowed && digitsPattern.MatchString(value) {
		index, err := strconv.Atoi(value)
		if err != nil || index >= s.stageCount-1 {
			return "", fmt.Sprintf("--from %q is not the index of an earlier stage", echoAddSource(value))
		}
		return "", ""
	}
	if _, ok := s.stages[s.stageKey(value)]; ok {
		return "", ""
	}
	return value, ""
}

// declareArgs records the names an ARG instruction before the first FROM
// declares, with the value each one resolves to. The refusal is non-empty when
// the ARG lines together pass maxArgs or maxArgBytes.
func (s *baseImageScan) declareArgs(rest string) string {
	words, ok := splitArgWords(rest)
	if !ok {
		s.tainted = true
		return ""
	}
	for _, word := range words {
		name, def, hasDefault := strings.Cut(word, "=")
		if !argNamePattern.MatchString(name) {
			s.tainted = true
			return ""
		}
		if s.argCount++; s.argCount > maxArgs {
			return argsTooMany
		}
		if _, builder := builderSetArgs[name]; builder {
			s.args[name] = argState{bad: builderSetReason, via: name}
			continue
		}
		if value, ok := s.buildArgs[name]; ok {
			if s.argBytes += len(value); s.argBytes > maxArgBytes {
				return argsTooLarge
			}
			s.args[name] = argState{value: value, set: true}
			continue
		}
		if !hasDefault {
			if _, declared := s.args[name]; declared {
				s.args[name] = argState{bad: "it is declared again with no default", via: name}
			} else {
				s.args[name] = argState{}
			}
			continue
		}
		s.failVia, s.failRoot = "", ""
		value, reason := s.expand(def, 0)
		if reason != "" {
			if s.failVia != "" {
				s.args[name] = argState{bad: s.failRoot, via: s.failVia}
			} else {
				s.args[name] = argState{bad: clipReason("its default can't be resolved: " + reason), via: name}
			}
			continue
		}
		if s.argBytes += len(value); s.argBytes > maxArgBytes {
			return argsTooLarge
		}
		s.args[name] = argState{value: value, set: true}
	}
	return ""
}

// splitArgWords splits the words of an ARG instruction, removing the quotes
// that wrap a value. It reports false for a backslash or an unbalanced quote,
// which it doesn't try to interpret.
func splitArgWords(s string) ([]string, bool) {
	var words []string
	var current strings.Builder
	inWord := false
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' || c == '`':
			return nil, false
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				current.WriteByte(c)
			}
		case c == '"' || c == '\'':
			quote = c
			inWord = true
		case c == ' ' || c == '\t':
			if inWord {
				words = append(words, current.String())
				current.Reset()
				inWord = false
			}
		default:
			current.WriteByte(c)
			inWord = true
		}
	}
	if quote != 0 {
		return nil, false
	}
	if inWord {
		words = append(words, current.String())
	}
	return words, true
}

func isArgNameByte(c byte, first bool) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_':
		return true
	case c >= '0' && c <= '9':
		return !first
	}
	return false
}

// expand substitutes the global ARG values into word. The second result is
// the reason it can't, or "".
func (s *baseImageScan) expand(word string, depth int) (string, string) {
	if depth > maxExpansionDepth {
		return "", "its variables nest too deeply"
	}
	if len(word) > maxExpandedLen {
		return "", expansionTooLong
	}
	if !strings.Contains(word, "$") {
		return word, ""
	}
	if s.tainted {
		return "", "an earlier ARG line couldn't be read"
	}
	var out strings.Builder
	for i := 0; i < len(word); {
		c := word[i]
		if c != '$' {
			if out.Len() >= maxExpandedLen {
				return "", expansionTooLong
			}
			out.WriteByte(c)
			i++
			continue
		}
		i++
		var name, modifier, operand string
		switch {
		case i < len(word) && word[i] == '{':
			end := matchingBrace(word, i)
			if end < 0 {
				return "", "a ${ is never closed"
			}
			inner := word[i+1 : end]
			i = end + 1
			n := 0
			for n < len(inner) && isArgNameByte(inner[n], n == 0) {
				n++
			}
			name = inner[:n]
			tail := inner[n:]
			if name == "" {
				return "", fmt.Sprintf("the expansion ${%s} has no variable name", echoAddSource(inner))
			}
			for _, m := range []string{":-", ":+", "-", "+"} {
				if strings.HasPrefix(tail, m) {
					modifier, operand = m, tail[len(m):]
					break
				}
			}
			if tail != "" && modifier == "" {
				return "", fmt.Sprintf("the expansion ${%s} is not supported", echoAddSource(inner))
			}
		default:
			j := i
			for j < len(word) && isArgNameByte(word[j], j == i) {
				j++
			}
			if j == i {
				return "", "a $ is not followed by a variable name"
			}
			name = word[i:j]
			i = j
		}

		state, declared := s.args[name]
		if builderSet(name, declared) {
			state = argState{bad: builderSetReason, via: name}
			declared = true
		}
		if declared && state.bad != "" {
			s.failVia, s.failRoot = state.via, state.bad
			if state.via == name {
				return "", fmt.Sprintf("variable %s can't be resolved: %s", name, state.bad)
			}
			return "", fmt.Sprintf("variable %s can't be resolved (via %s: %s)", name, state.via, state.bad)
		}
		isSet := declared && state.set
		switch modifier {
		case "":
			if !isSet {
				return "", fmt.Sprintf("variable %s has no value", name)
			}
			if out.Len()+len(state.value) > maxExpandedLen {
				return "", expansionTooLong
			}
			out.WriteString(state.value)
		case ":-", "-":
			if isSet && (modifier == "-" || state.value != "") {
				if out.Len()+len(state.value) > maxExpandedLen {
					return "", expansionTooLong
				}
				out.WriteString(state.value)
				break
			}
			value, reason := s.expand(operand, depth+1)
			if reason != "" {
				return "", reason
			}
			if out.Len()+len(value) > maxExpandedLen {
				return "", expansionTooLong
			}
			out.WriteString(value)
		case ":+", "+":
			if !isSet || (modifier == ":+" && state.value == "") {
				break
			}
			value, reason := s.expand(operand, depth+1)
			if reason != "" {
				return "", reason
			}
			if out.Len()+len(value) > maxExpandedLen {
				return "", expansionTooLong
			}
			out.WriteString(value)
		}
	}
	return out.String(), ""
}

// matchingBrace returns the index of the } that closes the { at open, or -1.
func matchingBrace(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}
