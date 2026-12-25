package dockerfileinspect

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// hostTransports are the image transports Podman reads from the daemon host
// instead of a registry (podman 5.8.6, go.podman.io/image/v5 5.39.2
// alltransports). docker:// and atomic: name a registry.
var hostTransports = []string{
	"dir", "docker-archive", "docker-daemon", "oci", "oci-archive", "ostree", "sif", "tarball",
}

const storageTransport = "containers-storage"

// storeSpecPattern is a store selector as containers/image reads it,
// "[driver@/graphroot+/runroot:options]", where every part can be left out but
// a path has to be absolute.
var storeSpecPattern = regexp.MustCompile(`^\[(?:[^\]@]+@)?(?:/[^\]:+]*)?(?:\+/[^\]:]*)?(?::[^\]]*)?\]`)

// storeOptionsPattern is a selector with nothing but options. Podman refuses
// one without a value, so "[:tag:] text" isn't a selector.
var storeOptionsPattern = regexp.MustCompile(`^\[:[^\]=]*\]`)

var ipv6Pattern = regexp.MustCompile(`^\[[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*\]`)

// SelectsImageStore reports whether ref starts with a store selector. A
// bracketed IPv6 registry isn't one.
func SelectsImageStore(ref string) bool {
	return !strings.HasPrefix(ref, "[]") && !storeOptionsPattern.MatchString(ref) && storeSpecPattern.MatchString(ref) && !ipv6Pattern.MatchString(ref)
}

// NamesHostImage reports whether Podman's builder would read ref from a path
// or a daemon on its own host. containers-storage without a [store] is
// Podman's own image store, where every local image already is.
func NamesHostImage(ref string) bool {
	transport, rest, found := strings.Cut(ref, ":")
	if found && transport == storageTransport {
		return strings.HasPrefix(rest, "[")
	}
	return found && slices.Contains(hostTransports, transport) || SelectsImageStore(ref)
}

const (
	// maxWordTries bounds the combinations of variable values tried for one
	// word, and maxScanTries those for a whole build.
	maxWordTries = 2048
	maxScanTries = 32768
	// maxScanWork bounds the characters read and compared for a whole build.
	maxScanWork = 4_000_000
	// maxValueDepth bounds how many ARG and ENV lines a value is followed through.
	maxValueDepth = 32
	// lookupWork is what reading a variable costs of maxScanWork.
	lookupWork = 8
	// maxRepeats is how often the builder can expand one word again: COPY and
	// RUN expand a flag whole and then its from value.
	maxRepeats = 3
)

var errTooManyValues = errors.New("its variables can take too many values to check")

// HostImageBuild is a build by Podman's builder to check for images it would
// read from the daemon host.
type HostImageBuild struct {
	// Dockerfiles are the files the build may join.
	Dockerfiles [][]byte
	// Repeats is how often the build may join the same file, when more than once.
	Repeats int
	// BuildArgs are the build arguments of the request.
	BuildArgs map[string]string
	// Env holds the NAME=value variables the request sets in the image. The
	// builder adds them to every stage as ENV lines.
	Env []string
	// BuiltIns holds what the request can put in a variable the builder sets
	// itself, like the platform variant in TARGETVARIANT.
	BuiltIns []string
	// From holds image names that can take the place of the one in a FROM.
	From []string
}

// variableValue is one value a variable may have. A value from a Dockerfile is
// expanded when it's set and one from the request isn't.
type variableValue struct {
	text    string
	literal bool
	// uses is how many lines give the variable this value, so how often one
	// expansion can go through it.
	uses int
}

type hostImageScan struct {
	build  HostImageBuild
	values map[string][]variableValue
	count  int
	bytes  int
	tries  int
	budget wordBudget
	// imageEnv is set for a word that also sees the base image's environment.
	imageEnv bool
	// commas holds the variables whose value can hold a comma.
	commas       map[string]bool
	builtInComma bool
	// listBuiltIns tries the platforms Podman runs on for an unknown built-in.
	listBuiltIns bool
}

// Refusal reports why the build may not run because it reads an image from the
// daemon host, or "". It reads FROM, COPY and ADD --from and RUN --mount from=,
// and ONBUILD of each.
//
// Which value a variable has at a given line depends on the stage, on earlier
// ENV lines and on the files the build joins. That isn't tracked. Each variable
// is tried with every value any line or the request gives it, with none, and
// with an unknown one where the builder or the base image can set it. One
// combination that names a host image is enough to refuse. An unknown value
// isn't taken for part of a host image name: like the ONBUILD lines in a base
// image, what its environment holds isn't in the request.
func (b HostImageBuild) Refusal() string {
	s := &hostImageScan{build: b, values: make(map[string][]variableValue), budget: maxScanWork}
	for name, value := range b.BuildArgs {
		if refusal := s.add(name, value, true, 1); refusal != "" {
			return refusal
		}
	}
	for _, env := range b.Env {
		name, value, _ := strings.Cut(env, "=")
		// Every stage runs it, like a trigger.
		if refusal := s.declare(fmt.Sprintf("ONBUILD ENV %q=%q", name, value)); refusal != "" {
			return refusal
		}
	}
	for i, read := range []func(string) string{s.declare, s.check} {
		if i == 1 {
			s.findCommas()
		}
		for _, file := range b.Dockerfiles {
			var refusal string
			scanReadings(file, func() func(string) bool {
				return func(logical string) bool {
					refusal = read(logical)
					return refusal != ""
				}
			}, true)
			if refusal != "" {
				return refusal
			}
		}
	}
	s.imageEnv = false
	for _, from := range b.From {
		if refusal := s.word("image", from, isHostRef); refusal != "" {
			return refusal
		}
	}
	return ""
}

func (s *hostImageScan) add(name, value string, literal bool, uses int) string {
	literal = literal || !strings.ContainsAny(value, wordSpecials)
	uses *= max(1, s.build.Repeats)
	values := s.values[name]
	if i := slices.IndexFunc(values, func(v variableValue) bool { return v.text == value && v.literal == literal }); i >= 0 {
		values[i].uses += uses
		return ""
	}
	if s.count++; s.count > maxArgs {
		return argsTooMany
	}
	if s.bytes += len(value); s.bytes > maxArgBytes {
		return argsTooLarge
	}
	s.values[name] = append(values, variableValue{text: value, literal: literal, uses: uses})
	return ""
}

// namesIn returns every name text could use as a variable.
func namesIn(text string) []string {
	names := strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' })
	for _, name := range names {
		// A name that starts with a digit is that digit alone.
		if r, size := utf8.DecodeRuneInString(name); unicode.IsDigit(r) && size < len(name) {
			names = append(names, name[:size])
		}
	}
	return append(names, "")
}

// findCommas fills commas, following variables that use other variables.
func (s *hostImageScan) findCommas() {
	s.commas = make(map[string]bool)
	s.builtInComma = slices.ContainsFunc(s.build.BuiltIns, func(v string) bool { return strings.Contains(v, ",") })
	usedBy := make(map[string][]string)
	var found []string
	for name, values := range s.values {
		for _, value := range values {
			if strings.Contains(value.text, ",") {
				found = append(found, name)
			}
			for _, used := range namesIn(value.text) {
				usedBy[used] = append(usedBy[used], name)
			}
		}
	}
	for len(found) > 0 {
		name := found[len(found)-1]
		found = found[:len(found)-1]
		if !s.commas[name] {
			s.commas[name] = true
			found = append(found, usedBy[name]...)
		}
	}
}

func (s *hostImageScan) canHoldComma(text string) bool {
	if strings.Contains(text, ",") || slices.ContainsFunc(namesIn(text), func(name string) bool { return s.commas[name] }) {
		return true
	}
	return s.builtInComma && strings.Contains(text, "$")
}

// instruction splits a logical line, taking an ONBUILD as the line it holds.
func instruction(logical string) (keyword, rest string, trigger bool) {
	keyword, rest = nextWord(logical)
	for strings.EqualFold(keyword, "ONBUILD") {
		trigger = true
		_, rest = builderFlags(rest)
		keyword, rest = nextWord(rest)
	}
	return strings.ToUpper(keyword), rest, trigger
}

// declare records the values an ARG or ENV line can give a variable.
func (s *hostImageScan) declare(logical string) string {
	keyword, rest, trigger := instruction(logical)
	uses := 1
	if trigger {
		// It runs again in every stage built from this one.
		uses = maxValueDepth
	}
	if keyword != "ARG" && keyword != "ENV" {
		return ""
	}
	// Which escape character this reading has isn't known here, so both are used.
	for _, escape := range []rune{'\\', '`'} {
		words := assignmentWords(rest, escape)
		if keyword == "ENV" && len(words) > 0 && !strings.Contains(words[0], "=") {
			i := strings.IndexAny(rest, builderSpace)
			if i < 0 {
				continue
			}
			words = []string{rest[:i] + "=" + strings.TrimLeft(rest[i:], builderSpace)}
		}
		for _, word := range words {
			name, value, found := strings.Cut(word, "=")
			if strings.Contains(name, "$") {
				return fmt.Sprintf("%s %q uses a variable in a name", keyword, echoAddSource(word))
			}
			if !found {
				continue
			}
			// A quote around the whole assignment also covers the value.
			if open := openQuote(name); open != "" {
				value = open + value
			}
			name = strings.TrimLeft(unquoteName.Replace(name), "\uFEFF")
			// A stage passes its ARG values on to a stage built from it before
			// they're expanded.
			if keyword == "ARG" && strings.ContainsAny(value, wordSpecials) {
				if refusal := s.add(name, value, true, uses); refusal != "" {
					return refusal
				}
			}
			value, adds := withoutSelf(name, value)
			if !adds {
				continue
			}
			if refusal := s.add(name, value, false, uses); refusal != "" {
				return refusal
			}
		}
	}
	return ""
}

// withoutSelf takes out a reference to the variable being set, as in ENV V=$V
// and ENV V=${V:-1}. Those give V a value it already has, or the default.
func withoutSelf(name, value string) (rest string, adds bool) {
	plain := value
	if len(plain) > 1 && plain[0] == '"' && strings.IndexByte(plain[1:], '"') == len(plain)-2 {
		plain = plain[1 : len(plain)-1]
	}
	if plain == "$"+name || plain == "${"+name+"}" {
		return "", false
	}
	if def, ok := strings.CutPrefix(plain, "${"+name+":-"); ok && strings.HasSuffix(def, "}") && strings.IndexAny(def, "}\"'\\") == len(def)-1 {
		return def[:len(def)-1], true
	}
	return value, true
}

var unquoteName = strings.NewReplacer(`"`, "", `'`, "", `\`, "")

func openQuote(s string) string {
	open := ""
	for i := 0; i < len(s); i++ {
		switch c := s[i : i+1]; {
		case c == `\` && open != "'":
			i++
		case c == open:
			open = ""
		case open == "" && (c == `"` || c == "'"):
			open = c
		}
	}
	return open
}

// check refuses a line that can read a host image.
func (s *hostImageScan) check(logical string) string {
	if hasUnreadableHeredoc(logical) {
		return "the Dockerfile has a heredoc sockguard can't read, so the instructions after it can't be checked"
	}
	keyword, rest, _ := instruction(logical)
	flags, tail := builderFlags(rest)
	switch keyword {
	case "FROM":
		s.imageEnv = false
		for _, word := range strings.FieldsFunc(tail, func(r rune) bool { return strings.ContainsRune(builderSpace, r) }) {
			if startsSafely(word) {
				continue
			}
			if refusal := s.word("FROM", word, isHostRef); refusal != "" {
				return refusal
			}
		}
	case "COPY", "ADD", "RUN":
		s.imageEnv = true
		for _, flag := range flags {
			if refusal := s.flag(keyword, flag); refusal != "" {
				return refusal
			}
		}
	}
	return ""
}

// flag checks one flag. Most flags and mount fields can't name an image, and
// their variables aren't tried.
func (s *hostImageScan) flag(keyword, flag string) string {
	// buildah reads the image of any COPY flag that has --from in it before it
	// refuses the flag.
	if keyword != "RUN" && strings.Contains(flag, "--from") {
		for _, value := range strings.Split(flag, "=")[1:] {
			if startsSafely(value) {
				continue
			}
			if refusal := s.word(keyword+" --from", value, isHostRef); refusal != "" {
				return refusal
			}
		}
	}
	key, value, known := literalKey(flag)
	switch {
	case !known:
		return s.word(keyword, flag, flagNamesHostImage)
	case strings.EqualFold(key, "--from"):
		if startsSafely(value) {
			return ""
		}
		return s.word(keyword, flag, flagNamesHostImage)
	case !strings.EqualFold(key, "--mount"):
		return ""
	}
	for _, field := range splitFields(value, &s.budget) {
		key, value, known := literalKey(field)
		if known && (!isFrom(key) || startsSafely(value)) && !s.canHoldComma(field) {
			continue
		}
		if refusal := s.word(keyword+" --mount", field, mountNamesHostImage); refusal != "" {
			return refusal
		}
	}
	return ""
}

// literalKey splits a key=value whose key has nothing to expand.
func literalKey(s string) (key, value string, known bool) {
	key, value, found := strings.Cut(s, "=")
	return key, value, found && !strings.ContainsAny(key, wordSpecials)
}

func isFrom(key string) bool { return strings.EqualFold(strings.TrimSpace(key), "from") }

// startsSafely reports whether the text in front of the first variable, quote
// or escape already rules out a host image.
func startsSafely(word string) bool {
	if i := strings.IndexAny(word, wordSpecials); i >= 0 {
		word = word[:i]
	}
	if word == "" || word[0] == '[' || word[0] <= ' ' || word[0] >= utf8.RuneSelf {
		return false
	}
	if transport, _, found := strings.Cut(word, ":"); found {
		return transport != storageTransport && !slices.Contains(hostTransports, transport)
	}
	return !strings.HasPrefix(storageTransport, word) && !slices.ContainsFunc(hostTransports, func(t string) bool { return strings.HasPrefix(t, word) })
}

// isHostRef checks an expanded word. The second result is what the builder
// may expand once more, which also drops a byte order mark.
func isHostRef(word string) (bool, []string) {
	ref := strings.TrimFunc(word, func(r rune) bool { return unicode.IsSpace(r) || r == '\uFEFF' })
	return NamesHostImage(ref), []string{word}
}

func flagNamesHostImage(flag string) (bool, []string) {
	key, value, _ := strings.Cut(flag, "=")
	switch {
	case strings.EqualFold(key, "--from"):
		return isHostRef(value)
	case strings.EqualFold(key, "--mount"):
		return mountNamesHostImage(value)
	}
	return false, nil
}

func mountNamesHostImage(mount string) (bool, []string) {
	var again []string
	for _, field := range strings.Split(mount, ",") {
		key, value, _ := strings.Cut(field, "=")
		if !isFrom(key) {
			continue
		}
		if host, _ := isHostRef(value); host {
			return true, nil
		}
		again = append(again, value)
	}
	return false, again
}

// word refuses word when names says one of its expansions names a host image.
func (s *hostImageScan) word(what, word string, names func(string) (bool, []string)) string {
	refuse := func(why string) string {
		return fmt.Sprintf("%s %q %s", what, echoAddSource(word), why)
	}
	found, err := s.reaches(word, names, 1)
	if errors.Is(err, errUnknownValue) {
		s.listBuiltIns = true
		found, err = s.reaches(word, names, 1)
		s.listBuiltIns = false
	}
	switch {
	case found:
		return refuse("names an image on the daemon host")
	case err != nil:
		return refuse("could name an image on the daemon host: " + err.Error())
	}
	return ""
}

func (s *hostImageScan) reaches(word string, names func(string) (bool, []string), round int) (found bool, err error) {
	err = s.expansions(word, func(expanded string) (bool, error) {
		host, again := names(expanded)
		if host {
			found = true
			return true, nil
		}
		for _, next := range again {
			if !strings.ContainsAny(next, wordSpecials) {
				continue
			}
			if round == maxRepeats {
				return true, errWordTooBig
			}
			if found, err = s.reaches(next, isHostRef, round+1); found || err != nil {
				return true, err
			}
		}
		return false, nil
	})
	return found, err
}

// activeValue is a value being expanded, and the ones it is expanded for.
type activeValue struct {
	name  string
	index int
	depth int
	outer *activeValue
}

// expansions calls visit with each value word can expand to until visit is
// done. Every use of a variable picks one of its values, and choices holds the
// picks of the current try in the order the variables are read.
func (s *hostImageScan) expansions(word string, visit func(string) (bool, error)) error {
	var choices, options []int
	var getenv func(active *activeValue) func(string) (string, error)
	getenv = func(active *activeValue) func(string) (string, error) {
		return func(name string) (string, error) {
			if err := s.budget.spend(lookupWork); err != nil {
				return "", err
			}
			spent := s.spentValues(name, active)
			at := len(options)
			options = append(options, s.countValues(name)-len(spent))
			if at == len(choices) {
				choices = append(choices, 0)
			}
			value, index := s.pickValue(name, choices[at], spent)
			if value.literal {
				return value.text, nil
			}
			inner := &activeValue{name: name, index: index, depth: 1, outer: active}
			if active != nil {
				inner.depth += active.depth
			}
			if inner.depth > maxValueDepth {
				return "", errWordTooBig
			}
			return expandBuilderWord(value.text, &s.budget, getenv(inner))
		}
	}
	for tries := 1; ; tries++ {
		if s.tries++; tries > maxWordTries || s.tries > maxScanTries {
			return errTooManyValues
		}
		options = options[:0]
		expanded, err := expandBuilderWord(word, &s.budget, getenv(nil))
		// A rejected word fails the build, so only the other tries matter.
		if err == nil {
			var done bool
			if done, err = visit(expanded); done {
				return err
			}
		} else if !errors.Is(err, errWordRejected) {
			return err
		}
		last := len(options) - 1
		for last >= 0 && choices[last]+1 == options[last] {
			last--
		}
		if last < 0 {
			return nil
		}
		choices = append(choices[:last], choices[last]+1)
	}
}

// spentValues returns the values of name, in order, that active already goes
// through as often as there are lines that set them. Each line runs once.
func (s *hostImageScan) spentValues(name string, active *activeValue) []int {
	var used []int
	for a := active; a != nil; a = a.outer {
		if a.name == name {
			used = append(used, a.index)
		}
	}
	if len(used) == 0 {
		return nil
	}
	slices.Sort(used)
	spent := used[:0]
	for i := 0; i < len(used); {
		index, n := used[i], 0
		for ; i < len(used) && used[i] == index; i++ {
			n++
		}
		if n >= s.values[name][index].uses {
			spent = append(spent, index)
		}
	}
	return spent
}

// countValues counts what pickValue can return for name.
func (s *hostImageScan) countValues(name string) int {
	n := 1 + len(s.values[name])
	if known := s.knownBuiltIns(name); known != nil {
		n += len(s.build.BuiltIns) + len(known)
		if s.imageEnv {
			n++
		}
		return n
	}
	if builderKnows(name) {
		return n + 1 + len(s.build.BuiltIns)
	}
	if s.imageEnv {
		n++
	}
	return n
}

// pickValue returns one value of name, leaving out the spent ones: a value from
// the file or the request, none, one the request puts in a built-in, or an
// unknown one. index is its place in s.values.
func (s *hostImageScan) pickValue(name string, choice int, spent []int) (value variableValue, index int) {
	values := s.values[name]
	if choice == 0 {
		return variableValue{literal: true}, 0
	}
	choice--
	for _, i := range spent {
		if choice >= i {
			choice++
		}
	}
	if choice < len(values) {
		return values[choice], choice
	}
	choice -= len(values)
	if builderKnows(name) && choice < len(s.build.BuiltIns) {
		return variableValue{text: s.build.BuiltIns[choice], literal: true}, 0
	}
	if known := s.knownBuiltIns(name); known != nil {
		if choice -= len(s.build.BuiltIns); choice < len(known) {
			return variableValue{text: known[choice], literal: true}, 0
		}
	}
	return variableValue{text: unknownValue, literal: true}, 0
}

var (
	platformOSes     = []string{"linux", "freebsd", "darwin", "windows"}
	platformArches   = []string{"amd64", "arm64", "arm", "386", "ppc64le", "ppc64", "s390x", "riscv64", "loong64", "mips", "mipsle", "mips64", "mips64le", "wasm"}
	platformVariants = []string{"v5", "v6", "v7", "v8", "v9"}
)

// knownBuiltIns lists what a platform variable can be when the request doesn't
// say, for a word that edits one. It is nil for other names.
func (s *hostImageScan) knownBuiltIns(name string) []string {
	if !s.listBuiltIns {
		return nil
	}
	switch name {
	case "TARGETOS", "BUILDOS":
		return platformOSes
	case "TARGETARCH", "BUILDARCH":
		return platformArches
	case "TARGETVARIANT", "BUILDVARIANT":
		return platformVariants
	}
	return nil
}

// builderKnows reports whether the builder can set name without the request
// or the Dockerfile giving it a value.
func builderKnows(name string) bool {
	switch strings.ToUpper(name) {
	case "HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "NO_PROXY", "ALL_PROXY", "SOURCE_DATE_EPOCH":
		return true
	}
	return builderSet(name, false)
}
