package dockerfileinspect

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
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

var ipv6Pattern = regexp.MustCompile(`^\[[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*\]`)

// SelectsImageStore reports whether ref starts with a store selector. A
// bracketed IPv6 registry isn't one.
func SelectsImageStore(ref string) bool {
	return !strings.HasPrefix(ref, "[]") && storeSpecPattern.MatchString(ref) && !ipv6Pattern.MatchString(ref)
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
	maxScanWork = 20_000_000
	// maxValueDepth bounds how many ARG and ENV lines a value is followed through.
	maxValueDepth = 8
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
	// BuildArgs are the build arguments of the request.
	BuildArgs map[string]string
	// Env holds the NAME=value variables the request sets in the image.
	Env []string
	// Platforms holds the platform parts of the request, which the builder
	// passes on in TARGETVARIANT and the like.
	Platforms []string
	// From replaces the image of a FROM.
	From []string
}

// variableValue is one value a variable may have. A value from a Dockerfile is
// expanded when it's set and one from the request isn't.
type variableValue struct {
	text    string
	literal bool
}

type hostImageScan struct {
	build  HostImageBuild
	values map[string][]variableValue
	count  int
	bytes  int
	tries  int
	budget wordBudget
}

// Refusal reports why the build may not run because it reads an image from the
// daemon host, or "". It reads FROM, COPY and ADD --from and RUN --mount from=,
// and ONBUILD of each.
//
// Which value a variable has at a given line depends on the stage, on earlier
// ENV lines and on the files the build joins. That isn't tracked. Each variable
// is tried with every value any line or the request gives it, and with none, and
// one combination that names a host image is enough to refuse. A variable set
// only by a base image counts as empty: like the ONBUILD lines in that image,
// it isn't in the request.
func (b HostImageBuild) Refusal() string {
	s := &hostImageScan{build: b, values: make(map[string][]variableValue), budget: maxScanWork}
	for name, value := range b.BuildArgs {
		if refusal := s.add(name, value, true); refusal != "" {
			return refusal
		}
	}
	for _, env := range b.Env {
		name, value, _ := strings.Cut(env, "=")
		if refusal := s.add(name, value, true); refusal != "" {
			return refusal
		}
	}
	for _, read := range []func(string) string{s.declare, s.check} {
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
	for _, from := range b.From {
		if refusal := s.word("from", from, isHostRef); refusal != "" {
			return refusal
		}
	}
	return ""
}

func (s *hostImageScan) add(name, value string, literal bool) string {
	v := variableValue{text: value, literal: literal || !strings.ContainsAny(value, "$\"'\\")}
	if slices.Contains(s.values[name], v) {
		return ""
	}
	if s.count++; s.count > maxArgs {
		return argsTooMany
	}
	if s.bytes += len(value); s.bytes > maxArgBytes {
		return argsTooLarge
	}
	s.values[name] = append(s.values[name], v)
	return ""
}

// instruction splits a logical line, taking an ONBUILD as the line it holds.
func instruction(logical string) (keyword, rest string) {
	keyword, rest = nextWord(logical)
	for strings.EqualFold(keyword, "ONBUILD") {
		for strings.HasPrefix(rest, "--") {
			_, rest = nextWord(rest)
		}
		keyword, rest = nextWord(rest)
	}
	return strings.ToUpper(keyword), rest
}

// declare records the values an ARG or ENV line can give a variable.
func (s *hostImageScan) declare(logical string) string {
	keyword, rest := instruction(logical)
	if keyword != "ARG" && keyword != "ENV" {
		return ""
	}
	// Which escape character this reading has isn't known here, so both are used.
	for _, escape := range []rune{'\\', '`'} {
		words := assignmentWords(rest, escape)
		if keyword == "ENV" && len(words) > 0 && !strings.Contains(words[0], "=") {
			name, value := nextWord(rest)
			words = []string{name + "=" + value}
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
			name = unquoteName.Replace(name)
			// A stage passes its ARG values on to a stage built from it before
			// they're expanded.
			if keyword == "ARG" && strings.ContainsAny(value, "$\"'\\") {
				if refusal := s.add(name, value, true); refusal != "" {
					return refusal
				}
			}
			value, adds := withoutSelf(name, value)
			if !adds {
				continue
			}
			if refusal := s.add(name, value, false); refusal != "" {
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
	if def, ok := strings.CutPrefix(plain, "${"+name+":-"); ok && strings.IndexAny(def, "}\"'\\") == len(def)-1 {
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
	keyword, rest := instruction(logical)
	switch keyword {
	case "FROM":
		for strings.HasPrefix(rest, "--") {
			_, rest = nextWord(rest)
		}
		// A quoted platform can hold a space, which moves the image name.
		for _, word := range strings.Fields(rest) {
			if startsSafely(word) {
				continue
			}
			if refusal := s.word("FROM", word, isHostRef); refusal != "" {
				return refusal
			}
		}
	case "COPY", "ADD", "RUN":
		for _, flag := range builderFlags(rest) {
			if from, ok := strings.CutPrefix(flag, "--from="); ok && startsSafely(from) {
				continue
			}
			if refusal := s.word(keyword, flag, flagNamesHostImage); refusal != "" {
				return refusal
			}
		}
	}
	return ""
}

// startsSafely reports whether the text in front of the first variable, quote
// or escape already rules out a host image.
func startsSafely(word string) bool {
	if i := strings.IndexAny(word, "$\"'\\"); i >= 0 {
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

func isHostRef(word string) (bool, []string) {
	return NamesHostImage(strings.TrimSpace(word)), []string{word}
}

// flagNamesHostImage checks an expanded flag. The second result is what the
// builder expands once more.
func flagNamesHostImage(flag string) (bool, []string) {
	key, value, _ := strings.Cut(flag, "=")
	switch strings.ToLower(key) {
	case "--from":
		return isHostRef(value)
	case "--mount":
		var again []string
		for _, field := range strings.Split(value, ",") {
			k, v, _ := strings.Cut(field, "=")
			if !strings.EqualFold(strings.TrimSpace(k), "from") {
				continue
			}
			if NamesHostImage(strings.TrimSpace(v)) {
				return true, nil
			}
			again = append(again, v)
		}
		return false, again
	}
	return false, nil
}

// word refuses word when names says one of its expansions names a host image.
func (s *hostImageScan) word(what, word string, names func(string) (bool, []string)) string {
	refuse := func(why string) string {
		return fmt.Sprintf("%s %q %s", what, echoAddSource(word), why)
	}
	found, err := s.reaches(word, names, 1)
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
			if !strings.ContainsAny(next, "$\"'\\") {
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

// expansions calls visit with each value word can expand to until visit is
// done. Every use of a variable picks one of its values, and choices holds the
// picks of the current try in the order the variables are read.
func (s *hostImageScan) expansions(word string, visit func(string) (bool, error)) error {
	var choices, options []int
	for tries := 1; ; tries++ {
		if s.tries++; tries > maxWordTries || s.tries > maxScanTries {
			return errTooManyValues
		}
		options = options[:0]
		var getenv func(depth int) func(string) (string, error)
		getenv = func(depth int) func(string) (string, error) {
			return func(name string) (string, error) {
				values := s.valuesOf(name)
				at := len(options)
				if at > maxWordTries {
					return "", errTooManyValues
				}
				options = append(options, len(values))
				if at == len(choices) {
					choices = append(choices, 0)
				}
				value := values[choices[at]]
				if value.literal {
					return value.text, nil
				}
				if depth == maxValueDepth {
					return "", errWordTooBig
				}
				return expandBuilderWord(value.text, &s.budget, getenv(depth+1))
			}
		}
		expanded, err := expandBuilderWord(word, &s.budget, getenv(0))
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

func (s *hostImageScan) valuesOf(name string) []variableValue {
	values := append([]variableValue{{literal: true}}, s.values[name]...)
	if builderSet(name, false) {
		values = append(values, variableValue{text: "builtin", literal: true})
		for _, part := range s.build.Platforms {
			values = append(values, variableValue{text: part, literal: true})
		}
	}
	return values
}
