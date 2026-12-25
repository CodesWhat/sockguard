package dockerfileinspect

import (
	"fmt"
	"strings"
)

// hostTransports are the image transports Podman reads from the daemon host
// instead of a registry (podman 5.8.6, go.podman.io/image/v5 5.39.2
// alltransports). docker:// and atomic: name a registry.
var hostTransports = []string{
	"containers-storage", "dir", "docker-archive", "docker-daemon", "oci", "oci-archive", "ostree", "sif", "tarball",
}

// NamesHostImage reports whether Podman's builder would read ref from a path
// or a daemon on its own host. containers-storage without a [store] is
// Podman's own image store, where every local image already is.
func NamesHostImage(ref string) bool {
	transport, rest, found := strings.Cut(ref, ":")
	if !found {
		return false
	}
	if transport == "containers-storage" {
		return strings.HasPrefix(rest, "[")
	}
	for _, name := range hostTransports {
		if transport == name {
			return true
		}
	}
	return false
}

// unquoteWord drops the characters the builder drops from a word.
var unquoteWord = strings.NewReplacer(`"`, "", `'`, "", `\`, "", "`", "")

// cannotNameHostImage reports whether word can't become a host image whatever
// its variables hold, judging by the text in front of the first one.
func cannotNameHostImage(word string) bool {
	prefix, _, _ := strings.Cut(unquoteWord.Replace(word), "$")
	if transport, rest, found := strings.Cut(prefix, ":"); found {
		return !NamesHostImage(prefix) && (transport != "containers-storage" || rest != "")
	}
	for _, name := range hostTransports {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	return true
}

// HostImageRefusal reports why a build of raw by Podman's builder may not run
// because it reads an image from the daemon host, or "". It reads FROM, COPY
// and ADD --from and RUN --mount from= the way BaseImageRefs does, but lets
// through what it can't resolve as long as that can't turn into a host image.
//
// oneFile is false when the build joins several files. Podman carries ARG
// lines from one into the next, so then no variable is resolved from this one.
func HostImageRefusal(raw []byte, buildArgs map[string]string, oneFile bool) (refusal string) {
	scanReadings(raw, func() func(string) bool {
		scan := &baseImageScan{
			buildArgs: buildArgs,
			podman:    true,
			hostOnly:  true,
			tainted:   !oneFile,
			args:      make(map[string]argState),
			stages:    make(map[string]struct{}),
			// A file can start inside the last stage of the one before it.
			stageTainted: !oneFile,
		}
		return func(logical string) bool {
			refusal = scan.hostLine(logical)
			return refusal != ""
		}
	}, true)
	return refusal
}

func (s *baseImageScan) hostLine(logical string) string {
	if hasUnreadableHeredoc(logical) {
		return "the Dockerfile has a heredoc sockguard can't read, so the instructions after it can't be checked"
	}
	keyword, rest := nextWord(logical)
	keyword = strings.ToUpper(keyword)
	if keyword == "ONBUILD" {
		for strings.HasPrefix(rest, "--") {
			_, rest = nextWord(rest)
		}
		keyword, rest = nextWord(rest)
		keyword = strings.ToUpper(keyword)
	}
	switch keyword {
	case "ARG":
		if s.stageCount == 0 {
			return s.declareArgs(rest)
		}
		return s.declareStageArgs(rest)
	case "FROM":
		s.stageCount++
		s.stageArgs, s.stageTainted = make(map[string]argState), false
		for strings.HasPrefix(rest, "--") {
			_, rest = nextWord(rest)
		}
		word, _ := nextWord(rest)
		return s.hostWord("FROM", word, false)
	case "COPY", "ADD", "RUN":
		return s.hostFlags(rest)
	}
	return ""
}

// hostFlags checks the --from and --mount flags in front of an instruction. A
// quote can join words this scan splits, so once a flag holds one the rest of
// the line is searched as text.
func (s *baseImageScan) hostFlags(rest string) string {
	for strings.HasPrefix(rest, "--") {
		if flags, _, refusal := leadingFlags(rest); refusal != "" && len(flags) == 0 {
			text := strings.ToLower(unquoteWord.Replace(rest))
			if strings.Contains(text, "from") {
				return refusal
			}
			return ""
		}
		var flag string
		flag, rest = nextWord(rest)
		key, value, _ := strings.Cut(flag, "=")
		switch strings.ToLower(key) {
		case "--from":
			if refusal := s.hostWord("--from", value, true); refusal != "" {
				return refusal
			}
		case "--mount":
			if strings.Contains(value, "$") {
				// The builder expands the whole flag, so a variable can bring a
				// comma and a from= of its own.
				expanded, reason := s.expandIn(value, true)
				if reason != "" {
					return fmt.Sprintf("the mount %q could name an image on the daemon host: %s", echoAddSource(value), reason)
				}
				value = expanded
			}
			for _, field := range strings.Split(value, ",") {
				k, v, _ := strings.Cut(field, "=")
				if !strings.EqualFold(strings.TrimSpace(k), "from") {
					continue
				}
				if refusal := s.hostWord("--mount from", strings.TrimSpace(v), true); refusal != "" {
					return refusal
				}
			}
		}
	}
	return ""
}

// hostWord checks one image word of a FROM or a from flag. A flag sees the
// stage's variables, a FROM the ones in front of the first FROM.
func (s *baseImageScan) hostWord(what, word string, inStage bool) string {
	if cannotNameHostImage(word) {
		return ""
	}
	ref, reason := s.expandIn(unquoteWord.Replace(word), inStage)
	if reason != "" {
		if cannotNameHostImage(s.resolvedPrefix(unquoteWord.Replace(word), inStage) + "$") {
			return ""
		}
		return fmt.Sprintf("%s %q could name an image on the daemon host: %s", what, echoAddSource(word), reason)
	}
	if NamesHostImage(unquoteWord.Replace(ref)) {
		return fmt.Sprintf("%s %q names an image on the daemon host", what, echoAddSource(word))
	}
	return ""
}

// resolvedPrefix expands as much of the front of word as can be resolved.
func (s *baseImageScan) resolvedPrefix(word string, inStage bool) string {
	for i := strings.LastIndexByte(word, '$'); i > 0; i = strings.LastIndexByte(word[:i], '$') {
		if prefix, reason := s.expandIn(word[:i], inStage); reason == "" {
			return prefix
		}
	}
	return ""
}

// expandIn expands word with the global variables or the stage's own. Each
// scope has its own tainted mark, since a stage takes only the names its ARG
// lines declare.
func (s *baseImageScan) expandIn(word string, inStage bool) (string, string) {
	if !inStage {
		return s.expand(word, 0)
	}
	args, tainted := s.args, s.tainted
	s.args, s.tainted = s.stageArgs, s.stageTainted
	defer func() { s.args, s.tainted = args, tainted }()
	return s.expand(word, 0)
}

// hostState is the value Podman's builder gives name in the current scope. A
// variable nothing sets is empty there. A built-in holds a platform or a stage
// name, which can't make a host image, unless the request or the file sets it.
func (s *baseImageScan) hostState(name string) argState {
	state := s.args[name]
	if state.bad != "" || state.set {
		return state
	}
	if value, ok := s.buildArgs[name]; ok && builderSet(name, false) {
		return argState{value: value, set: true}
	}
	if builderSet(name, false) {
		return argState{value: "builtin", set: true}
	}
	return argState{set: true}
}

// declareStageArgs records the ARG lines of a stage. One without a default
// takes the global value. A default that uses a variable isn't resolved, since
// it can read the environment of the base image.
func (s *baseImageScan) declareStageArgs(rest string) string {
	words, ok := splitArgWords(rest)
	if !ok {
		s.stageTainted = true
		return ""
	}
	for _, word := range words {
		name, def, hasDefault := strings.Cut(word, "=")
		if !argNamePattern.MatchString(name) {
			s.stageTainted = true
			return ""
		}
		if s.argCount++; s.argCount > maxArgs {
			return argsTooMany
		}
		state := s.args[name]
		if value, ok := s.buildArgs[name]; ok {
			state = argState{value: value, set: true}
		} else if hasDefault {
			state = argState{value: def, set: true}
			if strings.Contains(def, "$") {
				state = argState{bad: "its default uses a variable", via: name}
			}
		} else if s.tainted && !builderSet(name, false) {
			state = argState{bad: "its global value isn't known here", via: name}
		}
		if s.argBytes += len(state.value); s.argBytes > maxArgBytes {
			return argsTooLarge
		}
		s.stageArgs[name] = state
	}
	return ""
}

// MayNameHostImage reports whether word, which the builder expands and
// unquotes, could name a host image. Only a word that spells one out or leaves
// the transport to a variable does.
func MayNameHostImage(word string) bool {
	if cannotNameHostImage(word) {
		return false
	}
	return strings.Contains(word, "$") || NamesHostImage(unquoteWord.Replace(word))
}
