package dockerfileinspect

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"strings"
)

// officialFrontendPattern is the official Dockerfile frontend on Docker Hub in
// the three spellings that name it, with an optional tag and an optional
// sha256 digest. The tag, when there is one, is a stable channel: a major, a
// major.minor or a major.minor.patch. Everything else docker/dockerfile
// publishes (`labs`, `1-labs`, `1.7-labs`, `latest`, a distro suffix) is left
// out, since a labs frontend adds syntax this scan doesn't model.
var officialFrontendPattern = regexp.MustCompile(`^(?:(?:index\.)?docker\.io/)?docker/dockerfile(?::([0-9]+(?:\.[0-9]+){0,2}))?(?:@sha256:[0-9a-f]{64})?$`)

// officialFrontendReason returns "" when value, the whole of a syntax
// directive or BUILDKIT_SYNTAX build argument, selects the official Dockerfile
// frontend at a stable tag or by digest, and why not otherwise. source names
// where the value came from.
//
// BuildKit (frontend/dockerfile/builder/build.go at v0.32.2) splits the value
// on the first space and passes the rest to the frontend as its command line,
// so a value with anything after the reference is refused: the reference alone
// no longer says what runs.
func officialFrontendReason(value, source string) string {
	if strings.ContainsAny(value, " \t\r\n") || value == "" {
		return fmt.Sprintf("the BuildKit syntax frontend %q from %s carries more than a bare image reference", echoAddSource(value), source)
	}
	match := officialFrontendPattern.FindStringSubmatch(value)
	if match == nil {
		return fmt.Sprintf("the BuildKit syntax frontend %q from %s is not the official docker/dockerfile frontend", echoAddSource(value), source)
	}
	if match[1] == "" && !strings.Contains(value, "@sha256:") {
		return fmt.Sprintf("the BuildKit syntax frontend %q from %s names no stable tag or digest", echoAddSource(value), source)
	}
	return ""
}

// syntaxLikePattern matches a comment line that reads as a syntax directive in
// any letter case and with any whitespace, once its comment prefix is gone.
var syntaxLikePattern = regexp.MustCompile(`(?i)^syntax\s*=`)

// syntaxLineCount counts the lines that look like a syntax directive in the
// leading run of blank and comment lines (`#` or `//`), past where BuildKit
// v0.32 stops reading directives at an unknown or duplicate key. Older daemon
// BuildKit may not stop there, so a second such line could select a frontend
// other than the one the first names. The scanner's buffer is sized to the
// input so a long comment can't stop the scan early, and a scan error reports
// as more than one line, so the caller refuses.
func syntaxLineCount(raw []byte) int {
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 4096), len(raw)+1)
	count := 0
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		body, ok := bytes.CutPrefix(line, []byte("#"))
		if !ok {
			body, ok = bytes.CutPrefix(line, []byte("//"))
		}
		if !ok {
			break
		}
		if syntaxLikePattern.Match(bytes.TrimSpace(body)) {
			count++
		}
	}
	if scanner.Err() != nil {
		return 2
	}
	return count
}
