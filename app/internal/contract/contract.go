// Package contract checks the names operators build on against the contract
// file, app/contract/vN.txt, where N is the module's major version. The file
// holds one fact per line, such as "reason_code no_matching_allow_rule". A fact
// dropped for a security reason leaves "removed <fact> -- <reason>" behind.
//
// The tests here cover reason codes, metrics, exit codes, schemas and their
// fields.
// internal/cmd covers commands and flags, which only it can walk.
package contract

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var moduleMajor = regexp.MustCompile(`(?m)^module \S+/(v[0-9]+)$`)

var removedEntry = regexp.MustCompile(`^removed (.+?) -- +(\S.*)$`)

// Removed returns the fact a removal entry names. It returns false for a line
// that isn't a well-formed entry.
func Removed(line string) (string, bool) {
	match := removedEntry.FindStringSubmatch(line)
	if match == nil || strings.HasPrefix(match[1], "removed ") {
		return "", false
	}
	return match[1], true
}

// stillHas reports whether got holds the removed fact. An output field that was
// optional and is now required is still there; the CI script reads it the same
// way. The config schema is input, where that change breaks a writer.
func stillHas(got []string, fact string) bool {
	if slices.Contains(got, fact) {
		return true
	}
	field, optional := strings.CutSuffix(fact, " optional")
	return optional && strings.HasPrefix(field, "schema_field ") &&
		!strings.HasPrefix(field, "schema_field sockguard.schema.json ") &&
		slices.Contains(got, field+" required")
}

// Path returns the contract file of the module rooted at repo.
func Path(repo string) (string, error) {
	mod, err := os.ReadFile(filepath.Join(repo, "go.mod")) // #nosec G304 -- the repository's own go.mod, named by a test.
	if err != nil {
		return "", err
	}
	match := moduleMajor.FindSubmatch(mod)
	if match == nil {
		return "", errors.New("go.mod: the module path has no major version suffix")
	}
	return filepath.Join(repo, "app", "contract", string(match[1])+".txt"), nil
}

// Lines returns the facts in the contract file, without comments or blank lines.
func Lines(repo string) ([]string, error) {
	path, err := Path(repo)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path) // #nosec G304 -- the contract file beside the module, named by a test.
	if err != nil {
		return nil, err
	}
	var lines []string
	for line := range strings.Lines(string(data)) {
		line = strings.TrimRight(line, "\r\n")
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return lines, nil
}

// Check compares the contract lines of the given kinds with got, the lines the
// code produces. The error names every line to add or remove, and every removal
// entry for a fact the code still has.
func Check(repo string, got []string, kinds ...string) error {
	lines, err := Lines(repo)
	if err != nil {
		return err
	}
	var want, stale []string
	for _, line := range lines {
		if kind, _, _ := strings.Cut(line, " "); slices.Contains(kinds, kind) {
			want = append(want, line)
		} else if fact, ok := Removed(line); ok {
			if kind, _, _ := strings.Cut(fact, " "); slices.Contains(kinds, kind) && stillHas(got, fact) {
				stale = append(stale, line)
			}
		}
	}
	add := missing(got, want)
	remove := missing(want, got)
	if len(add) == 0 && len(remove) == 0 && len(stale) == 0 {
		return nil
	}
	path, err := Path(repo)
	if err != nil {
		return err
	}
	var msg strings.Builder
	fmt.Fprintf(&msg, "%s doesn't match the code.\n", path)
	if len(add) > 0 {
		fmt.Fprintf(&msg, "Add these lines, keeping the file sorted:\n%s\n", strings.Join(add, "\n"))
	}
	if len(remove) > 0 {
		fmt.Fprintf(&msg, "Remove these lines:\n%s\n", strings.Join(remove, "\n"))
	}
	if len(stale) > 0 {
		fmt.Fprintf(&msg, "These entries say something was removed that the code still has:\n%s\n", strings.Join(stale, "\n"))
	}
	msg.WriteString("Adding a line is fine. Removing a line that a stable release shipped is a breaking change.")
	return errors.New(msg.String())
}

// missing returns the sorted, distinct lines of from that aren't in other.
func missing(from, other []string) []string {
	have := make(map[string]bool, len(other))
	for _, line := range other {
		have[line] = true
	}
	var out []string
	for _, line := range from {
		if !have[line] {
			out = append(out, line)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
