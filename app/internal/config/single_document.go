package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"

	"go.yaml.in/yaml/v3"
)

// yamlDocumentStartError is the parser's complaint about text that follows a
// finished document. It counts lines from 0, and leaves the line out for the
// first one.
var yamlDocumentStartError = regexp.MustCompile(`^yaml: (?:line (\d+): )?did not find expected <document start>$`)

// checkSingleDocument refuses content after data's first YAML document. The
// decode reads only that document, so anything after it, such as every key
// below a dedent from an indented first key, would be silently dropped. Empty
// documents (a trailing --- or ...) and comments are fine.
func checkSingleDocument(data []byte) error {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var first yaml.Node
	if err := decoder.Decode(&first); err != nil {
		// The caller's decode owns errors in the first document.
		return nil
	}
	for {
		var next yaml.Node
		err := decoder.Decode(&next)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			if match := yamlDocumentStartError.FindStringSubmatch(err.Error()); match != nil {
				line, _ := strconv.Atoi(match[1])
				return trailingContentError(fmt.Sprintf("line %d", line+1))
			}
			return trailingContentError(err.Error())
		}
		if content := next.Content[0]; content.Tag != "!!null" || content.Value != "" {
			return trailingContentError(fmt.Sprintf("line %d", content.Line))
		}
	}
}

func trailingContentError(where string) error {
	return fmt.Errorf("content after the first YAML document isn't read (%s); check for a leading space before an earlier key, or remove the second document", where)
}
