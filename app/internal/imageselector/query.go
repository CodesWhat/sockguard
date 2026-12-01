package imageselector

import (
	"fmt"
	"net/url"
	"strings"
)

const maxReferences = 256

type Field struct {
	Key   string
	Value string
}

type Query []Field

// Parse retains field order and exact key spelling while following
// net/url.ParseQuery's decoding and validation rules.
func Parse(rawQuery string) (Query, error) {
	query := make(Query, 0)
	for rawQuery != "" {
		field := rawQuery
		if before, after, found := strings.Cut(rawQuery, "&"); found {
			field = before
			rawQuery = after
		} else {
			rawQuery = ""
		}
		if strings.Contains(field, ";") {
			return nil, fmt.Errorf("invalid semicolon separator in query")
		}
		if field == "" {
			continue
		}

		rawKey, rawValue, _ := strings.Cut(field, "=")
		key, err := url.QueryUnescape(rawKey)
		if err != nil {
			return nil, err
		}
		value, err := url.QueryUnescape(rawValue)
		if err != nil {
			return nil, err
		}
		query = append(query, Field{Key: key, Value: value})
	}
	return query, nil
}

// Values groups the fields by their exact key spelling, keeping arrival order
// within each key: the url.Values url.ParseQuery would return for the same
// query.
func (q Query) Values() url.Values {
	values := make(url.Values, len(q))
	for _, field := range q {
		values[field.Key] = append(values[field.Key], field.Value)
	}
	return values
}

// References returns the non-empty values for key in arrival order. Matching
// follows the case-insensitive decoder used by Podman's image batch handlers.
// The work bound applies before exact duplicate values are coalesced.
func (q Query) References(key string) ([]string, error) {
	identifiers := make([]string, 0)
	for _, field := range q {
		if strings.EqualFold(field.Key, key) {
			identifiers = append(identifiers, field.Value)
		}
	}
	if len(identifiers) > maxReferences {
		return nil, fmt.Errorf("selected images exceeds %d image reference limit", maxReferences)
	}

	unique := make([]string, 0, len(identifiers))
	seen := make(map[string]struct{}, len(identifiers))
	for _, identifier := range identifiers {
		if identifier == "" {
			return nil, fmt.Errorf("%s contains an empty image reference", key)
		}
		if _, duplicate := seen[identifier]; duplicate {
			continue
		}
		seen[identifier] = struct{}{}
		unique = append(unique, identifier)
	}
	return unique, nil
}

// Rewrite returns the query string with the value of every field whose key
// matches key (case-insensitively, like References) replaced by replace(value).
// Every other field keeps its key and value and its position. replace returns
// ok=false to refuse the whole rewrite.
func (q Query) Rewrite(key string, replace func(string) (string, bool)) (string, bool) {
	var b strings.Builder
	for i, field := range q {
		value := field.Value
		if strings.EqualFold(field.Key, key) {
			var ok bool
			if value, ok = replace(value); !ok {
				return "", false
			}
		}
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(url.QueryEscape(field.Key))
		b.WriteByte('=')
		b.WriteString(url.QueryEscape(value))
	}
	return b.String(), true
}
