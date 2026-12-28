package config

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"strings"
	"time"

	mapstructure "github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"
	"go.yaml.in/yaml/v3"
)

// A header credential's expires is an RFC 3339 string, and the strict check on
// it has to see the text the operator typed. YAML turns an unquoted
// 2027-04-15 into a timestamp, and a decoder that formats that back out hands
// the check midnight UTC with a full offset, a value the operator never wrote.
//
// Rather than change how the whole document decodes, this pass touches only the
// expires scalars under clients.header_credential_profiles[*].credentials[*].
// It finds them in the parsed YAML tree (following aliases, merge keys, dotted
// keys, and a single map written where a list is expected, the same ways Viper
// does) and tags those scalars as strings in a temporary copy. The credential subtree
// is taken from that copy, while all other fields keep the ordinary decoding
// of the original document.

var errMalformedExpiryTimestamp = errors.New("clients.header_credential_profiles: a credential's expires is tagged !!timestamp but is not a valid timestamp; write it as an RFC 3339 string such as \"2027-04-15T00:00:00Z\"")

// sourceHeaderCredentialExpiry returns data with every header credential
// expires timestamp rewritten as the string the operator wrote. It returns data
// itself when there is nothing to rewrite or when data is not YAML that parses,
// in which case the caller's own decode reports the error as it always has.
func sourceHeaderCredentialExpiry(data []byte) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil || doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return data, nil
	}
	changed := false
	var failure error
	err := forEachExpiryScalar(doc.Content[0], func(n *yaml.Node) {
		if n.ShortTag() != "!!timestamp" {
			return
		}
		if n.Style&yaml.TaggedStyle != 0 {
			// An explicit tag is the operator asserting a timestamp. A value
			// that is not one is refused, never quietly retagged as text.
			var t time.Time
			if err := n.Decode(&t); err != nil {
				failure = errMalformedExpiryTimestamp
				return
			}
		}
		n.Tag = "!!str"
		n.Style = yaml.DoubleQuotedStyle
		changed = true
	})
	if err != nil {
		return nil, err
	}
	if failure != nil {
		return nil, failure
	}
	if !changed {
		return data, nil
	}
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// decodeConfigYAML takes expiry values from the rewrite and all other values
// from the original decode. YAML anchors and merges can make one scalar
// serve both an expiry and an unrelated field.
func decodeConfigYAML(data []byte) (map[string]any, error) {
	readable, err := sourceHeaderCredentialExpiry(data)
	if err != nil {
		return nil, err
	}
	codec, err := viper.NewCodecRegistry().Decoder("yaml")
	if err != nil {
		return nil, err
	}
	raw := make(map[string]any)
	if err := codec.Decode(data, raw); err != nil {
		return nil, err
	}
	if err := checkSingleDocument(data); err != nil {
		return nil, err
	}
	if bytes.Equal(data, readable) {
		return raw, nil
	}

	rewritten := make(map[string]any)
	if err := codec.Decode(readable, rewritten); err != nil {
		return nil, err
	}
	copyConfigExpiryValues(raw, rewritten, "clients.header_credential_profiles.credentials.expires")
	return raw, nil
}

// The two trees decode the same document. They differ only in how timestamp
// scalars are represented. Follow the same nested or dotted keys in both.
func copyConfigExpiryValues(original, rewritten any, path string) {
	switch values := original.(type) {
	case []any:
		updated, ok := rewritten.([]any)
		if !ok || len(values) != len(updated) {
			return
		}
		for i, value := range values {
			copyConfigExpiryValues(value, updated[i], path)
		}
	case map[string]any:
		updated, ok := rewritten.(map[string]any)
		if !ok {
			return
		}
		for key, value := range values {
			next, exists := updated[key]
			if !exists {
				continue
			}
			lower := strings.ToLower(key)
			if lower == path {
				values[key] = next
			} else if rest, valid := strings.CutPrefix(path, lower+"."); valid {
				copyConfigExpiryValues(value, next, rest)
			}
		}
	}
}

// forEachExpiryScalar calls fn on the scalar expiry values in the profile and
// credential lists. A single mapping is also accepted in each list position.
func forEachExpiryScalar(root *yaml.Node, fn func(*yaml.Node)) error {
	nodes := []*yaml.Node{root}
	for _, path := range [][]string{{"clients", "header_credential_profiles"}, {"credentials"}} {
		matches, err := yamlPath(nodes, path)
		if err != nil {
			return err
		}
		nodes = nil
		for _, match := range matches {
			nodes = append(nodes, yamlItems(match)...)
		}
	}
	expires, err := yamlPath(nodes, []string{"expires"})
	if err != nil {
		return err
	}
	for _, value := range expires {
		if scalar := resolveYAMLAlias(value); scalar != nil && scalar.Kind == yaml.ScalarNode {
			fn(scalar)
		}
	}
	return nil
}

// yamlItems returns the elements of a sequence, or the node itself when it is a
// mapping: Viper's decoder accepts a single map where a list is expected.
func yamlItems(n *yaml.Node) []*yaml.Node {
	n = resolveYAMLAlias(n)
	if n == nil {
		return nil
	}
	switch n.Kind {
	case yaml.SequenceNode:
		return n.Content
	case yaml.MappingNode:
		return []*yaml.Node{n}
	}
	return nil
}

func resolveYAMLAlias(n *yaml.Node) *yaml.Node {
	for depth := 0; n != nil && n.Kind == yaml.AliasNode; depth++ {
		if depth > 64 {
			return nil
		}
		n = n.Alias
	}
	return n
}

// yamlPath returns every value reached by following segs through mappings. Keys
// compare case-insensitively and a key may itself be dotted
// (clients.header_credential_profiles), both of which Viper accepts. Local keys
// override merged keys, and earlier merge sources override later ones.
func yamlPath(roots []*yaml.Node, segs []string) ([]*yaml.Node, error) {
	type position struct {
		node   *yaml.Node
		offset int
	}
	type match struct {
		value *yaml.Node
		end   int
	}
	// Cache shared merge sources. A nil entry marks a lookup still in progress.
	memo := make(map[position]map[string]match)
	var effective func(*yaml.Node, int) (map[string]match, error)
	effective = func(n *yaml.Node, offset int) (map[string]match, error) {
		n = resolveYAMLAlias(n)
		if n == nil || n.Kind != yaml.MappingNode {
			return nil, nil
		}
		at := position{n, offset}
		if cached, seen := memo[at]; seen {
			if cached == nil {
				return nil, errors.New("config contains a cyclic YAML merge")
			}
			return cached, nil
		}
		memo[at] = nil
		matches := make(map[string]match)
		var merges []*yaml.Node
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, value := n.Content[i], n.Content[i+1]
			if key.ShortTag() == "!!merge" {
				merges = append(merges, yamlMergeSources(value)...)
				continue
			}
			parts := strings.Split(strings.ToLower(key.Value), ".")
			end := offset + len(parts)
			if end <= len(segs) && slices.Equal(parts, segs[offset:end]) {
				matches[key.Value] = match{value, end}
			}
		}
		for _, merged := range merges {
			inherited, err := effective(merged, offset)
			if err != nil {
				return nil, err
			}
			for key, entry := range inherited {
				if _, overridden := matches[key]; !overridden {
					matches[key] = entry
				}
			}
		}
		memo[at] = matches
		return matches, nil
	}
	visited := make(map[position]struct{})
	var found []*yaml.Node
	var visit func(*yaml.Node, int) error
	visit = func(n *yaml.Node, offset int) error {
		at := position{resolveYAMLAlias(n), offset}
		if _, seen := visited[at]; seen {
			return nil
		}
		visited[at] = struct{}{}
		matches, err := effective(at.node, offset)
		if err != nil {
			return err
		}
		for _, entry := range matches {
			if entry.end == len(segs) {
				found = append(found, entry.value)
			} else if err := visit(entry.value, entry.end); err != nil {
				return err
			}
		}
		return nil
	}
	for _, root := range roots {
		if err := visit(root, 0); err != nil {
			return nil, err
		}
	}
	return found, nil
}

// yamlMergeSources lists the mappings a merge key's value names: one mapping,
// an alias to one, or a sequence of either.
func yamlMergeSources(value *yaml.Node) []*yaml.Node {
	value = resolveYAMLAlias(value)
	if value == nil {
		return nil
	}
	switch value.Kind {
	case yaml.MappingNode:
		return []*yaml.Node{value}
	case yaml.SequenceNode:
		var sources []*yaml.Node
		for _, item := range value.Content {
			if item = resolveYAMLAlias(item); item != nil && item.Kind == yaml.MappingNode {
				sources = append(sources, item)
			}
		}
		return sources
	}
	return nil
}

// headerCredentialExpiryTracker records, while Viper decodes the document,
// which header credentials were written with expires: "". Presence can only be
// seen mid-decode: once the value is in the struct, an empty string reads the
// same as an omitted key, and omitted means the credential never expires.
//
// mapstructure decodes slice elements and struct fields in document order, so
// counting profile and credential structs as they arrive recovers each
// credential's position.
type headerCredentialExpiryTracker struct {
	profiles    int // header credential profile entries decoded so far
	credentials int // credentials decoded so far in the current entry
	empty       []headerCredentialPosition
}

type headerCredentialPosition struct{ profile, credential int }

func (t *headerCredentialExpiryTracker) decoderOption() viper.DecoderConfigOption {
	return func(c *mapstructure.DecoderConfig) {
		previous := c.DecodeHook
		c.DecodeHook = func(from, to reflect.Value) (any, error) {
			t.observe(from, to)
			if previous == nil {
				return from.Interface(), nil
			}
			return mapstructure.DecodeHookExec(previous, from, to)
		}
	}
}

func (t *headerCredentialExpiryTracker) observe(from, to reflect.Value) {
	switch to.Type() {
	case reflect.TypeFor[ClientHeaderCredentialProfileConfig]():
		t.profiles++
		t.credentials = 0
	case reflect.TypeFor[ClientHeaderCredentialConfig]():
		at := headerCredentialPosition{t.profiles - 1, t.credentials}
		t.credentials++
		fields, ok := from.Interface().(map[string]any)
		if !ok {
			return
		}
		for key, value := range fields {
			if text, isString := value.(string); isString && text == "" && strings.EqualFold(key, "expires") {
				t.empty = append(t.empty, at)
			}
		}
	}
}

// apply marks the credentials the tracker saw written with an empty expires.
func (t *headerCredentialExpiryTracker) apply(cfg *Config) {
	profiles := cfg.Clients.HeaderCredentialProfiles
	for _, at := range t.empty {
		if at.profile < len(profiles) && at.credential < len(profiles[at.profile].Credentials) {
			profiles[at.profile].Credentials[at.credential].expiresWrittenEmpty = true
		}
	}
}
