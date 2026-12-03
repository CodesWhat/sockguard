package config

import (
	"fmt"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// checkHeaderCredentialExpiryScalars validates each credential's expires value
// as written in the YAML source. By the time Viper has decoded the document an
// unquoted `expires: 2027-04-15` has already become a time.Time at midnight UTC,
// which is indistinguishable from a full RFC 3339 timestamp, so the offset the
// operator never wrote would be invented for them. The raw scalar is the only
// place that difference is still visible. A value that is not an RFC 3339 time
// with an explicit offset is refused, quoted or not.
//
// A document that does not parse, or that does not have the expected shape, is
// left to the normal load path to report.
func checkHeaderCredentialExpiryScalars(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil
	}
	root := &doc
	if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	profiles := yamlMapValue(yamlMapValue(root, "clients"), "header_credential_profiles")
	if profiles == nil || profiles.Kind != yaml.SequenceNode {
		return nil
	}
	for i, entry := range profiles.Content {
		creds := yamlMapValue(entry, "credentials")
		if creds == nil || creds.Kind != yaml.SequenceNode {
			continue
		}
		for j, cred := range creds.Content {
			expires := yamlMapValue(cred, "expires")
			if expires == nil || expires.Kind != yaml.ScalarNode || expires.Tag == "!!null" {
				continue
			}
			if _, err := time.Parse(time.RFC3339, expires.Value); err != nil {
				return fmt.Errorf("clients.header_credential_profiles[%d].credentials[%d].expires must be an RFC 3339 time with an explicit offset such as \"2027-04-15T00:00:00Z\" (a bare date or a time without an offset is not accepted)", i, j)
			}
		}
	}
	return nil
}

// yamlMapValue returns the value node for key in a mapping node, matching the
// key case-insensitively the way Viper does. It follows an alias and returns nil
// when node is not a mapping or the key is absent.
func yamlMapValue(node *yaml.Node, key string) *yaml.Node {
	if node != nil && node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if strings.EqualFold(node.Content[i].Value, key) {
			v := node.Content[i+1]
			if v.Kind == yaml.AliasNode {
				v = v.Alias
			}
			return v
		}
	}
	return nil
}
