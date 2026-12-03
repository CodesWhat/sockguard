package config

import (
	"fmt"
	"strings"

	"github.com/spf13/viper"
	"go.yaml.in/yaml/v3"
)

// newConfigViper returns a Viper whose YAML decoder keeps timestamps as the
// text the operator wrote.
//
// The stock decoder turns an unquoted `expires: 2027-04-15` into a time.Time at
// midnight UTC, which cannot be told apart from a full RFC 3339 timestamp once it
// reaches the config structs, so an offset the operator never wrote would be
// invented for them. Doing the conversion here, at the one place every route goes
// through (the file, a byte body, merge keys, anchors, dotted keys), means a
// field that holds a date is always validated against what was typed rather than
// against what the YAML library made of it.
func newConfigViper() *viper.Viper {
	return viper.NewWithOptions(viper.WithDecoderRegistry(configDecoderRegistry{base: viper.NewCodecRegistry()}))
}

// configDecoderRegistry serves the timestamp-preserving decoder for YAML and
// leaves every other format to Viper's own registry.
type configDecoderRegistry struct {
	base viper.DecoderRegistry
}

func (r configDecoderRegistry) Decoder(format string) (viper.Decoder, error) {
	switch strings.ToLower(format) {
	case "yaml", "yml":
		return verbatimTimestampYAML{}, nil
	}
	return r.base.Decoder(format)
}

type verbatimTimestampYAML struct{}

func (verbatimTimestampYAML) Decode(b []byte, v map[string]any) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return err
	}
	if doc.Kind == 0 {
		return nil
	}
	retagTimestampsAsStrings(&doc)
	if err := doc.Decode(&v); err != nil {
		return fmt.Errorf("decode config: %w", err)
	}
	return nil
}

// retagTimestampsAsStrings marks every scalar the YAML library would resolve to
// a timestamp as a plain string instead. The quoting style is set as well,
// because the decoder only skips type resolution for a scalar that is written
// as a string. Aliases are left alone: they point at a node this walk reaches
// through its anchor, so an anchored value and every use of it agree.
func retagTimestampsAsStrings(n *yaml.Node) {
	if n.Kind == yaml.ScalarNode && n.ShortTag() == "!!timestamp" {
		n.Tag = "!!str"
		n.Style |= yaml.DoubleQuotedStyle
	}
	for _, child := range n.Content {
		retagTimestampsAsStrings(child)
	}
}
