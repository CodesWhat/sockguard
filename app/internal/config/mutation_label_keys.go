package config

import (
	"fmt"
	"maps"
	"slices"
)

// restoreMutationLabelKeys puts the original letter case back on
// mutations.rules[].inject_labels.labels keys and
// mutations.rules[].set_container_fields.log_config.config option names. Both
// are case-sensitive to Docker, so Owner.Id must not be injected as owner.id.
//
// Two names that differ only in case are two names. Viper kept one of them, so
// the strict decode never saw the other's value, and this checks every value
// the way that decode does. The error names the key, never its value.
func restoreMutationLabelKeys(cfg *Config, raw map[string]any) error {
	rules := asEntries(valueAtConfigPath(raw, "mutations.rules"))
	if len(rules) != len(cfg.Mutations.Rules) {
		return nil
	}
	for i := range cfg.Mutations.Rules {
		rule := rawMap(rules[i])
		prefix := fmt.Sprintf("mutations.rules[%d]", i)
		if inject := cfg.Mutations.Rules[i].InjectLabels; inject != nil {
			labels, err := restoreStringMap(inject.Labels, rawKey(rawMap(rawKey(rule, "inject_labels")), "labels"), prefix+".inject_labels.labels")
			if err != nil {
				return err
			}
			inject.Labels = labels
		}
		if set := cfg.Mutations.Rules[i].SetContainerFields; set != nil && set.LogConfig != nil {
			logConfig := rawMap(rawKey(rawMap(rawKey(rule, "set_container_fields")), "log_config"))
			options, err := restoreStringMap(set.LogConfig.Config, rawKey(logConfig, "config"), prefix+".set_container_fields.log_config.config")
			if err != nil {
				return err
			}
			set.LogConfig.Config = options
		}
	}
	return nil
}

// restoreStringMap rebuilds decoded from the raw YAML map, keeping its keys as
// written. decoded is returned as is when either side has no entries.
func restoreStringMap(decoded map[string]string, raw any, path string) (map[string]string, error) {
	written, _ := stringKeyed(raw)
	if len(decoded) == 0 || len(written) == 0 {
		return decoded, nil
	}
	out := make(map[string]string, len(written))
	for _, key := range slices.Sorted(maps.Keys(written)) {
		// A null value decodes as "".
		text, ok := written[key].(string)
		if !ok && written[key] != nil {
			return nil, fmt.Errorf("decode mutations config: %s[%q] must be a string", path, key)
		}
		out[key] = text
	}
	return out, nil
}
