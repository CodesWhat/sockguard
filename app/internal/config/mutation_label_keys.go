package config

import (
	"fmt"
	"maps"
	"slices"
)

// restoreMutationLabelKeys puts the original letter case back on
// mutations.rules[].inject_labels.labels keys. Docker label names are
// case-sensitive, so Owner.Id must not be injected as owner.id.
//
// Two names that differ only in case are two labels. Viper kept one of them, so
// the strict decode never saw the other's value, and this checks every value
// the way that decode does. The error names the label, never its value.
func restoreMutationLabelKeys(cfg *Config, raw map[string]any) error {
	rules := asEntries(valueAtConfigPath(raw, "mutations.rules"))
	if len(rules) != len(cfg.Mutations.Rules) {
		return nil
	}
	for i := range cfg.Mutations.Rules {
		inject := cfg.Mutations.Rules[i].InjectLabels
		if inject == nil || len(inject.Labels) == 0 {
			continue
		}
		written, _ := stringKeyed(rawKey(rawMap(rawKey(rawMap(rules[i]), "inject_labels")), "labels"))
		if len(written) == 0 {
			continue
		}
		labels := make(map[string]string, len(written))
		for _, key := range slices.Sorted(maps.Keys(written)) {
			// A null value decodes as "".
			text, ok := written[key].(string)
			if !ok && written[key] != nil {
				return fmt.Errorf("decode mutations config: mutations.rules[%d].inject_labels.labels[%q] must be a string", i, key)
			}
			labels[key] = text
		}
		inject.Labels = labels
	}
	return nil
}
