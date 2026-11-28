package visibility

import (
	"errors"
	"strings"
)

var errSwarmLabelScope = errors.New("visibility policy has contradictory Swarm label selectors")

func isSwarmLabelCollection(path string) bool {
	switch path {
	case "/services", "/tasks", "/secrets", "/configs", "/nodes":
		return true
	default:
		return false
	}
}

// swarmLabelFilters prepares the effective selectors for Swarm's label map.
// An exact value implies presence. Different exact values for a key cannot
// hold simultaneously, so the caller must refuse the read.
func swarmLabelFilters(client []string, selectors []compiledSelector) ([]string, []string, error) {
	required := make([]compiledSelector, 0, len(selectors))
	byKey := make(map[string]int, len(selectors))
	for _, selector := range selectors {
		index, exists := byKey[selector.key]
		if !exists {
			byKey[selector.key] = len(required)
			required = append(required, selector)
			continue
		}
		if !selector.hasValue {
			continue
		}
		if previous := required[index]; previous.hasValue && previous.value != selector.value {
			return nil, nil, errSwarmLabelScope
		}
		required[index] = selector
	}

	injected := make([]string, 0, len(required))
	for _, selector := range required {
		value := selector.key
		if selector.hasValue {
			value += "=" + selector.value
		}
		injected = append(injected, value)
	}

	merged := make([]string, 0, len(client)+len(injected))
	for _, value := range client {
		// Moby splits on the first "=" and uses the literal key.
		key, _, _ := strings.Cut(value, "=")
		if _, managed := byKey[key]; !managed {
			merged = append(merged, value)
		}
	}
	return append(merged, injected...), injected, nil
}
