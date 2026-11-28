package visibility

import (
	"errors"
	"strings"
)

var errSwarmLabelScope = errors.New("swarm label selectors cannot be combined with the required visibility scope")

func isSwarmLabelCollection(path string) bool {
	switch path {
	case "/services", "/tasks", "/secrets", "/configs", "/nodes":
		return true
	default:
		return false
	}
}

// swarmLabelFilters intersects each managed policy selector with any client
// narrowing before forwarding it to Swarm's label map. An exact value implies
// presence. Different exact values for a key cannot hold simultaneously.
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

	merged := make([]string, 0, len(client)+len(required))
	for _, filter := range client {
		key, value, _ := strings.Cut(filter, "=")
		if normalized := strings.TrimSuffix(strings.TrimSpace(key), "!"); normalized != key {
			if _, managed := byKey[normalized]; managed {
				return nil, nil, errSwarmLabelScope
			}
		}
		index, managed := byKey[key]
		if !managed {
			merged = append(merged, filter)
			continue
		}
		// Swarm treats both a bare key and an empty value as presence.
		if value == "" {
			continue
		}
		if previous := required[index]; previous.hasValue && previous.value != value {
			return nil, nil, errSwarmLabelScope
		}
		required[index] = compiledSelector{key: key, value: value, hasValue: true}
	}

	injected := make([]string, 0, len(required))
	for _, selector := range required {
		value := selector.key
		if selector.hasValue {
			value += "=" + selector.value
		}
		injected = append(injected, value)
	}
	return append(merged, injected...), injected, nil
}
