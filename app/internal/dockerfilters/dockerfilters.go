// Package dockerfilters decodes Docker's `filters` query parameter into one
// normalized shape so every middleware that rewrites filters (ownership's
// owner-label injection, visibility's label selectors) shares a single,
// audited decoder.
package dockerfilters

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Decode parses Docker's `filters` query parameter into a normalized
// map[string][]string. Docker's wire format for filters has two shapes in
// use:
//
//  1. map[string][]string — the modern encoding, e.g.
//     `{"label":["com.sockguard.owner=alice","status=running"]}`.
//     Negation (`label!=foo`) lives inside the string value, so it's
//     transparent to us — we don't need to parse the `!=` sentinel.
//
//  2. map[string]map[string]bool — the legacy encoding still accepted by
//     the Docker daemon, e.g.
//     `{"label":{"com.sockguard.owner=alice":true}}`. We flatten the
//     object's keys into a sorted []string so downstream code sees one
//     deterministic shape. Decode drops false-valued entries so the caller
//     does not mistake one for an active policy selector. Use DecodeSwarm
//     when rewriting Swarm collection filters, whose boolean semantics vary
//     by filter.
//
// Any other encoding returns an error: a filter type we don't know how to
// render safely is a fail-fast, not a silent drop, so a future Docker API
// extension surfaces here instead of silently skipping ownership or
// visibility checks.
//
// MaxEncodedBytes bounds the input before JSON parsing. Real Docker clients
// encode at most a handful of short filter terms; the request-header limit
// (1 MiB) is the only other bound, and parsing attacker-sized JSON on every
// list request is avoidable work.
const MaxEncodedBytes = 64 * 1024

func Decode(encoded string) (map[string][]string, error) {
	return decode(encoded, false)
}

// DecodeSwarm refuses false-valued legacy entries before selector rewriting.
// Swarm collection filters can read entries by map key or by boolean value.
// Converting false entries to array values, or dropping them, can change
// which resources the daemon returns.
func DecodeSwarm(encoded string) (map[string][]string, error) {
	return decode(encoded, true)
}

func decode(encoded string, rejectFalse bool) (map[string][]string, error) {
	filters := make(map[string][]string)
	if encoded == "" {
		return filters, nil
	}
	if len(encoded) > MaxEncodedBytes {
		return nil, fmt.Errorf("decode filters: parameter is %d bytes, exceeds %d byte limit", len(encoded), MaxEncodedBytes)
	}

	var raw map[string]any
	if err := json.Unmarshal([]byte(encoded), &raw); err != nil {
		return nil, fmt.Errorf("decode filters: %w", err)
	}

	for key, value := range raw {
		switch typed := value.(type) {
		case []any:
			values := make([]string, 0, len(typed))
			for _, item := range typed {
				str, ok := item.(string)
				if !ok {
					return nil, fmt.Errorf("decode filters: unexpected %s filter element type %T", key, item)
				}
				values = append(values, str)
			}
			filters[key] = values
		case map[string]any:
			values := make([]string, 0, len(typed))
			for item, enabled := range typed {
				boolEnabled, ok := enabled.(bool)
				if !ok {
					return nil, fmt.Errorf("decode filters: unexpected %s filter value type %T", key, enabled)
				}
				if !boolEnabled {
					if rejectFalse {
						return nil, errors.New("decode filters: Swarm collections require true values in legacy filter objects")
					}
					continue
				}
				values = append(values, item)
			}
			slices.Sort(values)
			filters[key] = values
		default:
			return nil, fmt.Errorf("decode filters: unexpected %s filter type %T", key, value)
		}
	}

	return filters, nil
}

// InvalidKeyError reports a filter key no Docker or Podman filter accepts.
type InvalidKeyError struct {
	Key string
}

func (e *InvalidKeyError) Error() string {
	return fmt.Sprintf("filter key %q is invalid: filter keys must not contain \"=\"", e.Key)
}

// CheckKeys refuses filter keys containing "=". No Docker or Podman filter is
// named that way, and Podman flattens query filters into "key=value" strings
// that its event filter splits again on the first "=", so a client key such as
// "label=name" would reach the daemon as an extra value of the "label" filter.
// Decoding is where this has to be decided: both the ownership and visibility
// layers rewrite the filters they decode, and a key they do not recognize is
// otherwise passed through untouched. When several keys qualify the
// lexicographically smallest is reported, so the message is deterministic.
func CheckKeys(filters map[string][]string) error {
	var bad string
	found := false
	for key := range filters {
		if !strings.Contains(key, "=") {
			continue
		}
		if !found || key < bad {
			bad, found = key, true
		}
	}
	if found {
		return &InvalidKeyError{Key: bad}
	}
	return nil
}
