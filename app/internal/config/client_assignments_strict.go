package config

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
)

// clientAssignmentLists are the lists under clients that map a client to a
// profile. A selector that goes missing from one of their entries widens what
// the entry matches, so unlike most of the schema they refuse keys they don't
// know. emptySelectors also refuses a list that is written but empty, for the
// lists whose selector fields are ANDed together.
var clientAssignmentLists = []struct {
	key            string
	entry          reflect.Type
	emptySelectors bool
}{
	{"source_ip_profiles", reflect.TypeFor[ClientSourceIPProfileAssignmentConfig](), false},
	{"client_certificate_profiles", reflect.TypeFor[ClientCertificateProfileAssignmentConfig](), true},
	{"unix_peer_profiles", reflect.TypeFor[ClientUnixPeerProfileAssignmentConfig](), true},
	{"header_credential_profiles", reflect.TypeFor[ClientHeaderCredentialProfileConfig](), false},
}

// checkClientAssignmentsStrict checks the entries of clientAssignmentLists in
// the decoded YAML document. It reads the document itself because the decoded
// config can't tell a null or empty selector from an omitted one, and Viper's
// merged settings drop nulls and empty maps.
func checkClientAssignmentsStrict(raw map[string]any) error {
	var errs []error
	for _, list := range clientAssignmentLists {
		path := "clients." + list.key
		values, dotted := valuesAtConfigPath(raw, strings.Split(path, "."))
		for _, key := range dotted {
			errs = append(errs, fmt.Errorf("%s: dotted key %q isn't supported here; write the entries as a YAML list", path, key))
		}
		for _, value := range values {
			errs = append(errs, checkStrictEntries(path, value, list.entry, list.emptySelectors)...)
		}
	}
	return errors.Join(errs...)
}

// valuesAtConfigPath returns every value raw writes at segs, in any letter case
// and with dotted keys. dotted lists the keys that reach past segs into an entry
// (clients.unix_peer_profiles.uids). Viper keeps or drops those depending on map
// order, so the same file can load with or without the selector.
func valuesAtConfigPath(raw any, segs []string) (found []any, dotted []string) {
	fields, _ := stringKeyed(raw)
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		parts := strings.Split(strings.ToLower(key), ".")
		n := min(len(parts), len(segs))
		if !slices.Equal(parts[:n], segs[:n]) {
			continue
		}
		switch {
		case len(parts) > len(segs):
			dotted = append(dotted, key)
		case len(parts) == len(segs):
			found = append(found, fields[key])
		default:
			values, keys := valuesAtConfigPath(fields[key], segs[n:])
			found = append(found, values...)
			dotted = append(dotted, keys...)
		}
	}
	return found, dotted
}

// checkStrictEntries checks value, a list of entry structs or the single map the
// weak decoder accepts in its place. Anything else is left for the decoder.
func checkStrictEntries(path string, value any, entry reflect.Type, emptySelectors bool) []error {
	items, ok := value.([]any)
	if !ok {
		items = []any{value}
	}
	var errs []error
	for i, item := range items {
		fields, _ := stringKeyed(item)
		at := fmt.Sprintf("%s[%d]", path, i)
		for _, key := range slices.Sorted(maps.Keys(fields)) {
			field, known := configField(entry, key)
			switch {
			case !known:
				errs = append(errs, fmt.Errorf("%s: unknown key %q; remove it or fix its spelling", at, key))
			case field.Type.Kind() != reflect.Slice:
			case field.Type.Elem().Kind() == reflect.Struct:
				name, _ := mapstructureTag(field)
				errs = append(errs, checkStrictEntries(at+"."+name, fields[key], field.Type.Elem(), emptySelectors)...)
			case emptySelectors && isEmptyConfigValue(fields[key]):
				errs = append(errs, fmt.Errorf("%s: %q is empty; remove the key or give it a value", at, key))
			}
		}
	}
	return errs
}

// configField returns the field of t that key binds, matching case the way the
// decoder does.
func configField(t reflect.Type, key string) (reflect.StructField, bool) {
	for i := range t.NumField() {
		field := t.Field(i)
		if name, _ := mapstructureTag(field); field.IsExported() && strings.EqualFold(name, key) {
			return field, true
		}
	}
	return reflect.StructField{}, false
}

// stringKeyed returns value as a map, including the map[any]any that YAML
// produces for a mapping with a key that isn't a string.
func stringKeyed(value any) (map[string]any, bool) {
	switch object := value.(type) {
	case map[string]any:
		return object, true
	case map[any]any:
		fields := make(map[string]any, len(object))
		for key, child := range object {
			fields[fmt.Sprint(key)] = child
		}
		return fields, true
	}
	return nil, false
}

// isEmptyConfigValue reports whether the decoder reads value as an empty list.
func isEmptyConfigValue(value any) bool {
	switch v := value.(type) {
	case nil:
		return true
	case string:
		return v == ""
	case []any:
		return len(v) == 0
	}
	fields, ok := stringKeyed(value)
	return ok && len(fields) == 0
}
