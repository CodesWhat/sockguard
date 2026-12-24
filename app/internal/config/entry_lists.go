package config

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
)

// entryListPaths are the lists of entries that Viper can key: every list of
// structs that Config reaches without passing through another list. Viper
// flattens a map written in place of one, or a dotted key into one, into keys of
// its own, and a SOCKGUARD_* variable naming one of those applied or not
// depending on map order. A list inside an entry is never keyed.
var entryListPaths, entryTypes = structLists(reflect.TypeFor[Config](), "")

// strictEntryList is left as written. The strict mutations decode already
// refuses a map in its place, and reads nothing from a dotted key into it.
const strictEntryList = "mutations.rules"

// structLists returns those paths under t, and the entry type of each.
func structLists(t reflect.Type, prefix string) ([]string, map[string]reflect.Type) {
	var paths []string
	entries := map[string]reflect.Type{}
	for field := range t.Fields() {
		if !field.IsExported() {
			continue
		}
		name, squash := mapstructureTag(field)
		path := prefix
		if !squash {
			path = strings.TrimPrefix(prefix+"."+name, ".")
		}
		kind := field.Type
		if kind.Kind() == reflect.Pointer {
			kind = kind.Elem()
		}
		switch {
		case kind.Kind() == reflect.Struct:
			nested, types := structLists(kind, path)
			paths = append(paths, nested...)
			maps.Copy(entries, types)
		case kind.Kind() == reflect.Slice && kind.Elem().Kind() == reflect.Struct:
			paths = append(paths, path)
			entries[path] = kind.Elem()
		}
	}
	return paths, entries
}

// entryListHolding returns the entry list that the dotted config key reaches
// into, if it does.
func entryListHolding(key string) (string, bool) {
	for _, path := range entryListPaths {
		if strings.HasPrefix(key, path+".") {
			return path, true
		}
	}
	return "", false
}

// checkEntryLists refuses what raw, the decoded YAML document, may not do with
// its lists. Run it before wrapSingleEntries.
func checkEntryLists(raw map[string]any) error {
	var errs []error
	for _, path := range entryListPaths {
		if path == strictEntryList {
			continue
		}
		values, dotted := valuesAtConfigPath(raw, strings.Split(path, "."))
		for _, key := range dotted {
			errs = append(errs, fmt.Errorf("%s: dotted key %q isn't supported here; write the entries as a YAML list", path, key))
		}
		// The assignment lists refuse every unknown key, further down.
		if isClientAssignmentList(path) {
			continue
		}
		for _, value := range values {
			// An entry written as one map was flattened too, so a dotted
			// key inside it bound or not the same way.
			if _, single := stringKeyed(value); single {
				errs = append(errs, checkDottedEntryKeys(path+"[0]", value, entryTypes[path])...)
			}
		}
	}
	return errors.Join(append(errs, checkClientAssignmentsStrict(raw))...)
}

// checkDottedEntryKeys refuses a key in value, a map read as entry, that spells
// a path to one of its fields. Keys of a map field may hold dots.
func checkDottedEntryKeys(at string, value any, entry reflect.Type) []error {
	fields, _ := stringKeyed(value)
	var errs []error
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		head, _, dotted := strings.Cut(key, ".")
		field, known := configField(entry, head)
		if !known {
			continue
		}
		if dotted {
			errs = append(errs, fmt.Errorf("%s: unknown key %q; remove it or fix its spelling", at, key))
			continue
		}
		name, _ := mapstructureTag(field)
		kind := field.Type
		if kind.Kind() == reflect.Pointer {
			kind = kind.Elem()
		}
		switch {
		case kind.Kind() == reflect.Struct:
			errs = append(errs, checkDottedEntryKeys(at+"."+name, fields[key], kind)...)
		case kind.Kind() == reflect.Slice && kind.Elem().Kind() == reflect.Struct:
			// A map here is one entry. A list was never flattened.
			errs = append(errs, checkDottedEntryKeys(at+"."+name+"[0]", fields[key], kind.Elem())...)
		}
	}
	return errs
}

// wrapSingleEntries rewrites an entry list that raw writes as one map into a
// list of one, which the decoder reads the same way and Viper doesn't flatten.
func wrapSingleEntries(raw map[string]any) {
	for _, path := range entryListPaths {
		if path != strictEntryList {
			wrapMapAtConfigPath(raw, strings.Split(path, "."))
		}
	}
}

// wrapMapAtConfigPath wraps a non-empty map at segs in a list, following the
// spellings valuesAtConfigPath does. An empty one stays, so that it still reads
// as no entries.
func wrapMapAtConfigPath(fields map[string]any, segs []string) {
	for key, value := range fields {
		parts := strings.Split(strings.ToLower(key), ".")
		if len(parts) > len(segs) || !slices.Equal(parts, segs[:len(parts)]) {
			continue
		}
		object, ok := stringKeyed(value)
		switch {
		case !ok || len(object) == 0:
		case len(parts) == len(segs):
			fields[key] = []any{object}
		default:
			fields[key] = object
			wrapMapAtConfigPath(object, segs[len(parts):])
		}
	}
}

// valuesAtConfigPath returns every value raw writes at segs, in any letter case
// and with dotted keys. dotted lists the keys that reach past segs into an entry
// (clients.unix_peer_profiles.uids). Viper keeps or drops those depending on map
// order, so the same file can load with or without what they set.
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
