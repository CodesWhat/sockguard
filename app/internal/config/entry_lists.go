package config

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// entryListPaths are the lists of entries that Viper can key: every list of
// structs that Config reaches without passing through another list. mapPaths
// are the map fields it reaches the same way. Viper flattens a map written in
// place of either into keys of its own, and then a dotted key, a SOCKGUARD_*
// variable or a dot in a map key applied or not depending on map order. Nothing
// inside a list is ever keyed.
var entryListPaths, entryTypes, mapPaths = configPaths(reflect.TypeFor[Config](), "")

// strictEntryList is left as written. The strict mutations decode already
// refuses a map in its place.
const strictEntryList = "mutations.rules"

// strictBlocks are decoded a second time, by strict decodes that don't see a
// key written as a dotted path: it dropped mutation rules and let a misspelled
// approvals key through.
var strictBlocks = []string{"approvals", "mutations"}

// configPaths returns those paths under t, and the entry type of each list.
func configPaths(t reflect.Type, prefix string) (lists []string, entries map[string]reflect.Type, fields []string) {
	entries = map[string]reflect.Type{}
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
			nestedLists, nestedEntries, nestedFields := configPaths(kind, path)
			lists = append(lists, nestedLists...)
			maps.Copy(entries, nestedEntries)
			fields = append(fields, nestedFields...)
		case kind.Kind() == reflect.Slice && kind.Elem().Kind() == reflect.Struct:
			lists = append(lists, path)
			entries[path] = kind.Elem()
		case kind.Kind() == reflect.Map:
			fields = append(fields, path)
		}
	}
	return lists, entries, fields
}

// entryListHolding returns the entry list or map field that the dotted config
// key reaches into, if it does.
func entryListHolding(key string) (string, bool) {
	for _, path := range slices.Concat(entryListPaths, mapPaths) {
		if strings.HasPrefix(key, path+".") {
			return path, true
		}
	}
	return "", false
}

// checkEntryLists refuses what raw, the decoded YAML document, may not do with
// its lists, map fields and strict blocks. Run it before wrapSingleEntries.
func checkEntryLists(raw map[string]any) error {
	var errs []error
	for _, block := range strictBlocks {
		_, dotted := valuesAtConfigPath(raw, []string{block})
		for _, key := range dotted {
			errs = append(errs, fmt.Errorf("%s: dotted key %q isn't supported here; nest the keys under %s", block, key, block))
		}
	}
	for _, path := range mapPaths {
		values, dotted := valuesAtConfigPath(raw, strings.Split(path, "."))
		for _, key := range dotted {
			errs = append(errs, fmt.Errorf("%s: dotted key %q isn't supported here; nest the names under %s", path, key, path))
		}
		errs = append(errs, checkWrittenOnce(path, values))
		for _, value := range values {
			errs = append(errs, checkMapKeyCase(path, value.value)...)
		}
	}
	for _, path := range entryListPaths {
		values, dotted := valuesAtConfigPath(raw, strings.Split(path, "."))
		errs = append(errs, checkWrittenOnce(path, values))
		for _, value := range values {
			errs = append(errs, checkNestedLists(path, value.value, entryTypes[path])...)
		}
		if path == strictEntryList {
			continue
		}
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
			if _, single := stringKeyed(value.value); single {
				errs = append(errs, checkDottedEntryKeys(path+"[0]", value.value, entryTypes[path])...)
			}
		}
	}
	return errors.Join(append(errs, checkClientAssignmentsStrict(raw))...)
}

// checkWrittenOnce refuses a list or map written under two spellings. The
// decoder took one of them, not always the same one, and the case of its keys
// could then be restored from the other.
func checkWrittenOnce(at string, values []configValue) error {
	if len(values) < 2 {
		return nil
	}
	spellings := make([]string, len(values))
	for i, value := range values {
		keys := make([]string, len(value.keys))
		for j, key := range value.keys {
			keys[j] = strconv.Quote(key)
		}
		spellings[i] = strings.Join(keys, " > ")
	}
	return fmt.Errorf("%s: written more than once, as %s; keep one of them", at, strings.Join(spellings, " and "))
}

// checkNestedLists is checkWrittenOnce for the lists inside the entries of
// value. A dotted key inside an entry is never read, so it isn't a spelling.
func checkNestedLists(at string, value any, entry reflect.Type) []error {
	paths, types, _ := configPaths(entry, "")
	var errs []error
	for i, item := range asEntries(value) {
		for _, path := range paths {
			values, _ := valuesAtConfigPath(item, strings.Split(path, "."))
			values = slices.DeleteFunc(values, func(v configValue) bool {
				return slices.ContainsFunc(v.keys, func(key string) bool { return strings.Contains(key, ".") })
			})
			nested := fmt.Sprintf("%s[%d].%s", at, i, path)
			errs = append(errs, checkWrittenOnce(nested, values))
			for _, value := range values {
				errs = append(errs, checkNestedLists(nested, value.value, types[path])...)
			}
		}
	}
	return errs
}

// checkMapKeyCase refuses two keys of a map field that differ only in case.
// Viper lowercases them, so one value silently replaced the other. It names
// the keys only: the values can be secrets.
func checkMapKeyCase(at string, value any) []error {
	fields, _ := stringKeyed(value)
	seen := map[string]string{}
	var errs []error
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		lower := strings.ToLower(key)
		if first, ok := seen[lower]; ok {
			errs = append(errs, fmt.Errorf("%s: %q and %q differ only in letter case; keep one of them", at, first, key))
			continue
		}
		seen[lower] = key
	}
	return errs
}

// asEntries reads value the way the weak decoder reads a list of entries.
func asEntries(value any) []any {
	if _, single := stringKeyed(value); single {
		return []any{value}
	}
	items, _ := value.([]any)
	return items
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

// wrapSingleEntries rewrites an entry list or a map field that raw writes as
// one map into a list of one, which the decoder reads the same way and Viper
// doesn't flatten.
func wrapSingleEntries(raw map[string]any) {
	for _, path := range entryListPaths {
		if path != strictEntryList {
			wrapMapAtConfigPath(raw, strings.Split(path, "."))
		}
	}
	wrapMapFields(raw)
}

// wrapMapFields is wrapSingleEntries for the map fields alone.
func wrapMapFields(raw map[string]any) {
	for _, path := range mapPaths {
		wrapMapAtConfigPath(raw, strings.Split(path, "."))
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

// configValue is one place raw writes a config path, and the keys it took.
type configValue struct {
	value any
	keys  []string
}

// valuesAtConfigPath returns every value raw writes at segs, in any letter case
// and with dotted keys. dotted lists the keys that reach past segs
// (clients.unix_peer_profiles.uids). Viper keeps or drops those depending on map
// order, so the same file can load with or without what they set.
func valuesAtConfigPath(raw any, segs []string) (found []configValue, dotted []string) {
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
			found = append(found, configValue{fields[key], []string{key}})
		default:
			values, keys := valuesAtConfigPath(fields[key], segs[n:])
			for _, value := range values {
				found = append(found, configValue{value.value, append([]string{key}, value.keys...)})
			}
			dotted = append(dotted, keys...)
		}
	}
	return found, dotted
}

// valueAtConfigPath returns what raw writes at path. checkEntryLists refuses a
// list written twice, so for a list there's at most one place.
func valueAtConfigPath(raw any, path string) any {
	values, _ := valuesAtConfigPath(raw, strings.Split(path, "."))
	if len(values) == 0 {
		return nil
	}
	return values[0].value
}
