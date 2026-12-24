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

// checkKeySpellings refuses a setting that raw spells twice: two keys of one
// block that differ only in letter case, or a nested key beside a dotted key
// for the same setting. Viper kept one of them, not always the same one. It
// also refuses a dotted key that goes on past a setting (health.path.x), which
// replaced or missed the setting depending on map order. The same goes for a
// block left blank beside a dotted key into it, and for a block given a plain
// value. Keys that no setting binds, and the names inside a map field, are left
// alone.
func checkKeySpellings(raw map[string]any) error {
	check := keySpellings{written: map[string][][]string{}}
	check.block(raw, reflect.TypeFor[Config](), "", nil, false)
	check.checkHollow()
	for _, setting := range slices.Sorted(maps.Keys(check.written)) {
		check.compare(setting, check.written[setting])
	}
	return errors.Join(check.errs...)
}

type keySpellings struct {
	// written holds, for each setting outside a list entry, the keys that lead
	// to each place it's written.
	written map[string][][]string
	// hollow holds the blocks outside a list entry that are left blank, and
	// reached every setting written outside one, each with the last key to it.
	hollow, reached [][2]string
	errs            []error
}

// block checks fields, read as t. Viper never splits a dotted key inside a list
// entry, so those aren't spellings of anything there.
func (s *keySpellings) block(fields map[string]any, t reflect.Type, at string, keys []string, inEntry bool) {
	seen := map[string]string{}
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		segs := strings.Split(key, ".")
		if inEntry && len(segs) > 1 {
			continue
		}
		setting, kind, used := resolveSetting(t, segs)
		if used == 0 {
			continue
		}
		setting = strings.TrimPrefix(at+"."+setting, ".")
		listed := kind.Kind() == reflect.Map || kind.Kind() == reflect.Slice && kind.Elem().Kind() == reflect.Struct
		if used < len(segs) {
			// Past a list or map, checkEntryLists has its own refusal.
			if !listed && kind.Kind() != reflect.Struct {
				s.errs = append(s.errs, fmt.Errorf("%s: dotted key %q goes on past this setting; remove it or fix its spelling", setting, key))
			}
			continue
		}
		// checkWrittenOnce reports lists of entries, and maps outside them.
		reported := listed && (kind.Kind() == reflect.Slice || !inEntry)
		if first, ok := seen[setting]; ok && !reported {
			s.errs = append(s.errs, fmt.Errorf("%s: %q and %q differ only in letter case; keep one of them", setting, first, key))
		}
		seen[setting] = key

		if !inEntry && kind.Kind() != reflect.Struct {
			s.reached = append(s.reached, [2]string{setting, key})
		}

		path := append(slices.Clip(keys), key)
		switch {
		case kind.Kind() == reflect.Struct:
			if nested, ok := stringKeyed(fields[key]); ok {
				s.block(nested, kind, setting, path, inEntry)
			} else if !inEntry && fields[key] != nil {
				// The decoder refuses this too, unless a dotted key into the
				// block, even an unknown one, hides it on some loads.
				s.errs = append(s.errs, fmt.Errorf("%s: expected a block of settings, got a plain value or a list", setting))
			} else if !inEntry {
				s.hollow = append(s.hollow, [2]string{setting, key})
			}
		case kind.Kind() == reflect.Slice && kind.Elem().Kind() == reflect.Struct:
			for i, item := range asEntries(fields[key]) {
				entry, _ := stringKeyed(item)
				s.block(entry, kind.Elem(), fmt.Sprintf("%s[%d]", setting, i), nil, true)
			}
		case !listed && !inEntry:
			s.written[setting] = append(s.written[setting], path)
		}
	}
}

// checkHollow reports each setting written under a hollow block. Only another
// key, written dotted, can have reached it.
func (s *keySpellings) checkHollow() {
	for _, block := range s.hollow {
		for _, setting := range s.reached {
			if strings.HasPrefix(setting[0], block[0]+".") {
				s.errs = append(s.errs, fmt.Errorf("%s: %q is blank, but %q sets %s; remove one of them", block[0], block[1], setting[1], setting[0]))
			}
		}
	}
}

// compare reports a setting written both nested and dotted. Places that differ
// only in letter case were already reported by block.
func (s *keySpellings) compare(setting string, places [][]string) {
	var spellings []string
	seen := map[string]bool{}
	for _, keys := range places {
		quoted := make([]string, len(keys))
		for i, key := range keys {
			quoted[i] = strconv.Quote(key)
		}
		spelling := strings.Join(quoted, " > ")
		if lower := strings.ToLower(spelling); !seen[lower] {
			seen[lower] = true
			spellings = append(spellings, spelling)
		}
	}
	if len(spellings) > 1 {
		s.errs = append(s.errs, fmt.Errorf("%s: set more than once, as %s; keep one of them", setting, strings.Join(spellings, " and ")))
	}
}

// resolveSetting follows segs through the fields of t for as long as they name
// one. It returns the setting reached, its type and how many of segs it used.
func resolveSetting(t reflect.Type, segs []string) (setting string, kind reflect.Type, used int) {
	kind = t
	var names []string
	for _, seg := range segs {
		if kind.Kind() != reflect.Struct {
			break
		}
		field, ok := configField(kind, seg)
		if !ok {
			// An unknown name under a block binds nothing.
			return "", nil, 0
		}
		name, _ := mapstructureTag(field)
		names = append(names, name)
		kind = field.Type
		if kind.Kind() == reflect.Pointer {
			kind = kind.Elem()
		}
		used++
	}
	return strings.Join(names, "."), kind, used
}
