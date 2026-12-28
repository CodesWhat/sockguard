package config

import (
	"encoding"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"

	mapstructure "github.com/go-viper/mapstructure/v2"
)

func resourceCeilingKeys(t reflect.Type) []string {
	switch t {
	case reflect.TypeFor[ContainerCreateRequestBodyConfig](), reflect.TypeFor[LibpodContainerCreateRequestBodyConfig]():
		return []string{"max_memory_bytes", "max_memory_swap_bytes", "max_pids", "max_nano_cpus", "max_log_buffer_bytes"}
	case reflect.TypeFor[ContainerUpdateRequestBodyConfig](), reflect.TypeFor[OverLimitConfig]():
		return []string{"max_memory_bytes", "max_memory_swap_bytes", "max_pids", "max_nano_cpus"}
	case reflect.TypeFor[ServiceRequestBodyConfig]():
		return []string{"max_memory_bytes", "max_pids", "max_nano_cpus", "max_log_buffer_bytes"}
	default:
		return nil
	}
}

// Resource ceilings are stricter than other integers: they refuse 1000.0 too, and
// they name a value that doesn't fit int64. Integer strings remain supported for
// environment overrides.
func strictResourceCeilingsDecoder(c *mapstructure.DecoderConfig) {
	hook := func(from, to reflect.Value) (any, error) {
		keys := resourceCeilingKeys(to.Type())
		if fields, ok := from.Interface().(map[string]any); ok && len(keys) > 0 {
			for key, raw := range fields {
				if !slices.Contains(keys, strings.ToLower(key)) {
					continue
				}
				if _, ok := notAnInteger(raw); ok {
					continue // intRangeDecoder's number check reports these.
				}
				switch value := raw.(type) {
				case nil, int, int64:
					continue
				case string:
					if _, err := strconv.ParseInt(value, 0, 64); err == nil {
						continue
					}
				}
				return nil, fmt.Errorf("%s must be a signed 64-bit integer, got %v", key, raw)
			}
		}
		return from.Interface(), nil
	}
	if c.DecodeHook == nil {
		c.DecodeHook = hook
		return
	}
	c.DecodeHook = mapstructure.ComposeDecodeHookFunc(hook, c.DecodeHook)
}

// intRangeDecoder holds every numeric field to the value that was written.
// mapstructure stores a number with reflect's SetInt or SetUint, which
// truncate, so a unix peer uid of 4294967296 loaded as 0 and matched root. Its
// weak typing also reads "", false and 0.5 as numbers, mostly 0, which turns
// some limits off and hands a socket to root. Integer strings need no range
// check here: the weak decoder parses them at the field's own width.
func intRangeDecoder(c *mapstructure.DecoderConfig) {
	hook := func(from, to reflect.Value) (any, error) {
		from = splitIntegerList(from, to)
		if err := checkNumber(from, to); err != nil {
			return nil, err
		}
		if err := checkIntegerRange(from, to); err != nil {
			return nil, err
		}
		if err := checkNullListEntries(from, to); err != nil {
			return nil, err
		}
		if items, ok := from.Interface().([]any); ok && to.Kind() == reflect.Map {
			// A stray "-" would load as an empty map, which for match.query
			// means no limit on the query. The decoder reads a nested list
			// without coming back here, so one could hide it.
			for i, item := range items {
				switch item.(type) {
				case nil:
					return nil, fmt.Errorf("entry %d is blank, expected a map", i+1)
				case []any:
					return nil, fmt.Errorf("entry %d is a list, expected a map", i+1)
				}
			}
			// wrapSingleEntries put a map field in a list to keep Viper out
			// of it. Take it back out, so an error names the key.
			if len(items) == 1 {
				return items[0], nil
			}
		}
		return from.Interface(), nil
	}
	if c.DecodeHook == nil {
		c.DecodeHook = hook
		return
	}
	c.DecodeHook = mapstructure.ComposeDecodeHookFunc(hook, c.DecodeHook)
}

// splitIntegerList splits an environment override for a list of integers and
// trims each entry. String lists are trimmed where they're used, but " 5001"
// doesn't parse as a number.
func splitIntegerList(from, to reflect.Value) reflect.Value {
	text, ok := from.Interface().(string)
	if !ok || text == "" || to.Kind() != reflect.Slice || to.Type().Elem().Kind() < reflect.Int || to.Type().Elem().Kind() > reflect.Uint64 {
		return from
	}
	var items []any
	for item := range strings.SplitSeq(text, ",") {
		items = append(items, strings.TrimSpace(item))
	}
	return reflect.ValueOf(items)
}

// checkIntegerRange returns an error for a number in from that to can't hold.
// A from that isn't a number passes, as does a to that isn't an integer.
// Fractions are checkNumber's to refuse.
func checkIntegerRange(from, to reflect.Value) error {
	var lowest int64
	var highest uint64
	fits := true
	switch {
	case to.CanInt():
		lowest = int64(math.MinInt64) >> (64 - to.Type().Bits())
		highest = uint64(math.MaxInt64) >> (64 - to.Type().Bits())
		switch {
		case from.CanInt():
			fits = !to.OverflowInt(from.Int())
		case from.CanUint():
			fits = from.Uint() <= highest
		case from.CanFloat():
			// Written so NaN doesn't fit either.
			f := from.Float()
			fits = f >= float64(lowest) && f < -float64(lowest)
		}
	case to.CanUint():
		highest = uint64(math.MaxUint64) >> (64 - to.Type().Bits())
		switch {
		case from.CanInt():
			if n := from.Int(); n >= 0 {
				fits = !to.OverflowUint(uint64(n))
			} else {
				fits = false
			}
		case from.CanUint():
			fits = !to.OverflowUint(from.Uint())
		case from.CanFloat():
			f := from.Float()
			fits = f >= 0 && f < math.Ldexp(1, to.Type().Bits())
		}
	}
	if fits {
		return nil
	}
	return fmt.Errorf("%v is out of range, this field accepts integers from %d to %d", from.Interface(), lowest, highest)
}

// checkNumber refuses a blank string or a boolean headed for a numeric field,
// and a fraction headed for an integer one. The decoder runs it on each entry of
// a list and on what a pointer points to, so it covers those too.
func checkNumber(from, to reflect.Value) error {
	if !isPlainNumber(to.Type()) {
		return nil
	}
	value, expected := from.Interface(), "an integer"
	if to.CanFloat() {
		if _, ok := value.(float64); ok {
			return nil
		}
		expected = "a number"
	}
	if found, ok := notAnInteger(value); ok {
		return fmt.Errorf("is %s, expected %s", found, expected)
	}
	return nil
}

// checkNullListEntries refuses a null entry in a list of numbers. The decoder
// stores it as 0 without running a hook for it, so a stray "-" in a unix peer
// profile's uids matched root. Only the whole list shows it.
func checkNullListEntries(from, to reflect.Value) error {
	if to.Kind() != reflect.Slice || from.Kind() != reflect.Slice || !isPlainNumber(to.Type().Elem()) {
		return nil
	}
	for i := range from.Len() {
		if from.Index(i).Interface() == nil {
			return fmt.Errorf("entry %d is blank, expected a number", i+1)
		}
	}
	return nil
}

// isPlainNumber reports whether t is an integer or float the decoder parses as
// one. A named type with its own string form, such as time.Duration, has its own
// rules.
func isPlainNumber(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
	default:
		return false
	}
	pointer := reflect.PointerTo(t)
	return !pointer.Implements(reflect.TypeFor[fmt.Stringer]()) &&
		!pointer.Implements(reflect.TypeFor[encoding.TextUnmarshaler]())
}

// notAnInteger describes value when it's a blank string, a boolean or a
// fraction, which the weak decoder would otherwise turn into a number.
func notAnInteger(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return "blank", strings.TrimSpace(v) == ""
	case bool:
		return strconv.FormatBool(v), true
	case float64:
		// NaN is left to the range check.
		return fmt.Sprint(v), !math.IsNaN(v) && v != math.Trunc(v)
	}
	return "", false
}

func validateResourceCeilings(path string, memory, memorySwap, pids, nanoCPUs, logBuffer int64) []string {
	var errs []string
	for _, ceiling := range []struct {
		key   string
		value int64
	}{
		{"max_memory_bytes", memory},
		{"max_memory_swap_bytes", memorySwap},
		{"max_pids", pids},
		{"max_nano_cpus", nanoCPUs},
		{"max_log_buffer_bytes", logBuffer},
	} {
		if ceiling.value < 0 {
			errs = append(errs, fmt.Sprintf("%s.%s must be >= 0 (0 disables the ceiling), got %d", path, ceiling.key, ceiling.value))
		}
	}
	return errs
}
