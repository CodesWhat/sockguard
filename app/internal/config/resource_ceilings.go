package config

import (
	"fmt"
	"maps"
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
	case reflect.TypeFor[ContainerUpdateRequestBodyConfig]():
		return []string{"max_memory_bytes", "max_memory_swap_bytes", "max_pids", "max_nano_cpus"}
	case reflect.TypeFor[ServiceRequestBodyConfig]():
		return []string{"max_memory_bytes", "max_pids", "max_nano_cpus", "max_log_buffer_bytes"}
	default:
		return nil
	}
}

// Resource ceilings must not be truncated or coerced from booleans by the weak
// config decoder. Integer strings remain supported for environment overrides.
func strictResourceCeilingsDecoder(c *mapstructure.DecoderConfig) {
	hook := func(from, to reflect.Value) (any, error) {
		keys := resourceCeilingKeys(to.Type())
		if fields, ok := from.Interface().(map[string]any); ok && len(keys) > 0 {
			for key, raw := range fields {
				if !slices.Contains(keys, strings.ToLower(key)) {
					continue
				}
				switch value := raw.(type) {
				case nil, int, int64:
					continue
				case string:
					if _, err := strconv.ParseInt(value, 0, 64); err == nil {
						continue
					}
				}
				return nil, fmt.Errorf("%s must be a signed 64-bit integer", key)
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

// intRangeDecoder refuses a number that doesn't fit the integer field it's
// headed for, signed or unsigned. mapstructure stores it with reflect's SetInt
// or SetUint, which truncate, so a unix peer uid of 4294967296 loaded as 0 and
// matched root. Integer strings need no check here: the weak decoder parses
// them at the field's own width.
func intRangeDecoder(c *mapstructure.DecoderConfig) {
	hook := func(from, to reflect.Value) (any, error) {
		if err := checkIntegerRange(from, to); err != nil {
			return nil, err
		}
		if err := checkIntegerListEntries(from, to); err != nil {
			return nil, err
		}
		if err := checkSocketOwners(from, to); err != nil {
			return nil, err
		}
		return from.Interface(), nil
	}
	if c.DecodeHook == nil {
		c.DecodeHook = hook
		return
	}
	c.DecodeHook = mapstructure.ComposeDecodeHookFunc(hook, c.DecodeHook)
}

// checkIntegerRange returns an error for a number in from that to can't hold.
// A from that isn't a number passes, as does a to that isn't an integer. A
// fraction inside the range is left for the decoder to truncate.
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

// checkIntegerListEntries refuses a list entry that isn't an integer when to is
// a list of integers. The weak decoder turns a blank entry, false and 0.5 into
// 0, so a stray "-" in a unix peer profile's uids matched root. It has to look
// at the whole list, because the decoder skips hooks for a null entry.
func checkIntegerListEntries(from, to reflect.Value) error {
	if to.Kind() != reflect.Slice {
		return nil
	}
	if entry := reflect.Zero(to.Type().Elem()); !entry.CanInt() && !entry.CanUint() {
		return nil
	}
	var entries []any
	switch from.Kind() {
	case reflect.String:
		// An empty string is an empty list. Anything else is comma-separated.
		if from.String() == "" {
			return nil
		}
		for part := range strings.SplitSeq(from.String(), ",") {
			entries = append(entries, part)
		}
	case reflect.Slice, reflect.Array:
		for i := range from.Len() {
			entries = append(entries, from.Index(i).Interface())
		}
	default:
		entries = append(entries, from.Interface())
	}
	for i, entry := range entries {
		if entry == nil {
			return fmt.Errorf("entry %d is blank, expected an integer", i+1)
		}
		if found, ok := notAnInteger(entry); ok {
			return fmt.Errorf("entry %d is %s, expected an integer", i+1, found)
		}
	}
	return nil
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
		return fmt.Sprint(v), v != math.Trunc(v)
	}
	return "", false
}

// checkSocketOwners refuses a socket_uid or socket_gid that the weak decoder
// would read as 0, which hands the socket to root. Null leaves it unset. It
// matches on the listener structs because a squashed ListenConfig gets no hook
// of its own.
func checkSocketOwners(from, to reflect.Value) error {
	switch to.Type() {
	case reflect.TypeFor[ListenConfig](), reflect.TypeFor[AdminListenConfig](), reflect.TypeFor[ListenerConfig]():
	default:
		return nil
	}
	fields, ok := stringKeyed(from.Interface())
	if !ok {
		return nil
	}
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		if !strings.EqualFold(key, "socket_uid") && !strings.EqualFold(key, "socket_gid") {
			continue
		}
		if found, ok := notAnInteger(fields[key]); ok {
			return fmt.Errorf("%s is %s, expected an integer", strings.ToLower(key), found)
		}
	}
	return nil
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
