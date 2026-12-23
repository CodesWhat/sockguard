package config

import (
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

// intRangeDecoder refuses a number that doesn't fit the int field it's headed
// for. mapstructure stores it with reflect's SetInt, which truncates, so on a
// 32-bit build max_count: 4294967296 would load as 0. Integer strings need no
// check here: the weak decoder parses them at the field's own width.
func intRangeDecoder(c *mapstructure.DecoderConfig) {
	hook := func(from, to reflect.Value) (any, error) {
		if to.Kind() == reflect.Int {
			fits := true
			switch {
			case from.CanInt():
				fits = !to.OverflowInt(from.Int())
			case from.CanUint():
				fits = from.Uint() <= math.MaxInt
			case from.CanFloat():
				// Written so NaN doesn't fit either.
				f := from.Float()
				fits = f >= math.MinInt && f < -float64(math.MinInt)
			}
			if !fits {
				return nil, fmt.Errorf("%v is out of range, this build accepts integers from %d to %d", from.Interface(), math.MinInt, math.MaxInt)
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
