package config

import (
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-viper/mapstructure/v2"
)

// The unix peer selectors are the unsigned and fixed-width fields. uids
// [4294967296] loaded as [0], which matches root.
func TestLoadRefusesUnixPeerSelectorsOutOfRange(t *testing.T) {
	t.Parallel()
	load := func(field string) (*Config, error) {
		return LoadBytes([]byte("clients:\n  unix_peer_profiles:\n    - profile: p\n      " + field + "\n"))
	}
	for field, want := range map[string]string{
		"uids: [4294967296]":   "from 0 to 4294967295",
		"uids: [-1]":           "from 0 to 4294967295",
		"uids: [-1.0]":         "from 0 to 4294967295",
		"uids: [4294967296.0]": "from 0 to 4294967295",
		"gids: [-1]":           "from 0 to 4294967295",
		"gids: [1e30]":         "from 0 to 4294967295",
		"pids: [4294967297]":   "from -2147483648 to 2147483647",
		"pids: [2147483648]":   "from -2147483648 to 2147483647",
		"pids: [-2147483649]":  "from -2147483648 to 2147483647",
		"pids: [3000000000.0]": "from -2147483648 to 2147483647",
	} {
		_, err := load(field)
		if err == nil || !strings.Contains(err.Error(), "is out of range, this field accepts integers "+want) {
			t.Errorf("%s: LoadBytes() error = %v, want out of range %s", field, err, want)
		}
	}

	cfg, err := load("uids: [0, 4294967295]\n      gids: [4294967295.0]\n      pids: [-2147483648, 2147483647]")
	if err != nil {
		t.Fatalf("LoadBytes() error = %v", err)
	}
	got := cfg.Clients.UnixPeerProfiles[0]
	if !slices.Equal(got.UIDs, []uint32{0, math.MaxUint32}) || !slices.Equal(got.GIDs, []uint32{math.MaxUint32}) || !slices.Equal(got.PIDs, []int32{math.MinInt32, math.MaxInt32}) {
		t.Fatalf("loaded uids %v gids %v pids %v", got.UIDs, got.GIDs, got.PIDs)
	}
}

func TestIntRangeDecoderEveryKind(t *testing.T) {
	t.Parallel()
	type namedInt8 int8
	type namedUint16 uint16

	decode := func(input, target any) error {
		config := &mapstructure.DecoderConfig{
			Result:           target,
			WeaklyTypedInput: true,
			DecodeHook:       mapstructure.StringToTimeDurationHookFunc(),
		}
		intRangeDecoder(config)
		decoder, err := mapstructure.NewDecoder(config)
		if err != nil {
			t.Fatalf("NewDecoder() error = %v", err)
		}
		return decoder.Decode(input)
	}

	kinds := []any{
		int(0), int8(0), int16(0), int32(0), int64(0),
		uint(0), uint8(0), uint16(0), uint32(0), uint64(0),
		time.Duration(0), namedInt8(0), namedUint16(0),
	}
	for _, kind := range kinds {
		typ := reflect.TypeOf(kind)
		t.Run(typ.String(), func(t *testing.T) {
			var accepted, refused []any
			if reflect.Zero(typ).CanInt() {
				highest := int64(math.MaxInt64) >> (64 - typ.Bits())
				lowest := -highest - 1
				accepted = []any{highest, lowest, int64(0), uint64(highest)}
				refused = []any{uint64(highest) + 1, math.Ldexp(1, typ.Bits()-1), math.Ldexp(-1, typ.Bits()), math.NaN()}
				if typ.Bits() < 64 {
					refused = append(refused, highest+1, lowest-1)
				}
			} else {
				highest := uint64(math.MaxUint64) >> (64 - typ.Bits())
				accepted = []any{highest, uint64(0), int64(0), float64(1)}
				refused = []any{int64(-1), float64(-1), math.Ldexp(1, typ.Bits()), math.NaN()}
				if typ.Bits() < 64 {
					refused = append(refused, highest+1, int64(highest)+1)
				}
			}
			for _, input := range accepted {
				target := reflect.New(typ)
				if err := decode(input, target.Interface()); err != nil {
					t.Errorf("decode(%v) error = %v", input, err)
					continue
				}
				if want := reflect.ValueOf(input).Convert(typ); !target.Elem().Equal(want) {
					t.Errorf("decode(%v) = %v", input, target.Elem())
				}
			}
			for _, input := range refused {
				target := reflect.New(typ)
				if err := decode(input, target.Interface()); err == nil || !strings.Contains(err.Error(), "out of range") {
					t.Errorf("decode(%v) = %v, %v, want out of range", input, target.Elem(), err)
				}
			}
		})
	}

	var duration time.Duration
	if err := decode("90s", &duration); err != nil || duration != 90*time.Second {
		t.Fatalf("decode(90s) = %v, %v", duration, err)
	}
}
