package bytesize

import (
	"math"
	"math/big"
	"strings"
	"testing"
)

// oracleParse is an independent big-integer computation of what Parse accepts.
func oracleParse(s string) (*big.Int, bool) {
	lower := strings.ToLower(strings.TrimSpace(s))
	mult := int64(1)
	num := lower
	for _, u := range []struct {
		suffix string
		mult   int64
	}{{"gib", 1 << 30}, {"mib", 1 << 20}, {"kib", 1 << 10}, {"b", 1}} {
		if strings.HasSuffix(lower, u.suffix) {
			mult = u.mult
			num = strings.TrimSpace(strings.TrimSuffix(lower, u.suffix))
			break
		}
	}
	if num == "" {
		return nil, false
	}
	for i, c := range num {
		if (c == '+' || c == '-') && i == 0 && len(num) > 1 {
			continue
		}
		if c < '0' || c > '9' {
			return nil, false
		}
	}
	n, ok := new(big.Int).SetString(num, 10)
	if !ok {
		return nil, false
	}
	return n.Mul(n, big.NewInt(mult)), true
}

func FuzzBytesizeParse(f *testing.F) {
	for _, seed := range []string{
		"",
		"1",
		"8MiB",
		"32 MiB",
		"512kib",
		"1GiB",
		"0",
		"-5",
		"+7B",
		"9223372036854775807",
		"9223372036854775808",
		"8589934591GiB",
		"8589934592GiB",
		"9007199254740993KiB",
		"1MB",
		"1e3",
		"0x10",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got, err := Parse(s)
		want, ok := oracleParse(s)
		if err != nil {
			if ok && want.Sign() > 0 && want.Cmp(big.NewInt(math.MaxInt64)) <= 0 {
				t.Fatalf("Parse(%q) rejected a valid size %v: %v", s, want, err)
			}
			return
		}
		if got <= 0 {
			t.Fatalf("Parse(%q) = %d, want positive", s, got)
		}
		if !ok || want.Cmp(big.NewInt(got)) != 0 {
			t.Fatalf("Parse(%q) = %d, oracle %v (ok=%v)", s, got, want, ok)
		}
		back, err := Parse(Format(got))
		if err != nil || back != got {
			t.Fatalf("Format round trip of %d gave %d, %v", got, back, err)
		}
	})
}
