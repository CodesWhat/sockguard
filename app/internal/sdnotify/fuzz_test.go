package sdnotify

import (
	"math"
	"math/big"
	"strings"
	"testing"
	"time"
)

// FuzzWatchdogInterval feeds arbitrary WATCHDOG_USEC and WATCHDOG_PID values,
// set or unset, and checks the result against a model of systemd's
// sd_watchdog_enabled(): a base-0 uint64 parse of WATCHDOG_USEC that must land
// in 1..UINT64_MAX-1, and a WATCHDOG_PID, if set (even empty), that parses to a
// positive int32 equal to our pid. The model uses big.Int and its own parser so
// it shares no code with the implementation.
func FuzzWatchdogInterval(f *testing.F) {
	f.Add("30000000", "", true, 1234)
	f.Add("30000000", "1234", true, 1234)
	f.Add("30000000", "999", true, 1234)
	f.Add("30000000", "abc", true, 1234)
	f.Add("30000000", "", false, 1234)
	f.Add("1", "", false, 1)
	f.Add("2", "", false, 1)
	f.Add("-5", "", false, 1)
	f.Add("+6", "", false, 1)
	f.Add("9223372036854775807", "", false, 1)
	f.Add("18446744073709551614", "", false, 1)
	f.Add("18446744073709551615", "", false, 1)
	f.Add("99999999999999999999", "", false, 1)
	f.Add(" 10", "", false, 1)
	f.Add("0x10", "", false, 1)
	f.Add("010", "", false, 1)
	f.Add("0b11", "0x4d2", true, 1234)
	f.Add("0o17", "", false, 1)
	f.Add("\v7", "4294968530", true, 1234)

	f.Fuzz(func(t *testing.T, usecRaw, pidRaw string, pidSet bool, pid int) {
		m := map[string]string{envWatchdogUSec: usecRaw}
		if pidSet {
			m[envWatchdogPID] = pidRaw
		}
		got, ok := WatchdogInterval(lookup(m), pid)

		wantOK := false
		var wantDur time.Duration
		if usec, valid := modelUint64(usecRaw); valid && usec.Sign() > 0 && usec.Cmp(maxUint64) < 0 {
			pidOK := true
			if pidSet {
				want, valid := modelUint64(pidRaw)
				pidOK = valid && want.Sign() > 0 && want.Cmp(big.NewInt(math.MaxInt32)) <= 0 &&
					want.Cmp(big.NewInt(int64(pid))) == 0
			}
			if pidOK {
				// Half the period in nanoseconds, computed without overflow.
				ns := new(big.Int).Mul(usec, big.NewInt(int64(time.Microsecond)))
				ns.Rsh(ns, 1)
				wantOK, wantDur = true, time.Duration(math.MaxInt64)
				if ns.IsInt64() {
					wantDur = time.Duration(ns.Int64())
				}
			}
		}
		if ok != wantOK || (ok && got != wantDur) {
			t.Fatalf("WatchdogInterval(%q, %q set=%v, %d) = (%v, %v), want (%v, %v)", usecRaw, pidRaw, pidSet, pid, got, ok, wantDur, wantOK)
		}
		if ok && got <= 0 {
			t.Fatalf("WatchdogInterval(%q, %q, %d) = %v, want a positive interval", usecRaw, pidRaw, pid, got)
		}
	})
}

var maxUint64 = new(big.Int).SetUint64(math.MaxUint64)

// modelUint64 reads s the way systemd's safe_atou64() does (strspn WHITESPACE,
// mangle_base's 0b and 0o, then glibc strtoull with base 0), written as a
// left-to-right scan into a big.Int. It reports false for anything systemd
// refuses: no digits, trailing bytes, a negative sign, or a value past uint64.
func modelUint64(s string) (*big.Int, bool) {
	i := 0
	for i < len(s) && strings.IndexByte(" \t\n\r", s[i]) >= 0 {
		i++
	}
	base := int64(0)
	if i+1 < len(s) && s[i] == '0' {
		switch s[i+1] {
		case 'b', 'B':
			base, i = 2, i+2
		case 'o', 'O':
			base, i = 8, i+2
		}
	}
	for i < len(s) && strings.IndexByte(" \t\n\v\f\r", s[i]) >= 0 {
		i++
	}
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		if s[i] == '-' {
			return nil, false
		}
		i++
	}
	if base == 0 {
		switch {
		case i+1 < len(s) && s[i] == '0' && (s[i+1] == 'x' || s[i+1] == 'X'):
			base, i = 16, i+2
		case i < len(s) && s[i] == '0':
			base = 8
		default:
			base = 10
		}
	}
	if i >= len(s) {
		return nil, false
	}
	acc := new(big.Int)
	for ; i < len(s); i++ {
		var d int64
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			d = int64(c - '0')
		case c >= 'a' && c <= 'f':
			d = int64(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = int64(c-'A') + 10
		default:
			return nil, false
		}
		if d >= base {
			return nil, false
		}
		acc.Mul(acc, big.NewInt(base))
		acc.Add(acc, big.NewInt(d))
		if acc.Cmp(maxUint64) > 0 {
			return nil, false
		}
	}
	return acc, true
}
