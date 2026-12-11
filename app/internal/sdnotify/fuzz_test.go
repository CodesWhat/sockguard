package sdnotify

import (
	"math"
	"math/big"
	"strconv"
	"testing"
	"time"
)

// FuzzWatchdogInterval feeds arbitrary WATCHDOG_USEC and WATCHDOG_PID values,
// the environment systemd (or anything else that can set it) hands the proxy,
// and checks the result against an independent big-integer reading of the
// documented rules: a positive interval of half the period, and only when the
// period is a plain integer above 1 and WATCHDOG_PID, if set, names us.
func FuzzWatchdogInterval(f *testing.F) {
	f.Add("30000000", "", 1234)
	f.Add("30000000", "1234", 1234)
	f.Add("30000000", "999", 1234)
	f.Add("30000000", "abc", 1234)
	f.Add("1", "", 1)
	f.Add("2", "", 1)
	f.Add("-5", "", 1)
	f.Add("+6", "", 1)
	f.Add("9223372036854775807", "", 1)
	f.Add("99999999999999999999", "", 1)
	f.Add(" 10", "", 1)
	f.Add("0x10", "", 1)

	f.Fuzz(func(t *testing.T, usecRaw, pidRaw string, pid int) {
		env := map[string]string{envWatchdogUSec: usecRaw, envWatchdogPID: pidRaw}
		got, ok := WatchdogInterval(func(k string) string { return env[k] }, pid)

		wantOK := false
		var wantDur time.Duration
		if usecRaw != "" {
			if n, err := strconv.ParseInt(usecRaw, 10, 64); err == nil && n > 1 {
				pidOK := true
				if pidRaw != "" {
					want, err := strconv.Atoi(pidRaw)
					pidOK = err == nil && want == pid
				}
				if pidOK {
					// Half the period, computed without int64 overflow.
					ns := new(big.Int).Mul(big.NewInt(n), big.NewInt(int64(time.Microsecond)))
					ns.Rsh(ns, 1)
					if ns.IsInt64() {
						wantOK, wantDur = true, time.Duration(ns.Int64())
					} else {
						// Too large for a time.Duration: the period is clamped.
						wantOK, wantDur = true, time.Duration(math.MaxInt64/int64(time.Microsecond))*time.Microsecond
					}
				}
			}
		}
		if ok != wantOK || (ok && got != wantDur) {
			t.Fatalf("WatchdogInterval(%q, %q, %d) = (%v, %v), want (%v, %v)", usecRaw, pidRaw, pid, got, ok, wantDur, wantOK)
		}
		if ok && got <= 0 {
			t.Fatalf("WatchdogInterval(%q, %q, %d) = %v, want a positive interval", usecRaw, pidRaw, pid, got)
		}
	})
}
