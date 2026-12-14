// Package sdnotify implements the small part of systemd's sd_notify protocol
// sockguard needs: READY=1, WATCHDOG=1 and STOPPING=1 sent as datagrams to the
// unix socket named by NOTIFY_SOCKET. It is stdlib only and a no-op when
// NOTIFY_SOCKET is unset, so it costs nothing outside a Type=notify unit.
package sdnotify

import (
	"context"
	"fmt"
	"math"
	"math/bits"
	"net"
	"strings"
	"time"
)

const (
	stateReady    = "READY=1"
	stateWatchdog = "WATCHDOG=1"
	stateStopping = "STOPPING=1"

	envNotifySocket = "NOTIFY_SOCKET"
	envWatchdogUSec = "WATCHDOG_USEC"
	envWatchdogPID  = "WATCHDOG_PID"
)

// Notifier sends sd_notify datagrams. The zero value and a nil *Notifier are
// valid no-ops.
type Notifier struct {
	addr string
}

// New returns a Notifier for the socket in NOTIFY_SOCKET, read through getenv.
// It returns nil (a no-op) when the variable is unset or empty. A leading "@"
// names an abstract-namespace socket and a leading "/" a filesystem path; any
// other form is not something systemd hands out and is ignored.
func New(getenv func(string) string) *Notifier {
	addr := getenv(envNotifySocket)
	if addr == "" || (addr[0] != '/' && addr[0] != '@') {
		return nil
	}
	return &Notifier{addr: addr}
}

// Ready tells systemd startup is finished and the proxy is serving.
func (n *Notifier) Ready() error { return n.send(stateReady) }

// Watchdog sends one liveness ping.
func (n *Notifier) Watchdog() error { return n.send(stateWatchdog) }

// Stopping tells systemd the service has begun its shutdown.
func (n *Notifier) Stopping() error { return n.send(stateStopping) }

func (n *Notifier) send(state string) error {
	if n == nil || n.addr == "" {
		return nil
	}
	// Go maps a leading "@" to the abstract namespace on Linux.
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: n.addr, Net: "unixgram"})
	if err != nil {
		return fmt.Errorf("sd_notify dial %q: %w", n.addr, err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte(state)); err != nil {
		return fmt.Errorf("sd_notify write: %w", err)
	}
	return nil
}

// WatchdogInterval returns how often to ping: half of WATCHDOG_USEC, the
// cadence sd_watchdog_enabled(3) recommends. lookup reports whether a variable
// is set at all (os.LookupEnv), because systemd treats an empty WATCHDOG_PID as
// invalid rather than absent. ok is false when the unit sets no watchdog, when
// WATCHDOG_USEC or WATCHDOG_PID does not parse, or when WATCHDOG_PID names a
// different process than pid.
//
// This follows sd_watchdog_enabled() in systemd's src/libsystemd/sd-daemon/
// sd-daemon.c:
//
//   - WATCHDOG_USEC goes through safe_atou64() (see parseSystemdUint64), and
//     the result must satisfy timestamp_is_set(): above 0 and not UINT64_MAX
//     (USEC_INFINITY). A value of 1 is therefore enabled, and so is anything
//     above the int64 range.
//   - WATCHDOG_PID, when set, goes through parse_pid(): the same parser, then a
//     range check to a positive pid_t. An empty value fails to parse, so it
//     disables the watchdog instead of skipping the PID check.
//
// Sockguard follows systemd and pings at half the period. Very small periods,
// such as WatchdogSec=1us (a 500ns interval, with each ping a socket write),
// can't be serviced reliably, and periods under a few milliseconds aren't
// practical.
//
// The one place this differs is the result: systemd hands back the full period
// and leaves the halving to the caller, and a period too long for a
// time.Duration saturates at the longest one so the interval stays positive.
func WatchdogInterval(lookup func(string) (string, bool), pid int) (time.Duration, bool) {
	raw, set := lookup(envWatchdogUSec)
	if !set {
		return 0, false
	}
	usec, ok := parseSystemdUint64(raw)
	if !ok || usec == 0 || usec == math.MaxUint64 {
		return 0, false
	}
	if p, set := lookup(envWatchdogPID); set {
		want, ok := parseSystemdUint64(p)
		// parse_pid: the value must survive a round trip through a signed
		// 32-bit pid_t and be positive.
		if !ok || want == 0 || want > math.MaxInt32 || int64(want) != int64(pid) {
			return 0, false
		}
	}
	// The interval is usec/2 microseconds, which is usec*500 nanoseconds, and
	// is at least 500ns because usec is at least 1. Doing that multiply in
	// 64 bits wraps for a long period, and a non-positive interval makes
	// KeepAlive stop pinging, so a period too long for a time.Duration
	// saturates at the longest one.
	const nsPerHalfUsec = uint64(time.Microsecond / 2)
	if usec > math.MaxInt64/nsPerHalfUsec {
		return time.Duration(math.MaxInt64), true
	}
	return time.Duration(usec * nsPerHalfUsec), true
}

// parseSystemdUint64 mirrors safe_atou64() (safe_atollu_full with base 0) in
// systemd's src/basic/parse-util.c, which is also what parse_pid() uses
// through safe_atolu():
//
//  1. leading " \t\n\r" (systemd's WHITESPACE) is skipped;
//  2. mangle_base() takes a "0b"/"0B" (binary) or "0o"/"0O" (octal) prefix;
//  3. strtoull(3) then skips any isspace() byte, takes an optional sign, and
//     with base 0 reads "0x"/"0X" as hex and a leading "0" as octal;
//  4. the whole string must be consumed, and a value that overflows uint64 is
//     rejected.
//
// A "-" sign is always rejected here, and that is a deliberate deviation. systemd
// only checks the first byte after the WHITESPACE skip for '-', so input such as
// "\v-2" (a \v or \f that strtoull skips itself) gets through and strtoull
// wraps it to UINT64_MAX-1, which systemd accepts. A wrapped negative period or
// PID is never a real setting, so refusing it is safer than matching. Without
// that quirk systemd returns ERANGE for any negative non-zero value, and a
// negated zero is 0, which both callers refuse.
// glibc 2.38 built for C23 also lets strtoull base 2 skip a second "0b"; that
// is not modeled, so "0b0b1" is refused.
func parseSystemdUint64(s string) (uint64, bool) {
	s = strings.TrimLeft(s, " \t\n\r")
	base := 0
	if len(s) >= 2 && s[0] == '0' {
		switch s[1] {
		case 'b', 'B':
			base, s = 2, s[2:]
		case 'o', 'O':
			base, s = 8, s[2:]
		}
	}
	// strtoull skips isspace() in the C locale: space, \t, \n, \v, \f, \r.
	s = strings.TrimLeft(s, " \t\n\v\f\r")
	if s != "" && (s[0] == '+' || s[0] == '-') {
		if s[0] == '-' {
			return 0, false
		}
		s = s[1:]
	}
	if base == 0 {
		switch {
		case len(s) >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X'):
			base, s = 16, s[2:]
		case len(s) >= 1 && s[0] == '0':
			base = 8
		default:
			base = 10
		}
	}
	if s == "" {
		return 0, false
	}
	var v uint64
	for i := 0; i < len(s); i++ {
		d, ok := digitValue(s[i])
		if !ok || d >= uint64(base) {
			return 0, false
		}
		hi, lo := bits.Mul64(v, uint64(base))
		sum, carry := bits.Add64(lo, d, 0)
		if hi != 0 || carry != 0 {
			return 0, false
		}
		v = sum
	}
	return v, true
}

func digitValue(c byte) (uint64, bool) {
	switch {
	case c >= '0' && c <= '9':
		return uint64(c - '0'), true
	case c >= 'a' && c <= 'f':
		return uint64(c-'a') + 10, true
	case c >= 'A' && c <= 'F':
		return uint64(c-'A') + 10, true
	}
	return 0, false
}

// KeepAlive pings systemd's watchdog every interval until ctx is canceled, but
// only while healthy reports true. A ping withheld because the upstream is down
// is what lets WatchdogSec= expire so systemd restarts the service. onError is
// called, when non-nil, for each failed send.
func (n *Notifier) KeepAlive(ctx context.Context, interval time.Duration, healthy func() bool, onError func(error)) {
	if n == nil || n.addr == "" || interval <= 0 {
		return
	}
	ping := func() {
		if healthy != nil && !healthy() {
			return
		}
		if err := n.Watchdog(); err != nil && onError != nil {
			onError(err)
		}
	}
	ping()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ping()
		}
	}
}
