package sdnotify

import (
	"context"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// lookup is env with set-versus-empty preserved, like os.LookupEnv.
func lookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func listen(t *testing.T, name string) *net.UnixConn {
	t.Helper()
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: name, Net: "unixgram"})
	if err != nil {
		t.Fatalf("listen %q: %v", name, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func recv(t *testing.T, conn *net.UnixConn) string {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return string(buf[:n])
}

func TestNewNoOpWhenUnsetOrInvalid(t *testing.T) {
	for _, v := range []string{"", "relative/path", "vsock:1:2"} {
		n := New(env(map[string]string{"NOTIFY_SOCKET": v}))
		if n != nil {
			t.Fatalf("New(%q) = %v, want nil", v, n)
		}
		if err := n.Ready(); err != nil {
			t.Fatalf("nil Ready() = %v", err)
		}
		if err := n.Watchdog(); err != nil {
			t.Fatalf("nil Watchdog() = %v", err)
		}
		if err := n.Stopping(); err != nil {
			t.Fatalf("nil Stopping() = %v", err)
		}
	}
}

func TestSendsStatesToPathSocket(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sdn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "n.sock")
	conn := listen(t, sock)
	n := New(env(map[string]string{"NOTIFY_SOCKET": sock}))
	for _, tc := range []struct {
		send func() error
		want string
	}{
		{n.Ready, "READY=1"},
		{n.Watchdog, "WATCHDOG=1"},
		{n.Stopping, "STOPPING=1"},
	} {
		if err := tc.send(); err != nil {
			t.Fatalf("send %s: %v", tc.want, err)
		}
		if got := recv(t, conn); got != tc.want {
			t.Fatalf("got %q, want %q", got, tc.want)
		}
	}
}

func TestSendsToAbstractSocket(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("abstract unix sockets are Linux only")
	}
	name := "@sockguard-sdnotify-test-" + time.Now().Format("150405.000000")
	conn := listen(t, name)
	n := New(env(map[string]string{"NOTIFY_SOCKET": name}))
	if err := n.Ready(); err != nil {
		t.Fatalf("Ready: %v", err)
	}
	if got := recv(t, conn); got != "READY=1" {
		t.Fatalf("got %q", got)
	}
}

func TestSendErrorWhenSocketGone(t *testing.T) {
	n := New(env(map[string]string{"NOTIFY_SOCKET": "/tmp/sockguard-sdnotify-missing.sock"}))
	if err := n.Ready(); err == nil {
		t.Fatal("Ready() = nil, want dial error")
	}
}

// clampedInterval is the longest time.Duration, what an interval too long to
// represent saturates at.
const clampedInterval = time.Duration(math.MaxInt64)

func TestWatchdogInterval(t *testing.T) {
	pid := os.Getpid()
	cases := []struct {
		name string
		env  map[string]string
		want time.Duration
		ok   bool
	}{
		{"unset", map[string]string{}, 0, false},
		{"half", map[string]string{"WATCHDOG_USEC": "30000000"}, 15 * time.Second, true},
		{"own pid", map[string]string{"WATCHDOG_USEC": "2000000", "WATCHDOG_PID": itoa(pid)}, time.Second, true},
		{"other pid", map[string]string{"WATCHDOG_USEC": "2000000", "WATCHDOG_PID": itoa(pid + 1)}, 0, false},
		{"bad pid", map[string]string{"WATCHDOG_USEC": "2000000", "WATCHDOG_PID": "x"}, 0, false},
		{"zero", map[string]string{"WATCHDOG_USEC": "0"}, 0, false},
		{"garbage", map[string]string{"WATCHDOG_USEC": "abc"}, 0, false},
		// A period past what a time.Duration holds used to wrap negative, which
		// made KeepAlive stop pinging. It clamps to the longest period instead.
		{"max int64 period", map[string]string{"WATCHDOG_USEC": "9223372036854775807"}, clampedInterval, true},
		{"period whose nanoseconds overflow but half fits", map[string]string{"WATCHDOG_USEC": "9227000000000000"}, 4613500000000000 * time.Microsecond, true},
		{"largest period whose half fits", map[string]string{"WATCHDOG_USEC": "18446744073709551"}, 9223372036854775500 * time.Nanosecond, true},
		{"smallest period whose half does not fit", map[string]string{"WATCHDOG_USEC": "18446744073709552"}, clampedInterval, true},
		{"odd period keeps the half microsecond", map[string]string{"WATCHDOG_USEC": "3"}, 1500 * time.Nanosecond, true},
	}
	for _, tc := range cases {
		got, ok := WatchdogInterval(lookup(tc.env), pid)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: got (%v,%v), want (%v,%v)", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

// TestWatchdogIntervalSystemdParity pins each rule of sd_watchdog_enabled() in
// systemd's src/libsystemd/sd-daemon/sd-daemon.c and of safe_atou64() and
// parse_pid() in src/basic/parse-util.c.
func TestWatchdogIntervalSystemdParity(t *testing.T) {
	const pid = 4242
	cases := []struct {
		name string
		env  map[string]string
		want time.Duration
		ok   bool
	}{
		// sd_watchdog_enabled: getenv("WATCHDOG_USEC") == NULL returns 0.
		{"usec unset", map[string]string{"WATCHDOG_PID": "4242"}, 0, false},
		// safe_atou64("") fails with EINVAL (strtoull consumes nothing).
		{"usec empty", map[string]string{"WATCHDOG_USEC": ""}, 0, false},
		// timestamp_is_set(): 0 is rejected, 1 is accepted. 1us halves to 500ns.
		{"usec 0", map[string]string{"WATCHDOG_USEC": "0"}, 0, false},
		{"usec 1 is enabled", map[string]string{"WATCHDOG_USEC": "1"}, 500 * time.Nanosecond, true},
		// uint64 values above int64 are valid; the interval saturates.
		{"usec 2^63", map[string]string{"WATCHDOG_USEC": "9223372036854775808"}, clampedInterval, true},
		{"usec UINT64_MAX-1", map[string]string{"WATCHDOG_USEC": "18446744073709551614"}, clampedInterval, true},
		// timestamp_is_set(): UINT64_MAX is USEC_INFINITY, rejected.
		{"usec UINT64_MAX is infinity", map[string]string{"WATCHDOG_USEC": "18446744073709551615"}, 0, false},
		// strtoull sets ERANGE past uint64.
		{"usec 2^64 overflows", map[string]string{"WATCHDOG_USEC": "18446744073709551616"}, 0, false},
		// safe_atollu_full skips WHITESPACE (" \t\n\r") first.
		{"usec leading space", map[string]string{"WATCHDOG_USEC": " 10"}, 5 * time.Microsecond, true},
		{"usec leading tab newline cr", map[string]string{"WATCHDOG_USEC": "\t\n\r10"}, 5 * time.Microsecond, true},
		// strtoull itself then skips any isspace() byte, including \v and \f.
		{"usec leading vertical tab", map[string]string{"WATCHDOG_USEC": "\v10"}, 5 * time.Microsecond, true},
		{"usec trailing space", map[string]string{"WATCHDOG_USEC": "10 "}, 0, false},
		// strtoull accepts a leading '+'; a '-' is ERANGE unless the value is 0.
		{"usec plus", map[string]string{"WATCHDOG_USEC": "+10"}, 5 * time.Microsecond, true},
		{"usec minus", map[string]string{"WATCHDOG_USEC": "-10"}, 0, false},
		{"usec minus zero", map[string]string{"WATCHDOG_USEC": "-0"}, 0, false},
		// base 0: "0x" is hex, a leading "0" is octal.
		{"usec hex", map[string]string{"WATCHDOG_USEC": "0x10"}, 8 * time.Microsecond, true},
		{"usec HEX upper", map[string]string{"WATCHDOG_USEC": "0X1F"}, 15*time.Microsecond + 500*time.Nanosecond, true},
		{"usec plus hex", map[string]string{"WATCHDOG_USEC": "+0x10"}, 8 * time.Microsecond, true},
		{"usec bare 0x", map[string]string{"WATCHDOG_USEC": "0x"}, 0, false},
		{"usec octal", map[string]string{"WATCHDOG_USEC": "020"}, 8 * time.Microsecond, true},
		{"usec bad octal digit", map[string]string{"WATCHDOG_USEC": "08"}, 0, false},
		// mangle_base(): Python-style "0b" and "0o" prefixes.
		{"usec binary", map[string]string{"WATCHDOG_USEC": "0b100"}, 2 * time.Microsecond, true},
		{"usec binary upper", map[string]string{"WATCHDOG_USEC": "0B100"}, 2 * time.Microsecond, true},
		{"usec binary bad digit", map[string]string{"WATCHDOG_USEC": "0b102"}, 0, false},
		{"usec bare 0b", map[string]string{"WATCHDOG_USEC": "0b"}, 0, false},
		{"usec 0o octal", map[string]string{"WATCHDOG_USEC": "0o20"}, 8 * time.Microsecond, true},
		{"usec 0O octal", map[string]string{"WATCHDOG_USEC": "0O20"}, 8 * time.Microsecond, true},
		{"usec 0o bad digit", map[string]string{"WATCHDOG_USEC": "0o8"}, 0, false},
		{"usec trailing garbage", map[string]string{"WATCHDOG_USEC": "10x"}, 0, false},
		{"usec decimal point", map[string]string{"WATCHDOG_USEC": "1.5"}, 0, false},

		// WATCHDOG_PID unset skips the check.
		{"pid unset", map[string]string{"WATCHDOG_USEC": "2"}, time.Microsecond, true},
		// parse_pid("") fails, so an empty value disables the watchdog.
		{"pid empty", map[string]string{"WATCHDOG_USEC": "2", "WATCHDOG_PID": ""}, 0, false},
		{"pid match", map[string]string{"WATCHDOG_USEC": "2", "WATCHDOG_PID": "4242"}, time.Microsecond, true},
		{"pid mismatch", map[string]string{"WATCHDOG_USEC": "2", "WATCHDOG_PID": "4243"}, 0, false},
		// parse_pid uses the same base-0 parser as WATCHDOG_USEC.
		{"pid hex match", map[string]string{"WATCHDOG_USEC": "2", "WATCHDOG_PID": "0x1092"}, time.Microsecond, true},
		{"pid octal match", map[string]string{"WATCHDOG_USEC": "2", "WATCHDOG_PID": "010222"}, time.Microsecond, true},
		{"pid padded match", map[string]string{"WATCHDOG_USEC": "2", "WATCHDOG_PID": " +4242"}, time.Microsecond, true},
		{"pid trailing garbage", map[string]string{"WATCHDOG_USEC": "2", "WATCHDOG_PID": "4242a"}, 0, false},
		// parse_pid: pid_is_valid() needs p > 0; anything above INT32_MAX is
		// ERANGE, even when its low 32 bits would match.
		{"pid zero", map[string]string{"WATCHDOG_USEC": "2", "WATCHDOG_PID": "0"}, 0, false},
		{"pid negative", map[string]string{"WATCHDOG_USEC": "2", "WATCHDOG_PID": "-4242"}, 0, false},
		{"pid above int32", map[string]string{"WATCHDOG_USEC": "2", "WATCHDOG_PID": "4294971538"}, 0, false},
		// An invalid usec disables the watchdog whatever the pid says.
		{"usec invalid with matching pid", map[string]string{"WATCHDOG_USEC": "0", "WATCHDOG_PID": "4242"}, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := WatchdogInterval(lookup(tc.env), pid)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("got (%v,%v), want (%v,%v)", got, ok, tc.want, tc.ok)
			}
			if ok && got <= 0 {
				t.Fatalf("interval %v is not positive", got)
			}
		})
	}
}

// A one microsecond period gives a 500ns interval, the smallest the parser can
// return. KeepAlive must run a ticker at that rate without panicking.
func TestKeepAliveSmallestWatchdogInterval(t *testing.T) {
	interval, ok := WatchdogInterval(lookup(map[string]string{"WATCHDOG_USEC": "1"}), 1)
	if !ok || interval != 500*time.Nanosecond {
		t.Fatalf("WatchdogInterval(1us) = (%v, %v), want (500ns, true)", interval, ok)
	}
	n := New(env(map[string]string{"NOTIFY_SOCKET": "/tmp/sockguard-sdnotify-missing.sock"}))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pings := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		n.KeepAlive(ctx, interval, func() bool {
			if pings++; pings >= 3 {
				cancel()
			}
			return true
		}, func(error) {})
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("KeepAlive did not keep ticking at 500ns")
	}
	if pings < 3 {
		t.Fatalf("pings = %d, want at least 3", pings)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestKeepAlivePingsOnlyWhileHealthy(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sdn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "k.sock")
	conn := listen(t, sock)
	n := New(env(map[string]string{"NOTIFY_SOCKET": sock}))

	var healthy atomic.Bool
	healthy.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		n.KeepAlive(ctx, 10*time.Millisecond, healthy.Load, nil)
		close(done)
	}()

	if got := recv(t, conn); got != "WATCHDOG=1" {
		t.Fatalf("got %q", got)
	}
	healthy.Store(false)
	// Drain anything already in flight, then require silence.
	time.Sleep(50 * time.Millisecond)
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	buf := make([]byte, 64)
	for {
		if _, err := conn.Read(buf); err != nil {
			break
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("received a ping while unhealthy")
	}
	healthy.Store(true)
	if got := recv(t, conn); got != "WATCHDOG=1" {
		t.Fatalf("after recovery got %q", got)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("KeepAlive did not stop on cancel")
	}
}

func TestKeepAliveReportsSendErrors(t *testing.T) {
	n := New(env(map[string]string{"NOTIFY_SOCKET": "/tmp/sockguard-sdnotify-missing.sock"}))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errs := make(chan error, 1)
	go n.KeepAlive(ctx, time.Hour, nil, func(err error) {
		select {
		case errs <- err:
		default:
		}
	})
	select {
	case <-errs:
	case <-time.After(2 * time.Second):
		t.Fatal("no error reported")
	}
}
