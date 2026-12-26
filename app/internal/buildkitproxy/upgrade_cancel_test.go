package buildkitproxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// cancelOnDeadlineClear cancels when the handshake deadline is lifted, the last
// step before dialDaemonH2C hands the connection out.
type cancelOnDeadlineClear struct {
	net.Conn
	cancel context.CancelFunc
}

func (c cancelOnDeadlineClear) SetDeadline(t time.Time) error {
	if t.IsZero() {
		c.cancel()
	}
	return c.Conn.SetDeadline(t)
}

func TestDialDaemonH2CStopsWhenCanceled(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		daemon func(net.Conn)
		// atReturn cancels once the handshake is done instead of during it.
		atReturn bool
	}{
		{name: "daemon never reads the request", daemon: func(net.Conn) {}},
		{name: "daemon never answers", daemon: func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }},
		{name: "canceled as the handshake finishes", atReturn: true, daemon: func(c net.Conn) {
			if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
				return
			}
			_, _ = io.WriteString(c, "HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n")
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			daemonSide, dialerSide := net.Pipe()
			defer func() { _ = daemonSide.Close() }()
			go tt.daemon(daemonSide)

			// The deadline is far off, so only the cancel can end the wait.
			parent, stop := context.WithTimeout(context.Background(), time.Minute)
			defer stop()
			ctx, cancel := context.WithCancel(parent)
			defer cancel()
			var conn net.Conn = dialerSide
			if tt.atReturn {
				conn = cancelOnDeadlineClear{Conn: dialerSide, cancel: cancel}
			} else {
				time.AfterFunc(20*time.Millisecond, cancel)
			}

			result := make(chan error, 1)
			go func() {
				got, _, err := dialDaemonH2C(ctx, &fakeDialer{conn: conn}, "/session", http.Header{})
				if got != nil {
					err = errors.New("a connection was handed out")
				}
				result <- err
			}()
			select {
			case err := <-result:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("error = %v, want %v", err, context.Canceled)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("the handshake ignored the cancel")
			}
			if _, err := dialerSide.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("write after cancel = %v, want a closed connection", err)
			}
		})
	}
}
