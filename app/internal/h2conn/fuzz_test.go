package h2conn

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const h2ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// h2SettingsFrame is an empty client SETTINGS frame, and h2GetHeadersFrame a
// HEADERS frame on stream 1 (END_STREAM|END_HEADERS) carrying GET http / with
// an empty authority.
const (
	h2SettingsFrame   = "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
	h2GetHeadersFrame = "\x00\x00\x05\x01\x05\x00\x00\x00\x01\x82\x84\x86\x41\x00"
)

// closeRecorder reports when Serve closes its end of the connection.
type closeRecorder struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeRecorder) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// serveWire runs Serve on one end of a pipe and returns the client end, the
// recorder on the server end, a channel closed when Serve returns, and a flag
// set when the handler runs.
func serveWire(prefaceTimeout time.Duration) (net.Conn, *closeRecorder, <-chan struct{}, *atomic.Bool) {
	var handled atomic.Bool
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { handled.Store(true) })
	serverEnd, client := net.Pipe()
	server := &closeRecorder{Conn: serverEnd}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = Serve(context.Background(), server, ServerConfig{
			Handler:        handler,
			PrefaceTimeout: prefaceTimeout,
			IdleTimeout:    time.Second,
		})
	}()
	return client, server, done, &handled
}

// TestServeWireValidRequestReachesHandler is the positive control for the fuzz
// target below: the preface, SETTINGS and a GET HEADERS frame must run the
// handler, so a Serve that returns immediately cannot pass the fuzz oracle.
func TestServeWireValidRequestReachesHandler(t *testing.T) {
	client, server, done, handled := serveWire(time.Second)
	defer client.Close()
	go func() { _, _ = io.Copy(io.Discard, client) }()

	_ = client.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(client, h2ClientPreface+h2SettingsFrame+h2GetHeadersFrame); err != nil {
		t.Fatalf("writing the request: %v", err)
	}
	deadline := time.After(2 * time.Second)
	for !handled.Load() {
		select {
		case <-done:
			t.Fatal("Serve returned before the handler ran")
		case <-deadline:
			t.Fatal("handler did not run for a valid preface, SETTINGS and GET HEADERS")
		case <-time.After(5 * time.Millisecond):
		}
	}
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after the peer closed")
	}
	if !server.closed.Load() {
		t.Fatal("Serve returned without closing its end of the connection")
	}
}

// FuzzServeWire writes arbitrary bytes to a Serve'd connection, with and
// without a valid client preface in front. A peer that does not open with the
// preface must be hung up on by Serve itself, while the peer is still
// connected. A peer that does must see Serve return and close its end once it
// goes away. The handler never runs without the preface.
func FuzzServeWire(f *testing.F) {
	f.Add([]byte(""), true)
	f.Add([]byte(h2SettingsFrame), true)
	f.Add([]byte(h2SettingsFrame+h2GetHeadersFrame), true)
	f.Add([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), false)
	f.Add([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n"), false)
	f.Add([]byte("\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"), true)
	f.Add([]byte("\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"), true)

	f.Fuzz(func(t *testing.T, payload []byte, withPreface bool) {
		data := payload
		if withPreface {
			data = append([]byte(h2ClientPreface), payload...)
		}
		hasPreface := strings.HasPrefix(string(data), h2ClientPreface)

		client, server, done, handled := serveWire(100 * time.Millisecond)
		defer client.Close()

		// Drain what the server writes so it never blocks on the pipe.
		drained := make(chan struct{})
		go func() {
			defer close(drained)
			_, _ = io.Copy(io.Discard, client)
		}()
		written := make(chan struct{})
		go func() {
			defer close(written)
			_ = client.SetWriteDeadline(time.Now().Add(3 * time.Second))
			_, _ = client.Write(data)
		}()

		if !hasPreface {
			// Serve has to end this connection on its own: the client is
			// still open, so only Serve closing its end can end the drain.
			select {
			case <-drained:
			case <-time.After(5 * time.Second):
				t.Fatalf("Serve did not hang up on a peer that never sent the preface: %q", data)
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatalf("Serve did not return after hanging up: %q", data)
			}
			if !server.closed.Load() {
				t.Fatalf("Serve returned without closing its end of the connection: %q", data)
			}
			if handled.Load() {
				t.Fatalf("handler ran for a peer that never sent the client preface: %q", data)
			}
			return
		}

		select {
		case <-written:
		case <-done:
		case <-time.After(4 * time.Second):
			t.Fatalf("Serve stopped reading with the peer still connected: %d bytes", len(data))
		}
		_ = client.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("Serve did not return after the peer closed: %d payload bytes", len(payload))
		}
		if !server.closed.Load() {
			t.Fatal("Serve returned without closing its end of the connection")
		}
	})
}
