package h2conn

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const h2ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// FuzzServeWire writes arbitrary bytes to a Serve'd connection, with and
// without a valid client preface in front. Whatever the peer sends, Serve
// must return once the peer is gone, close the connection, and never run the
// handler for a peer that did not send the preface.
func FuzzServeWire(f *testing.F) {
	settings := "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
	headers := "\x00\x00\x05\x01\x05\x00\x00\x00\x01\x82\x84\x86\x41\x00"
	f.Add([]byte(""), true)
	f.Add([]byte(settings), true)
	f.Add([]byte(settings+headers), true)
	f.Add([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), false)
	f.Add([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n"), false)
	f.Add([]byte("\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"), true)
	f.Add([]byte("\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"), true)

	f.Fuzz(func(t *testing.T, payload []byte, withPreface bool) {
		var handled atomic.Bool
		handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { handled.Store(true) })

		server, client := net.Pipe()
		done := make(chan error, 1)
		go func() {
			done <- Serve(context.Background(), server, ServerConfig{
				Handler:        handler,
				PrefaceTimeout: 500 * time.Millisecond,
				IdleTimeout:    time.Second,
			})
		}()

		data := payload
		if withPreface {
			data = append([]byte(h2ClientPreface), payload...)
		}
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		go func() {
			// Drain whatever the server writes so it never blocks on the pipe.
			buf := make([]byte, 4096)
			for {
				if _, err := client.Read(buf); err != nil {
					return
				}
			}
		}()
		_, _ = client.Write(data)
		_ = client.Close()

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("Serve did not return after the peer closed (preface=%v, %d payload bytes)", withPreface, len(payload))
		}
		if _, err := server.Write([]byte{0}); err == nil {
			t.Fatal("Serve returned without closing the connection")
		}
		if handled.Load() && !strings.HasPrefix(string(data), h2ClientPreface) {
			t.Fatalf("handler ran for a peer that never sent the client preface: %q", data)
		}
	})
}
