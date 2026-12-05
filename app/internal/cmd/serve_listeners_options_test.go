package cmd

import (
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
)

// TestRequiredListenerDoesNotAnswerOptionsStarItself covers OPTIONS *. net/http
// replies 200 to it from the server itself, before any handler runs, so on a
// listener that requires a header credential an unauthenticated client would get
// an answer without passing the authentication layer. The server option that
// turns that default off is set exactly for required listeners.
func TestRequiredListenerDoesNotAnswerOptionsStarItself(t *testing.T) {
	for name, tc := range map[string]struct {
		mode          string
		wantSelfReply bool
	}{
		"required": {config.HeaderCredentialsRequired, false},
		"optional": {config.HeaderCredentialsOptional, true},
		"unset":    {"", true},
	} {
		t.Run(name, func(t *testing.T) {
			var handlerHits atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				handlerHits.Add(1)
				w.Header().Set("WWW-Authenticate", `Sockguard-Credential realm="sockguard"`)
				w.WriteHeader(http.StatusUnauthorized)
			})
			listen := config.ListenConfig{Socket: "/run/s.sock", HeaderCredentials: tc.mode}
			srv := newMainListenerServer(handler, inbound.Identity{Name: "main", Role: inbound.RoleMain, Network: inbound.NetworkUnix}, listen)
			if got := srv.DisableGeneralOptionsHandler; got == tc.wantSelfReply {
				t.Fatalf("DisableGeneralOptionsHandler = %v for header_credentials %q", got, tc.mode)
			}

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			go func() { _ = srv.Serve(ln) }()
			t.Cleanup(func() { _ = srv.Close() })

			conn, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.WriteString(conn, "OPTIONS * HTTP/1.1\r\nHost: sockguard.test\r\nConnection: close\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(conn)
			resp := string(raw)

			if tc.wantSelfReply {
				if !strings.HasPrefix(resp, "HTTP/1.1 200 ") || handlerHits.Load() != 0 {
					t.Fatalf("optional listener: hits %d, response %q, want net/http's own 200", handlerHits.Load(), resp)
				}
				return
			}
			if handlerHits.Load() != 1 || !strings.HasPrefix(resp, "HTTP/1.1 401 ") {
				t.Fatalf("required listener: hits %d, response %q, want the request to reach the chain and be refused", handlerHits.Load(), resp)
			}
		})
	}
}
