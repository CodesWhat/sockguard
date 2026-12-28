package buildkitproxy

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/credentialstream"
)

func TestMediatorEndsTunnelsWithTheCredential(t *testing.T) {
	for _, tt := range []struct {
		endpoint string
		cause    credentialstream.Cause
	}{
		{"/session", credentialstream.CauseExpired},
		{"/grpc", credentialstream.CauseExpired},
		{"/session", credentialstream.CauseRemoved},
		{"/grpc", credentialstream.CauseRemoved},
	} {
		endpoint := tt.endpoint
		t.Run(endpoint+" "+string(tt.cause), func(t *testing.T) {
			daemonSide, dialerSide := net.Pipe()
			defer func() { _ = daemonSide.Close() }()

			var expired atomic.Bool
			var ended atomic.Int32
			base := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
			store := credentialstream.NewStore()
			stream := &credentialstream.Stream{
				State: store.State(credentialstream.Credential{ID: "team-a", Profile: "p"},
					credentialstream.Lifetime{Expires: base.Add(time.Hour), HasExpiry: true}),
				Profile:      "p",
				CredentialID: "team-a",
				Logger:       noopLogger(),
				OnStreamEnd: func(_, _ string, cause credentialstream.Cause) {
					if cause == tt.cause {
						ended.Add(1)
					}
				},
				Now: func() time.Time {
					if expired.Load() {
						return base.Add(2 * time.Hour)
					}
					return base
				},
				NewTimer: func(time.Duration) (<-chan time.Time, func()) {
					timer := time.NewTimer(time.Millisecond)
					return timer.C, func() { timer.Stop() }
				},
			}

			m := NewMediator(&fakeDialer{conn: dialerSide}, noopLogger())
			returned := make(chan struct{})
			front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(returned)
				r = r.WithContext(credentialstream.WithContext(r.Context(), stream))
				key := SessionKey{ClientIdentity: "c", Profile: "p"}
				if endpoint == "/session" {
					m.ServeSession(w, r, allowAllPolicy, key)
					return
				}
				m.ServeGRPC(w, r, allowAllPolicy, key)
			}))
			defer front.Close()

			daemonGone := make(chan struct{})
			go func() {
				br := bufio.NewReader(daemonSide)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				_ = req.Body.Close()
				_, _ = daemonSide.Write([]byte("HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n"))
				_, _ = io.Copy(io.Discard, br)
				close(daemonGone)
			}()

			client, err := net.Dial("tcp", front.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = client.Close() }()
			_ = client.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = io.WriteString(client, "POST "+endpoint+" HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n"+
				sessionUUIDHeader+": "+testBuildkitSessionID+"\r\n\r\n")
			br := bufio.NewReader(client)
			resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
			if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("upgrade response = %v, %v", resp, err)
			}
			if m.Registry.Len() != 1 {
				deadline := time.Now().Add(time.Second)
				for m.Registry.Len() != 1 && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
				}
			}
			if m.Registry.Len() != 1 {
				t.Fatalf("registry.Len() = %d with the tunnel open, want 1", m.Registry.Len())
			}

			if tt.cause == credentialstream.CauseRemoved {
				store.Apply(nil)
			} else {
				expired.Store(true)
			}
			// The HTTP/2 preface may already be on the wire; the read ends
			// when sockguard closes the tunnel.
			_, _ = io.Copy(io.Discard, br)
			for name, done := range map[string]chan struct{}{"handler": returned, "daemon leg": daemonGone} {
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					t.Fatalf("%s still open after the end", name)
				}
			}
			if m.Registry.Len() != 0 {
				t.Fatalf("registry.Len() = %d after the end, want 0", m.Registry.Len())
			}
			if ended.Load() != 1 {
				t.Fatalf("ended = %d, want 1", ended.Load())
			}
		})
	}
}

// A credential removed while the daemon still hasn't answered the upgrade gets
// its 401 at once, not after the dial timeout.
func TestMediatorEndsAStalledHandshakeWithTheCredential(t *testing.T) {
	daemonSide, dialerSide := net.Pipe()
	defer func() { _ = daemonSide.Close() }()
	asked := make(chan struct{})
	go func() {
		br := bufio.NewReader(daemonSide)
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		close(asked)
		_, _ = io.Copy(io.Discard, br)
	}()

	store := credentialstream.NewStore()
	stream := &credentialstream.Stream{
		State: store.State(credentialstream.Credential{ID: "team-a", Profile: "p"}, credentialstream.Lifetime{}),
	}
	m := NewMediator(&fakeDialer{conn: dialerSide}, noopLogger())
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(credentialstream.WithContext(r.Context(), stream))
		m.ServeGRPC(w, r, allowAllPolicy, SessionKey{ClientIdentity: "c", Profile: "p"})
	}))
	defer front.Close()

	go func() { <-asked; store.Apply(nil) }()
	req, err := http.NewRequest(http.MethodPost, front.URL+"/grpc", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "h2c")
	client := &http.Client{Timeout: h2cDialTimeout / 2}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("no answer before the dial timeout: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
}
