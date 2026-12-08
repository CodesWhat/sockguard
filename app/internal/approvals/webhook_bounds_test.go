package approvals

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func TestReadWebhookSecretRefusesDirectory(t *testing.T) {
	_, err := ReadWebhookSecret(t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("error = %v, want a regular file refusal", err)
	}
}

func TestNewWebhookRefusesDirectorySecret(t *testing.T) {
	_, err := NewWebhook(WebhookConfig{URL: "https://hooks.example.com/x", SecretFile: t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("NewWebhook error = %v, want a regular file refusal", err)
	}
}

// Notify racing Close must not panic, must not trip the race detector (no
// wg.Add concurrent with wg.Wait) and Close must return.
func TestWebhookNotifyRacesClose(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	for i := 0; i < 20; i++ {
		hook, err := NewWebhook(WebhookConfig{
			URL:        srv.URL,
			SecretFile: writeSecretFile(t, testWebhookSecret),
			timeout:    time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for n := 0; n < 20; n++ {
					hook.Notify(webhookEvent("race"))
				}
			}()
		}
		closed := make(chan struct{})
		go func() { hook.Close(); close(closed) }()
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatal("Close did not return")
		}
		wg.Wait()
		hook.Close() // a second Close is a no-op
	}
}

func TestWebhookNotifyAfterCloseIsIgnored(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	log := newResultLog()
	hook := newTestWebhook(t, srv.URL, testWebhookSecret, log, nil)
	hook.Close()
	hook.Notify(webhookEvent("late"))
	time.Sleep(50 * time.Millisecond)
	if hits.Load() != 0 || log.count(WebhookResultSent)+log.count(WebhookResultFailed)+log.count(WebhookResultDropped) != 0 {
		t.Fatalf("a notify after Close posted %d times and counted %v", hits.Load(), log.results)
	}
}

// A receiver that streams a huge answer is cut off at the read cap: the client
// closes the connection and the server's writes start failing long before the
// handler's own limit.
func TestWebhookResponseReadStopsAtCap(t *testing.T) {
	const handlerLimit = 256 << 20
	type result struct {
		written int
		err     error
	}
	done := make(chan result, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		chunk := make([]byte, 32<<10)
		fl, _ := w.(http.Flusher)
		written := 0
		for written < handlerLimit {
			n, err := w.Write(chunk)
			written += n
			if err != nil {
				done <- result{written, err}
				return
			}
			if fl != nil {
				fl.Flush()
			}
		}
		done <- result{written, nil}
	}))
	defer srv.Close()
	log := newResultLog()
	hook := newTestWebhook(t, srv.URL, testWebhookSecret, log, func(c *WebhookConfig) { c.timeout = 5 * time.Second })
	hook.Notify(webhookEvent("big"))
	log.wait(t, WebhookResultSent)
	select {
	case got := <-done:
		if got.err == nil {
			t.Fatalf("server wrote all %d bytes: the client never stopped reading", got.written)
		}
		if got.written >= handlerLimit {
			t.Fatalf("server wrote %d bytes before the close", got.written)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server never saw the client close the connection")
	}
}

// A receiver URL can carry a routing secret in its query. A failure must not
// put it in the log, whichever way the post failed.
func TestWebhookFailureLogsNeverCarryTheQuery(t *testing.T) {
	query := "key=" + strings.Repeat("q", 12) + strings.Repeat("Z", 12)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	tests := []struct {
		name string
		url  string
	}{
		{"server error", srv.URL + "/hook?" + query},
		{"connection refused", "http://127.0.0.1:1/hook?" + query},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf syncBuffer
			logger := slog.New(slog.NewTextHandler(&buf, nil))
			log := newResultLog()
			hook := newTestWebhook(t, tt.url, testWebhookSecret, log, func(c *WebhookConfig) { c.Logger = logger })
			hook.Notify(webhookEvent("leak"))
			log.wait(t, WebhookResultFailed)
			hook.Close() // waits for the post goroutine, which logs after counting
			out := buf.String()
			if !strings.Contains(out, "approvals webhook failed") {
				t.Fatalf("no failure log: %q", out)
			}
			for _, bad := range []string{query, "ZZZZ", "/hook", "key="} {
				if strings.Contains(out, bad) {
					t.Fatalf("log output %q contains %q", out, bad)
				}
			}
		})
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestTruncateUTF8(t *testing.T) {
	tests := []struct {
		name string
		in   string
		max  int
		want string
	}{
		{"short", "/x", 512, "/x"},
		{"exact", "abcd", 4, "abcd"},
		{"cut ascii", "abcdef", 4, "abcd"},
		{"cut on rune boundary", "abécd", 3, "ab"},
		{"keeps whole rune", "abécd", 4, "abé"},
		{"zero", "abc", 0, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := truncateUTF8(tt.in, tt.max)
			if got != tt.want || !utf8.ValidString(got) {
				t.Fatalf("truncateUTF8(%q, %d) = %q, want %q", tt.in, tt.max, got, tt.want)
			}
		})
	}
}

func TestWebhookPayloadBoundsThePath(t *testing.T) {
	bodies := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies <- b
	}))
	defer srv.Close()
	log := newResultLog()
	hook := newTestWebhook(t, srv.URL, testWebhookSecret, log, nil)
	ev := webhookEvent("longpath")
	// 2-byte runes after a 1-byte slash: byte 512 falls mid-rune if the cut is wrong.
	ev.Entry.Info.Path = "/" + strings.Repeat("é", 600)
	hook.Notify(ev)
	log.wait(t, WebhookResultSent)
	var got webhookPayload
	if err := json.Unmarshal(<-bodies, &got); err != nil {
		t.Fatal(err)
	}
	p := got.Approval.Path
	if len(p) > webhookMaxPath || len(p) < webhookMaxPath-1 || !utf8.ValidString(p) || !strings.HasPrefix(ev.Entry.Info.Path, p) {
		t.Fatalf("path is %d bytes (valid=%v), want a valid prefix of at most %d", len(p), utf8.ValidString(p), webhookMaxPath)
	}
}
