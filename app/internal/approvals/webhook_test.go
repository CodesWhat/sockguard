package approvals

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// testWebhookSecret is a synthetic 32-byte HMAC key, built at runtime so
// secret scanners do not flag a literal.
var testWebhookSecret = strings.Repeat("0123456789abcdef", 2)

func writeSecretFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "webhook.secret")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// resultLog collects Observe calls and lets a test wait for a count.
type resultLog struct {
	mu      sync.Mutex
	results []string
	ch      chan string
}

func newResultLog() *resultLog { return &resultLog{ch: make(chan string, 64)} }

func (l *resultLog) observe(r string) {
	l.mu.Lock()
	l.results = append(l.results, r)
	l.mu.Unlock()
	l.ch <- r
}

func (l *resultLog) count(r string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, got := range l.results {
		if got == r {
			n++
		}
	}
	return n
}

func (l *resultLog) wait(t *testing.T, want string) {
	t.Helper()
	select {
	case got := <-l.ch:
		if got != want {
			t.Fatalf("webhook result = %q, want %q", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("no webhook result, want %q", want)
	}
}

func webhookEvent(id string) Event {
	return Event{
		Type:    EventRequested,
		Profile: "ci",
		Entry: Entry{
			ID:      id,
			Profile: "ci",
			Created: time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC),
			Expires: time.Date(2026, 12, 7, 12, 10, 0, 0, time.UTC),
			Render:  []byte("Env: SECRET_LEAF_VALUE=hunter2"),
			Info: Info{
				Listener:  "main",
				Principal: "uid:1000",
				Method:    "POST",
				Path:      "/containers/create",
				Rule:      2,
				Flags:     []string{"privileged"},
			},
		},
	}
}

func newTestWebhook(t *testing.T, url string, secretContent string, log *resultLog, mod func(*WebhookConfig)) *Webhook {
	t.Helper()
	cfg := WebhookConfig{
		URL:        url,
		SecretFile: writeSecretFile(t, secretContent),
		Observe:    log.observe,
		Now:        func() time.Time { return time.Date(2026, 12, 7, 12, 0, 1, 0, time.UTC) },
		timeout:    500 * time.Millisecond,
	}
	if mod != nil {
		mod(&cfg)
	}
	w, err := NewWebhook(cfg)
	if err != nil {
		t.Fatalf("NewWebhook: %v", err)
	}
	t.Cleanup(w.Close)
	return w
}

func TestValidateWebhookURL(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		wantErr string
	}{
		{"https host", "https://hooks.example.com/sockguard", ""},
		{"https ip", "https://203.0.113.9:8443/x", ""},
		{"http localhost", "http://localhost:9000/x", ""},
		{"http loopback v4", "http://127.0.0.1:9000/x", ""},
		{"http other loopback v4", "http://127.1.2.3/x", ""},
		{"http loopback v6", "http://[::1]:9000/x", ""},
		{"http remote host", "http://hooks.example.com/x", "must use https unless"},
		{"http private ip", "http://10.0.0.5/x", "must use https unless"},
		{"http unspecified", "http://0.0.0.0/x", "must use https unless"},
		{"http lookalike", "http://localhost.example.com/x", "must use https unless"},
		{"ftp", "ftp://127.0.0.1/x", "scheme must be https"},
		{"no scheme", "hooks.example.com/x", "absolute URL"},
		{"empty host", "https:///x", "absolute URL"},
		{"credentials", "https://user:pw@hooks.example.com/x", "must not contain credentials"},
		{"garbage", "http://[::1", "not a valid URL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateWebhookURL(tt.url)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestReadWebhookSecret(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    string
		wantErr string
	}{
		{"exact minimum", strings.Repeat("a", 32), strings.Repeat("a", 32), ""},
		{"trailing newline trimmed", strings.Repeat("a", 32) + "\n", strings.Repeat("a", 32), ""},
		{"trailing crlf trimmed", strings.Repeat("a", 32) + "\r\n", strings.Repeat("a", 32), ""},
		{"short", strings.Repeat("a", 31), "", "at least 32 bytes, got 31"},
		{"short after trim", strings.Repeat("a", 31) + "\n\n", "", "at least 32 bytes, got 31"},
		{"empty", "", "", "at least 32 bytes, got 0"},
		{"too large", strings.Repeat("a", 4097), "", "larger than 4096 bytes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ReadWebhookSecret(writeSecretFile(t, tt.content))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want containing %q", err, tt.wantErr)
				}
				if err != nil && strings.Contains(err.Error(), "aaaa") {
					t.Fatalf("error leaks file content: %v", err)
				}
				return
			}
			if err != nil || string(got) != tt.want {
				t.Fatalf("got %q, %v; want %q", got, err, tt.want)
			}
		})
	}
	if _, err := ReadWebhookSecret(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("a missing file must be an error")
	}
	if _, err := ReadWebhookSecret(t.TempDir()); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("a directory error = %v, want regular file refusal", err)
	}
}

// TestSignWebhookBodyMatchesDocumentedRecipe pins the algorithm the docs
// describe: HMAC-SHA256 over the raw body, lowercase hex, "sha256=" prefix.
func TestSignWebhookBodyMatchesDocumentedRecipe(t *testing.T) {
	body := []byte(`{"event":"approval.requested"}`)
	// Computed independently with Python's hmac module.
	const want = "sha256=24ce8c6ece16debf61380c0a615b924114384e2287b38424f22aa96e2f3efc9f"
	if got := SignWebhookBody([]byte(testWebhookSecret), body); got != want {
		t.Fatalf("signature = %s, want %s", got, want)
	}
	mac := hmac.New(sha256.New, []byte(testWebhookSecret))
	mac.Write(body)
	if got := "sha256=" + hex.EncodeToString(mac.Sum(nil)); got != want {
		t.Fatalf("recipe = %s, want %s", got, want)
	}
}

func TestNewWebhookRefusals(t *testing.T) {
	good := writeSecretFile(t, testWebhookSecret)
	tests := []struct {
		name    string
		cfg     WebhookConfig
		wantErr string
	}{
		{"remote http", WebhookConfig{URL: "http://hooks.example.com/x", SecretFile: good}, "webhook url must use https"},
		{"no secret file", WebhookConfig{URL: "https://hooks.example.com/x"}, "secret_file is required"},
		{"missing secret file", WebhookConfig{URL: "https://hooks.example.com/x", SecretFile: filepath.Join(t.TempDir(), "nope")}, "secret_file"},
		{"short secret", WebhookConfig{URL: "https://hooks.example.com/x", SecretFile: writeSecretFile(t, "short")}, "at least 32 bytes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w, err := NewWebhook(tt.cfg)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want containing %q", err, tt.wantErr)
			}
			if w != nil {
				t.Fatal("a refused webhook must be nil")
			}
		})
	}
}

func TestWebhookPostIsSignedAndLeafFree(t *testing.T) {
	type got struct {
		body []byte
		sig  string
		ct   string
	}
	received := make(chan got, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		received <- got{b, r.Header.Get(WebhookSignatureHeader), r.Header.Get("Content-Type")}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	log := newResultLog()
	hook := newTestWebhook(t, srv.URL, testWebhookSecret+"\n", log, nil)
	hook.Notify(webhookEvent("abcdef0123456789"))
	log.wait(t, WebhookResultSent)

	r := <-received
	// The documented recipe, run by the receiver.
	mac := hmac.New(sha256.New, []byte(testWebhookSecret))
	mac.Write(r.body)
	if want := "sha256=" + hex.EncodeToString(mac.Sum(nil)); r.sig != want {
		t.Fatalf("signature header = %q, want %q", r.sig, want)
	}
	if r.ct != "application/json" {
		t.Fatalf("content type = %q", r.ct)
	}
	for _, leaf := range []string{"SECRET_LEAF_VALUE", "hunter2", "Env:"} {
		if strings.Contains(string(r.body), leaf) {
			t.Fatalf("payload carries a leaf value %q: %s", leaf, r.body)
		}
	}
	var p struct {
		Event    string    `json:"event"`
		SentAt   time.Time `json:"sent_at"`
		Approval struct {
			ID        string   `json:"id"`
			Profile   string   `json:"profile"`
			Method    string   `json:"method"`
			Path      string   `json:"path"`
			Rule      int      `json:"rule"`
			RiskFlags []string `json:"risk_flags"`
		} `json:"approval"`
	}
	dec := json.NewDecoder(strings.NewReader(string(r.body)))
	if err := dec.Decode(&p); err != nil {
		t.Fatal(err)
	}
	if p.Event != WebhookEventRequested || p.Approval.ID != "abcdef0123456789" || p.Approval.Profile != "ci" ||
		p.Approval.Method != "POST" || p.Approval.Path != "/containers/create" || p.Approval.Rule != 2 ||
		len(p.Approval.RiskFlags) != 1 || p.Approval.RiskFlags[0] != "privileged" {
		t.Fatalf("payload = %+v", p)
	}
	if !p.SentAt.Equal(time.Date(2026, 12, 7, 12, 0, 1, 0, time.UTC)) {
		t.Fatalf("sent_at = %v, want the send time inside the signed body", p.SentAt)
	}
}

func TestWebhookNoRiskFlagsIsEmptyList(t *testing.T) {
	received := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		received <- b
	}))
	defer srv.Close()
	log := newResultLog()
	hook := newTestWebhook(t, srv.URL, testWebhookSecret, log, nil)
	ev := webhookEvent("id1")
	ev.Entry.Info.Flags = nil
	hook.Notify(ev)
	log.wait(t, WebhookResultSent)
	if b := <-received; !strings.Contains(string(b), `"risk_flags":[]`) {
		t.Fatalf("body = %s", b)
	}
}

func TestWebhookHTTPS(t *testing.T) {
	received := make(chan string, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- r.Header.Get(WebhookSignatureHeader)
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	log := newResultLog()
	hook := newTestWebhook(t, srv.URL, testWebhookSecret, log, func(c *WebhookConfig) {
		c.tlsConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	})
	hook.Notify(webhookEvent("id1"))
	log.wait(t, WebhookResultSent)
	if sig := <-received; !strings.HasPrefix(sig, "sha256=") {
		t.Fatalf("signature = %q", sig)
	}
}

func TestWebhookIgnoresOtherEvents(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	log := newResultLog()
	hook := newTestWebhook(t, srv.URL, testWebhookSecret, log, nil)
	for _, typ := range []EventType{EventDeduplicated, EventApproved, EventDenied, EventExpired, EventCancelled, EventConsumed, EventStale, EventQueueFull, EventRateLimited} {
		ev := webhookEvent("id1")
		ev.Type = typ
		hook.Notify(ev)
	}
	empty := webhookEvent("")
	hook.Notify(empty)
	var nilHook *Webhook
	nilHook.Notify(webhookEvent("id1"))
	nilHook.Close()
	hook.Close()
	if hits.Load() != 0 || len(log.results) != 0 {
		t.Fatalf("hits = %d, results = %v; only a new ask may notify", hits.Load(), log.results)
	}
}

// TestWebhookFailuresDoNotDelayTheHold covers a redirect, a slow receiver, a
// non-2xx answer, a refused connection and a vanished secret file. Each counts
// as failed and none holds Notify up.
func TestWebhookFailuresDoNotDelayTheHold(t *testing.T) {
	var elsewhereHits atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhereHits.Add(1)
	}))
	defer elsewhere.Close()

	tests := []struct {
		name    string
		handler http.HandlerFunc
		url     func(srvURL string) string
		breakFn func(secretPath string)
	}{
		{
			name: "redirect",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
			},
		},
		{
			name: "slow receiver",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				<-r.Context().Done()
			},
		},
		{
			name:    "server error",
			handler: func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) },
		},
		{
			name:    "connection refused",
			handler: func(w http.ResponseWriter, r *http.Request) {},
			url:     func(string) string { return "http://127.0.0.1:1/" },
		},
		{
			name:    "secret file removed after start",
			handler: func(w http.ResponseWriter, r *http.Request) {},
			breakFn: func(p string) { _ = os.Remove(p) },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(tt.handler)
			defer srv.Close()
			url := srv.URL
			if tt.url != nil {
				url = tt.url(srv.URL)
			}
			log := newResultLog()
			hook := newTestWebhook(t, url, testWebhookSecret, log, func(c *WebhookConfig) {
				c.timeout = 200 * time.Millisecond
			})
			if tt.breakFn != nil {
				tt.breakFn(hook.secretFile)
			}
			start := time.Now()
			hook.Notify(webhookEvent("id1"))
			if d := time.Since(start); d > 100*time.Millisecond {
				t.Fatalf("Notify took %v, it must not wait for the network", d)
			}
			log.wait(t, WebhookResultFailed)
			if got := elsewhereHits.Load(); got != 0 {
				t.Fatalf("redirect was followed: %d hits", got)
			}
		})
	}
}

func TestWebhookTotalTimeoutBoundsASlowBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		for i := 0; i < 50; i++ {
			if _, err := io.WriteString(w, "x"); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(20 * time.Millisecond)
		}
	}))
	defer srv.Close()
	log := newResultLog()
	hook := newTestWebhook(t, srv.URL, testWebhookSecret, log, func(c *WebhookConfig) {
		c.timeout = 150 * time.Millisecond
	})
	start := time.Now()
	hook.Notify(webhookEvent("id1"))
	// The status was 200, but the body ran past the total deadline. The answer
	// is ignored, so the post still counts as sent once the read stops.
	select {
	case <-log.ch:
	case <-time.After(3 * time.Second):
		t.Fatal("post never finished")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("post ran %v, want it cut off near the 150ms deadline", d)
	}
}

func TestWebhookNoEnvironmentProxy(t *testing.T) {
	log := newResultLog()
	hook := newTestWebhook(t, "https://hooks.example.com/x", testWebhookSecret, log, nil)
	tr, ok := hook.client.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("transport = %#v, want a transport with no proxy", hook.client.Transport)
	}
	if hook.client.CheckRedirect == nil {
		t.Fatal("redirects must be refused")
	}
}

func TestWebhookReadsSecretPerPost(t *testing.T) {
	sigs := make(chan string, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sigs <- r.Header.Get(WebhookSignatureHeader) + "|" + string(b)
	}))
	defer srv.Close()
	log := newResultLog()
	hook := newTestWebhook(t, srv.URL, testWebhookSecret, log, nil)

	hook.Notify(webhookEvent("id1"))
	log.wait(t, WebhookResultSent)
	rotated := strings.Repeat("z", 40)
	if err := os.WriteFile(hook.secretFile, []byte(rotated), 0o600); err != nil {
		t.Fatal(err)
	}
	hook.Notify(webhookEvent("id2"))
	log.wait(t, WebhookResultSent)

	for i, key := range []string{testWebhookSecret, rotated} {
		sig, body, _ := strings.Cut(<-sigs, "|")
		if want := SignWebhookBody([]byte(key), []byte(body)); sig != want {
			t.Fatalf("post %d signed with the wrong secret: %s != %s", i+1, sig, want)
		}
	}
}

func TestWebhookAtMostFourPostsAtOnce(t *testing.T) {
	var running, peak atomic.Int32
	entered := make(chan struct{}, 16)
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := running.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		entered <- struct{}{}
		<-release
		running.Add(-1)
	}))
	defer srv.Close()
	// Registered after srv.Close so it runs first: a failed assertion must not
	// leave handlers parked on release, which would hang srv.Close.
	defer unblock()

	log := newResultLog()
	hook := newTestWebhook(t, srv.URL, testWebhookSecret, log, func(c *WebhookConfig) {
		c.timeout = 5 * time.Second
	})
	for i := 0; i < 4; i++ {
		hook.Notify(webhookEvent("fill"))
	}
	for i := 0; i < 4; i++ {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("posts did not start")
		}
	}
	start := time.Now()
	for i := 0; i < 6; i++ {
		hook.Notify(webhookEvent("extra"))
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Fatalf("full-semaphore Notify took %v", d)
	}
	for i := 0; i < 6; i++ {
		log.wait(t, WebhookResultDropped)
	}
	unblock()
	for i := 0; i < 4; i++ {
		log.wait(t, WebhookResultSent)
	}
	if peak.Load() > 4 {
		t.Fatalf("peak concurrent posts = %d, want at most 4", peak.Load())
	}
	// A sent observation happens before the deferred semaphore release, so
	// wait for every slot to be free before reusing one.
	deadline := time.Now().Add(5 * time.Second)
	for len(hook.sem) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("semaphore slots were not released")
		}
		time.Sleep(time.Millisecond)
	}
	hook.Notify(webhookEvent("after"))
	log.wait(t, WebhookResultSent)
	if got := log.count(WebhookResultDropped); got != 6 {
		t.Fatalf("dropped = %d, want 6", got)
	}
}

func TestWebhookCloseCancelsInFlightPosts(t *testing.T) {
	started := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		started <- struct{}{}
		<-r.Context().Done()
	}))
	defer srv.Close()
	log := newResultLog()
	hook := newTestWebhook(t, srv.URL, testWebhookSecret, log, func(c *WebhookConfig) {
		c.timeout = 10 * time.Second
	})
	hook.Notify(webhookEvent("id1"))
	<-started
	done := make(chan struct{})
	go func() { hook.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not cancel the in-flight post")
	}
}

// blockingHandler parks every log call until released, standing in for a stuck
// log sink.
type blockingHandler struct {
	entered chan struct{}
	release chan struct{}
}

func (h *blockingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *blockingHandler) Handle(context.Context, slog.Record) error {
	select {
	case h.entered <- struct{}{}:
	default:
	}
	<-h.release
	return nil
}
func (h *blockingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *blockingHandler) WithGroup(string) slog.Handler      { return h }

func TestWebhookDropDoesNotBlockOnLogSink(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	srvRelease := make(chan struct{})
	var srvOnce sync.Once
	srvUnblock := func() { srvOnce.Do(func() { close(srvRelease) }) }
	entered := make(chan struct{}, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-srvRelease
	}))
	defer srv.Close()
	defer srvUnblock()
	defer unblock()

	h := &blockingHandler{entered: make(chan struct{}, 1), release: release}
	log := newResultLog()
	hook := newTestWebhook(t, srv.URL, testWebhookSecret, log, func(c *WebhookConfig) {
		c.timeout = 5 * time.Second
		c.Logger = slog.New(h)
	})
	for i := 0; i < 4; i++ {
		hook.Notify(webhookEvent("fill"))
	}
	for i := 0; i < 4; i++ {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("posts did not start")
		}
	}
	done := make(chan struct{})
	go func() {
		for i := 0; i < 20; i++ {
			hook.Notify(webhookEvent("extra"))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Notify blocked on a stuck log sink")
	}
	for i := 0; i < 20; i++ {
		log.wait(t, WebhookResultDropped)
	}
	select {
	case <-h.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("drop warning never reached the logger")
	}
}
