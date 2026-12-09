package approvals

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/codeswhat/sockguard/v3/app/internal/boundedio"
)

// truncateUTF8 cuts s to at most max bytes without splitting a rune.
func truncateUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max]
}

const (
	// WebhookSecretMinBytes is the shortest accepted HMAC secret, counted after
	// trailing newlines are trimmed.
	WebhookSecretMinBytes = 32
	// webhookSecretMaxBytes bounds the secret file read.
	webhookSecretMaxBytes = 4096
	// webhookTimeout is the total time one post may take, dial to last byte.
	webhookTimeout = 5 * time.Second
	// webhookMaxInFlight is how many posts may run at once. A post that finds
	// every slot busy is dropped, not queued.
	webhookMaxInFlight = 4
	// webhookMaxResponse is how much of the receiver's answer is read. The
	// answer is otherwise ignored.
	webhookMaxResponse = 4 << 10
	// webhookMaxPath bounds the request path in the payload. The path comes
	// from the client, so it is cut rather than trusted to be short.
	// Invalid UTF-8 is replaced before the cut: JSON encoding would otherwise
	// turn each stray byte into a three byte U+FFFD after it.
	webhookMaxPath = 512

	// WebhookSignatureHeader carries "sha256=" and the lowercase hex HMAC-SHA256
	// of the raw request body.
	WebhookSignatureHeader = "X-Sockguard-Signature"

	// WebhookEventRequested is the payload type of a new ask.
	WebhookEventRequested = "approval.requested"

	// Results counted by sockguard_approval_webhook_total.
	WebhookResultSent    = "sent"
	WebhookResultFailed  = "failed"
	WebhookResultDropped = "dropped"
)

// ValidateWebhookURL checks an approvals.webhook.url. The receiver must be
// https, or http on a loopback address, and the URL may not carry credentials.
// "localhost" counts as loopback; any other name does not, because a name can
// resolve to anything.
func ValidateWebhookURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("is not a valid URL")
	}
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("must be an absolute URL with a host")
	}
	if u.User != nil {
		return errors.New("must not contain credentials")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
		return errors.New("must use https unless the host is a loopback address (localhost, 127.0.0.0/8 or ::1)")
	default:
		return fmt.Errorf("scheme must be https, or http on a loopback address, got %q", u.Scheme)
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ReadWebhookSecret reads the HMAC secret file. Trailing CR and LF bytes are
// trimmed so a file written by echo and a value read with $(cat file) agree.
// The error never contains file content.
func ReadWebhookSecret(path string) ([]byte, error) {
	// boundedio opens with O_NONBLOCK on unix and checks the opened
	// descriptor, so a path swapped to a FIFO between a check and the open
	// cannot stall the read. Symlinks are followed, as secret mounts use them.
	raw, err := boundedio.ReadFile(path, webhookSecretMaxBytes)
	if err != nil {
		switch {
		case errors.Is(err, boundedio.ErrNotRegular):
			return nil, errors.New("must be a regular file")
		case errors.Is(err, boundedio.ErrTooLarge):
			return nil, fmt.Errorf("is larger than %d bytes", webhookSecretMaxBytes)
		}
		return nil, err
	}
	secret := bytes.TrimRight(raw, "\r\n")
	if len(secret) < WebhookSecretMinBytes {
		return nil, fmt.Errorf("must hold at least %d bytes, got %d", WebhookSecretMinBytes, len(secret))
	}
	return secret, nil
}

// SignWebhookBody returns the X-Sockguard-Signature header value for body.
func SignWebhookBody(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// WebhookConfig configures NewWebhook.
type WebhookConfig struct {
	URL        string
	SecretFile string
	// Observe, when set, is called once per notification with a Webhook*
	// result. It must not block.
	Observe func(result string)
	Logger  *slog.Logger
	// Now stamps sent_at. Defaults to time.Now.
	Now func() time.Time

	// timeout and tlsConfig let tests shorten the deadline and trust a test
	// server. They are not reachable from configuration.
	timeout   time.Duration
	tlsConfig *tls.Config
}

// Webhook notifies a receiver about new asks. It is notify only: the answer is
// ignored, nothing a receiver sends can decide an ask, and Notify never waits
// for the network.
type Webhook struct {
	url        string
	secretFile string
	observe    func(string)
	logger     *slog.Logger
	now        func() time.Time
	client     *http.Client

	sem chan struct{}
	// dropWarn hands drop warnings to one goroutine so a stuck log sink
	// cannot block the approval goroutine that called Notify.
	dropWarn chan string
	ctx      context.Context
	cancel   context.CancelFunc

	// mu orders wg.Add against Close's wg.Wait: Notify adds under it and only
	// while closed is false, so an Add never races a Wait.
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

// NewWebhook validates the URL and secret file and returns a ready sender. The
// secret is read again for every post, so a rotated file takes effect without
// a restart, but a missing or short file is refused here.
func NewWebhook(cfg WebhookConfig) (*Webhook, error) {
	if err := ValidateWebhookURL(cfg.URL); err != nil {
		return nil, fmt.Errorf("approvals webhook url %w", err)
	}
	if cfg.SecretFile == "" {
		return nil, errors.New("approvals webhook secret_file is required")
	}
	if _, err := ReadWebhookSecret(cfg.SecretFile); err != nil {
		return nil, fmt.Errorf("approvals webhook secret_file %w", err)
	}
	timeout := cfg.timeout
	if timeout <= 0 {
		timeout = webhookTimeout
	}
	transport := &http.Transport{
		// No environment proxies: HTTP_PROXY must not redirect the payload.
		Proxy:                 nil,
		DisableKeepAlives:     true,
		TLSClientConfig:       cfg.tlsConfig,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}
	w := &Webhook{
		url:        cfg.URL,
		secretFile: cfg.SecretFile,
		observe:    cfg.Observe,
		logger:     cfg.Logger,
		now:        cfg.Now,
		client: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			// A redirect is not followed: it would send the signed body
			// somewhere the operator did not name. The 3xx answer counts as
			// a failure.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		sem:      make(chan struct{}, webhookMaxInFlight),
		dropWarn: make(chan string, 1),
	}
	if w.now == nil {
		w.now = time.Now
	}
	w.ctx, w.cancel = context.WithCancel(context.Background())
	if w.logger != nil {
		go w.drainDropWarnings()
	}
	return w, nil
}

// drainDropWarnings is the one goroutine that logs drops. It exits on Close and
// is not waited for, so a log sink that never returns cannot hang shutdown.
func (w *Webhook) drainDropWarnings() {
	for {
		select {
		case <-w.ctx.Done():
			return
		case id := <-w.dropWarn:
			w.warn("approvals webhook dropped: four posts already in flight", id, "")
		}
	}
}

// webhookPayload is the signed body. It carries the envelope and the risk
// flags and never a request leaf, a rendering or a header value.
type webhookPayload struct {
	Event    string          `json:"event"`
	SentAt   time.Time       `json:"sent_at"`
	Approval webhookApproval `json:"approval"`
}

type webhookApproval struct {
	ID        string    `json:"id"`
	Profile   string    `json:"profile"`
	Listener  string    `json:"listener,omitempty"`
	Principal string    `json:"principal,omitempty"`
	Method    string    `json:"method,omitempty"`
	Path      string    `json:"path,omitempty"`
	Rule      int       `json:"rule,omitempty"`
	RiskFlags []string  `json:"risk_flags"`
	Created   time.Time `json:"created"`
	Expires   time.Time `json:"expires"`
}

// Notify sends one post for a new ask and ignores every other event. It
// returns at once: the post runs on its own goroutine, and when four posts are
// already running this one is dropped and counted. After Close, Notify does
// nothing and counts nothing: the process is shutting down.
func (w *Webhook) Notify(ev Event) {
	if w == nil || ev.Type != EventRequested || ev.Entry.ID == "" {
		return
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	select {
	case w.sem <- struct{}{}:
	default:
		w.mu.Unlock()
		w.count(WebhookResultDropped)
		// The count is exact. The warning is best effort: with one already
		// queued, this one is skipped rather than blocking or spawning.
		select {
		case w.dropWarn <- ev.Entry.ID:
		default:
		}
		return
	}
	w.wg.Add(1)
	w.mu.Unlock()
	go func() {
		defer w.wg.Done()
		defer func() { <-w.sem }()
		if err := w.post(ev.Entry); err != nil {
			w.count(WebhookResultFailed)
			w.warn("approvals webhook failed", ev.Entry.ID, err.Error())
			return
		}
		w.count(WebhookResultSent)
	}()
}

// Close cancels posts in flight and waits for them. Safe on nil.
func (w *Webhook) Close() {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()
	w.cancel()
	w.wg.Wait()
}

func (w *Webhook) count(result string) {
	if w.observe != nil {
		w.observe(result)
	}
}

// warn logs ids and an error class only, never the URL, which may embed a
// routing secret.
func (w *Webhook) warn(msg, id, reason string) {
	if w.logger == nil {
		return
	}
	if reason == "" {
		w.logger.Warn(msg, "approval_id", id)
		return
	}
	w.logger.Warn(msg, "approval_id", id, "reason", reason)
}

func (w *Webhook) post(e Entry) error {
	secret, err := ReadWebhookSecret(w.secretFile)
	if err != nil {
		return fmt.Errorf("secret_file %w", err)
	}
	body, err := json.Marshal(webhookPayload{
		Event:  WebhookEventRequested,
		SentAt: w.now().UTC(),
		Approval: webhookApproval{
			ID:        e.ID,
			Profile:   e.Profile,
			Listener:  e.Info.Listener,
			Principal: e.Info.Principal,
			Method:    e.Info.Method,
			Path:      truncateUTF8(strings.ToValidUTF8(e.Info.Path, "\uFFFD"), webhookMaxPath),
			Rule:      e.Info.Rule,
			RiskFlags: append([]string{}, e.Info.Flags...),
			Created:   e.Created,
			Expires:   e.Expires,
		},
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(w.ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "sockguard-approvals")
	req.Header.Set(WebhookSignatureHeader, SignWebhookBody(secret, body))
	resp, err := w.client.Do(req)
	if err != nil {
		// url.Error embeds the URL; report the cause only.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, webhookMaxResponse))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("receiver answered %d", resp.StatusCode)
	}
	return nil
}
