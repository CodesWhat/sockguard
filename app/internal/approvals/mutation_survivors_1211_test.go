package approvals

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFoldKeyPicksSmallestRuneOfTheFoldOrbit(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"lower ascii", "a", "A"},
		{"upper ascii", "A", "A"},
		{"mixed word", "aBc", "ABC"},
		{"kelvin sign", "K", "K"},
		{"lower k", "k", "K"},
		{"long s", "ſ", "S"},
		{"no fold", "1-_", "1-_"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := foldKey(tt.in); got != tt.want {
				t.Fatalf("foldKey(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestTruncateUTF8StopsAtZeroOnContinuationBytes(t *testing.T) {
	tests := []struct {
		name string
		in   string
		max  int
		want string
	}{
		{"fits", "abc", 3, "abc"},
		{"ascii cut", "abcd", 2, "ab"},
		{"cut inside a rune backs up", "aé", 2, "a"},
		{"cut inside a 3-byte rune", "€", 2, ""},
		{"leading continuation bytes max 0", "\x80\x80", 0, ""},
		{"leading continuation bytes max 1", "\x80\x80", 1, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := truncateUTF8(tt.in, tt.max); got != tt.want {
				t.Fatalf("truncateUTF8(%q, %d) = %q, want %q", tt.in, tt.max, got, tt.want)
			}
		})
	}
}

func TestNewWebhookZeroTimeoutFallsBackToDefault(t *testing.T) {
	tests := []struct {
		name    string
		timeout time.Duration
		want    time.Duration
	}{
		{"zero", 0, 5 * time.Second},
		{"negative", -time.Second, 5 * time.Second},
		{"explicit", 3 * time.Second, 3 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w, err := NewWebhook(WebhookConfig{
				URL:        "https://hooks.example.com/x",
				SecretFile: writeSecretFile(t, testWebhookSecret),
				timeout:    tt.timeout,
			})
			if err != nil {
				t.Fatalf("NewWebhook: %v", err)
			}
			t.Cleanup(w.Close)
			if w.client.Timeout != tt.want {
				t.Fatalf("client timeout = %v, want %v", w.client.Timeout, tt.want)
			}
			tr, ok := w.client.Transport.(*http.Transport)
			if !ok {
				t.Fatalf("transport is %T", w.client.Transport)
			}
			if tr.ResponseHeaderTimeout != tt.want || tr.TLSHandshakeTimeout != tt.want {
				t.Fatalf("transport timeouts = %v/%v, want %v", tr.ResponseHeaderTimeout, tr.TLSHandshakeTimeout, tt.want)
			}
		})
	}
}

func TestWebhookWarnIncludesReasonOnlyWhenSet(t *testing.T) {
	tests := []struct {
		name       string
		reason     string
		wantReason bool
	}{
		{"empty reason", "", false},
		{"with reason", "boom", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			w := &Webhook{logger: slog.New(slog.NewTextHandler(&buf, nil))}
			w.warn("msg", "id-1", tt.reason)
			out := buf.String()
			if !strings.Contains(out, "approval_id=id-1") {
				t.Fatalf("log %q lacks approval_id", out)
			}
			if tt.wantReason != strings.Contains(out, "reason=boom") {
				t.Fatalf("log %q reason present = %v, want %v", out, !tt.wantReason, tt.wantReason)
			}
			if !tt.wantReason && strings.Contains(out, "reason=") {
				t.Fatalf("log %q has an unexpected reason attribute", out)
			}
		})
	}
}

func TestWebhookPostStatusBoundaries(t *testing.T) {
	tests := []struct {
		status  int
		wantErr bool
	}{
		{200, false},
		{204, false},
		{299, false},
		{300, true},
		{500, true},
	}
	for _, tt := range tests {
		t.Run(strconv.Itoa(tt.status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				rw.WriteHeader(tt.status)
			}))
			t.Cleanup(srv.Close)
			w := newTestWebhook(t, srv.URL, testWebhookSecret, newResultLog(), nil)
			err := w.post(webhookEvent("id-status").Entry)
			if tt.wantErr != (err != nil) {
				t.Fatalf("status %d: err = %v, wantErr %v", tt.status, err, tt.wantErr)
			}
		})
	}
}
