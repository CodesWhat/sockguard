package approvals

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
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
		wantReason string
	}{
		{"empty reason", "", ""},
		{"with reason", "boom", "boom"},
		{"with another reason", "receiver unreachable", "receiver unreachable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			w := &Webhook{logger: slog.New(slog.NewJSONHandler(&buf, nil))}
			w.warn("msg", "id-1", tt.reason)
			var rec map[string]any
			if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
				t.Fatalf("log %q is not JSON: %v", buf.String(), err)
			}
			if rec["approval_id"] != "id-1" {
				t.Fatalf("log %q approval_id = %v, want id-1", buf.String(), rec["approval_id"])
			}
			got, present := rec["reason"]
			if tt.wantReason == "" {
				if present {
					t.Fatalf("log %q has an unexpected reason attribute", buf.String())
				}
				return
			}
			if got != tt.wantReason {
				t.Fatalf("log %q reason = %v, want %q", buf.String(), got, tt.wantReason)
			}
		})
	}
}

type statusRoundTripper int

func (s statusRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: int(s),
		Status:     strconv.Itoa(int(s)),
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader("")),
		Request:    r,
	}, nil
}

func TestWebhookPostStatusBoundaries(t *testing.T) {
	tests := []struct {
		status  int
		wantErr bool
	}{
		{100, true},
		{199, true},
		{200, false},
		{204, false},
		{299, false},
		{300, true},
		{500, true},
	}
	for _, tt := range tests {
		t.Run(strconv.Itoa(tt.status), func(t *testing.T) {
			w := newTestWebhook(t, "https://hooks.example.com/x", testWebhookSecret, newResultLog(), nil)
			w.client.Transport = statusRoundTripper(tt.status)
			err := w.post(webhookEvent("id-status").Entry)
			if !tt.wantErr {
				if err != nil {
					t.Fatalf("status %d: unexpected error %v", tt.status, err)
				}
				return
			}
			if want := "receiver answered " + strconv.Itoa(tt.status); err == nil || err.Error() != want {
				t.Fatalf("status %d: err = %v, want %q", tt.status, err, want)
			}
		})
	}
}
