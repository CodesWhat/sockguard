package approvals

import (
	"bytes"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// FuzzWebhookSignature checks SignWebhookBody: the header has a fixed shape,
// signing is deterministic, and changing any one byte of the body or secret,
// or any one character of the signature, fails verification.
func FuzzWebhookSignature(f *testing.F) {
	f.Add([]byte(testWebhookSecret), []byte(`{"event":"approval.requested"}`), uint(0), byte(1))
	f.Add([]byte(testWebhookSecret), []byte(""), uint(5), byte(0xff))
	f.Add([]byte(""), []byte("x"), uint(1), byte(0x20))
	f.Add(bytes.Repeat([]byte{0}, 4096), []byte("\x00\xff"), uint(9), byte(3))

	verify := func(secret, body []byte, sig string) bool {
		return hmac.Equal([]byte(SignWebhookBody(secret, body)), []byte(sig))
	}

	f.Fuzz(func(t *testing.T, secret, body []byte, pos uint, delta byte) {
		sig := SignWebhookBody(secret, body)
		if !strings.HasPrefix(sig, "sha256=") || len(sig) != len("sha256=")+64 {
			t.Fatalf("signature %q has the wrong shape", sig)
		}
		raw, err := hex.DecodeString(strings.TrimPrefix(sig, "sha256="))
		if err != nil || hex.EncodeToString(raw) != strings.TrimPrefix(sig, "sha256=") {
			t.Fatalf("signature %q is not lowercase hex: %v", sig, err)
		}
		if !verify(secret, body, sig) || sig != SignWebhookBody(secret, body) {
			t.Fatal("sign then verify did not round-trip")
		}

		if delta == 0 {
			delta = 1
		}
		if len(body) > 0 {
			m := bytes.Clone(body)
			m[pos%uint(len(m))] ^= delta
			if verify(secret, m, sig) {
				t.Fatalf("body mutated at %d still verifies", pos%uint(len(body)))
			}
		}
		if len(secret) > 0 {
			m := bytes.Clone(secret)
			m[pos%uint(len(m))] ^= delta
			// HMAC pads a key shorter than the block with zeros and hashes a
			// longer one, so flipping a byte of a hashed-down key still has to
			// change the MAC unless the keys are equal.
			if !bytes.Equal(m, secret) && verify(m, body, sig) {
				t.Fatalf("secret mutated at %d still verifies", pos%uint(len(secret)))
			}
		}
		sb := []byte(sig)
		i := pos % uint(len(sb))
		sb[i] ^= delta
		if verify(secret, body, string(sb)) {
			t.Fatalf("signature mutated at %d still verifies", i)
		}
		if verify(secret, body, sig[:len(sig)-1]) {
			t.Fatal("a truncated signature verifies")
		}
	})
}

type captureTransport struct {
	req  *http.Request
	body []byte
}

func (c *captureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	c.req, c.body = r, b
	return &http.Response{
		StatusCode: http.StatusNoContent,
		Body:       io.NopCloser(strings.NewReader("")),
		Header:     http.Header{},
		Request:    r,
	}, nil
}

const webhookLeafSentinel = "LEAF-SENTINEL-7f3a91"

// FuzzWebhookPayload posts an ask whose envelope fields are fuzzed, through a
// stub transport, and checks the signed body: valid JSON, the documented
// shape, a path cut to the bound at a rune boundary, a signature that matches
// the bytes, and no rendering content.
func FuzzWebhookPayload(f *testing.F) {
	f.Add("a1b2", "ci", "main", "uid:1000", "POST", "/containers/create", 2, "privileged", "host_network")
	f.Add("", "", "", "", "", "", 0, "", "")
	f.Add("id", "p\xff", "l\u202e", "pr\x00", "M\n", strings.Repeat("é", 400), -1, "\"quoted\"", "</script>")
	f.Add("id", "p", "l", "pr", "GET", strings.Repeat("a", 511)+"é", 1<<30, "f", "")

	dir := f.TempDir()
	secretPath := filepath.Join(dir, "webhook.secret")
	if err := os.WriteFile(secretPath, []byte(testWebhookSecret+"\n"), 0o600); err != nil {
		f.Fatal(err)
	}
	cap := &captureTransport{}
	now := time.Date(2026, 12, 7, 12, 0, 1, 0, time.UTC)
	w, err := NewWebhook(WebhookConfig{
		URL:        "http://127.0.0.1:9/hook",
		SecretFile: secretPath,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(w.Close)
	w.client.Transport = cap

	f.Fuzz(func(t *testing.T, id, profile, listener, principal, method, path string, rule int, flagA, flagB string) {
		e := webhookEvent("x").Entry
		e.ID, e.Profile = id, profile
		e.Render = []byte(webhookLeafSentinel)
		e.Info = Info{Listener: listener, Principal: principal, Method: method, Path: path, Rule: rule, Flags: []string{flagA, flagB}}

		cap.req, cap.body = nil, nil
		if err := w.post(e); err != nil {
			t.Fatalf("post() error = %v", err)
		}
		if cap.req == nil {
			t.Fatal("nothing was posted")
		}
		if got := cap.req.Header.Get(WebhookSignatureHeader); got != SignWebhookBody([]byte(testWebhookSecret), cap.body) {
			t.Fatalf("signature header %q does not match the body", got)
		}
		if cap.req.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("Content-Type = %q", cap.req.Header.Get("Content-Type"))
		}
		if !json.Valid(cap.body) {
			t.Fatalf("payload is not valid JSON: %q", cap.body)
		}
		var p webhookPayload
		dec := json.NewDecoder(bytes.NewReader(cap.body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p); err != nil {
			t.Fatalf("payload does not decode into the documented shape: %v", err)
		}
		if p.Event != WebhookEventRequested || !p.SentAt.Equal(now) {
			t.Fatalf("event %q sent_at %v", p.Event, p.SentAt)
		}
		a := p.Approval
		if len(a.Path) > webhookMaxPath || !utf8.ValidString(a.Path) {
			t.Fatalf("path is %d bytes, valid utf8 %v", len(a.Path), utf8.ValidString(a.Path))
		}
		if utf8.ValidString(path) {
			if !strings.HasPrefix(path, a.Path) || (len(path) <= webhookMaxPath && a.Path != path) {
				t.Fatalf("path %q was not preserved or cut cleanly into %q", path, a.Path)
			}
		}
		if len(a.RiskFlags) != 2 || a.Rule != rule {
			t.Fatalf("flags %v rule %d", a.RiskFlags, a.Rule)
		}
		// JSON replaces invalid UTF-8, so exact round-trip only holds for
		// valid input.
		for _, c := range []struct{ in, out string }{
			{id, a.ID}, {profile, a.Profile}, {listener, a.Listener}, {principal, a.Principal},
			{method, a.Method}, {flagA, a.RiskFlags[0]}, {flagB, a.RiskFlags[1]},
		} {
			if utf8.ValidString(c.in) && c.in != c.out {
				t.Fatalf("field %q came back as %q", c.in, c.out)
			}
		}
		envelope := strings.Join([]string{
			id, profile, listener, principal, method, path, flagA, flagB,
		}, "\x00")
		if !strings.Contains(envelope, webhookLeafSentinel) &&
			bytes.Contains(cap.body, []byte(webhookLeafSentinel)) {
			t.Fatal("the rendering leaked into the payload")
		}
	})
}

// FuzzReadWebhookSecret checks the secret file reader against arbitrary file
// content and against inputs that are not regular files.
func FuzzReadWebhookSecret(f *testing.F) {
	for _, s := range []string{
		"", "\n", "\r\n\r\n", "short", testWebhookSecret, testWebhookSecret + "\n", testWebhookSecret + "\r\n\r\n",
		strings.Repeat("a", 31) + "\n", strings.Repeat("a", 32), strings.Repeat("a", 4096), strings.Repeat("a", 4097),
		"\x00\xff" + testWebhookSecret, "\n" + testWebhookSecret,
	} {
		f.Add([]byte(s))
	}

	dir := f.TempDir()
	path := filepath.Join(dir, "secret")

	f.Fuzz(func(t *testing.T, content []byte) {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := ReadWebhookSecret(path)
		want := bytes.TrimRight(content, "\r\n")
		switch {
		case len(content) > webhookSecretMaxBytes:
			if err == nil {
				t.Fatalf("a %d byte file was accepted", len(content))
			}
		case len(want) < WebhookSecretMinBytes:
			if err == nil {
				t.Fatalf("a %d byte secret was accepted", len(want))
			}
		default:
			if err != nil {
				t.Fatalf("a %d byte secret was refused: %v", len(want), err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("secret = %q, want %q", got, want)
			}
		}
		if err != nil {
			if got != nil {
				t.Fatal("a refusal returned secret bytes")
			}
			// Error text never carries file content. The messages are far
			// shorter than a 40 byte run of the file.
			if len(want) >= 40 && strings.Contains(err.Error(), string(want[:40])) {
				t.Fatalf("error leaks file content: %v", err)
			}
		}

		// Not regular files and missing paths are refused, not read.
		if _, err := ReadWebhookSecret(dir); err == nil {
			t.Fatal("a directory was accepted")
		}
		if _, err := ReadWebhookSecret(filepath.Join(dir, "missing")); err == nil {
			t.Fatal("a missing file was accepted")
		}
		if _, err := ReadWebhookSecret(""); err == nil {
			t.Fatal("an empty path was accepted")
		}
	})
}
