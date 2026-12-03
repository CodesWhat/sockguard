package clientacl

import (
	"bytes"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
)

// TestCredentialSourceOnAUnixListenerNeverReadsRemoteAddr: on a unix socket the
// address is not the client's to choose. Without a peer uid every connection
// shares the listener's bucket, whatever RemoteAddr says.
func TestCredentialSourceOnAUnixListenerNeverReadsRemoteAddr(t *testing.T) {
	mk := func(network inbound.Network, remote string, peer *unixPeerCredentials) *http.Request {
		req, _ := credRequest("", transportUnix, "local")
		req.RemoteAddr = remote
		ctx := inbound.WithIdentity(req.Context(), inbound.Identity{Name: "local", Role: inbound.RoleMain, Network: network})
		if peer != nil {
			ctx = withUnixPeerCredentials(ctx, *peer)
		}
		return req.WithContext(ctx)
	}
	for _, remote := range []string{"@", "", "192.0.2.10:4000", "198.51.100.7:1", "[2001:db8:1:2::1]:9", "not an address"} {
		if got := credentialSource(mk(inbound.NetworkUnix, remote, nil)); got != "local|" {
			t.Errorf("unix listener, no peer uid, RemoteAddr %q: source = %q, want the listener alone", remote, got)
		}
		if got := credentialSource(mk(inbound.NetworkUnix, remote, &unixPeerCredentials{UID: 501})); got != "local|uid:501" {
			t.Errorf("unix listener, peer uid, RemoteAddr %q: source = %q, want the uid", remote, got)
		}
	}
	if got := credentialSource(mk(inbound.NetworkTCP, "192.0.2.10:4000", nil)); got != "local|ip:192.0.2.10" {
		t.Errorf("tcp listener: source = %q, want the remote IP", got)
	}
}

func TestHeaderCredentialUnixListenerWithoutPeerUIDSharesOneBucket(t *testing.T) {
	clock := newLimiterClock()
	chain := newCredChain(t, testLogger(), limitedOptions(clock, NewCredentialFailureLimiter(clock.Now), mustCredential(t, "team-a")))

	// A client rotating its claimed address does not get a fresh budget.
	for i := 0; i < credentialFailureBurst; i++ {
		req, _ := credRequest("garbage", transportUnix, "local")
		req.RemoteAddr = "192.0.2." + strconv.Itoa(i+1) + ":4000"
		if rec := chain.do(req); rec.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d: status %d, want 401", i+1, rec.Code)
		}
	}
	req, _ := credRequest("garbage", transportUnix, "local")
	req.RemoteAddr = "198.51.100.200:1"
	if rec := chain.do(req); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("failure after the budget from a new claimed address: status %d, want 429", rec.Code)
	}
}

// TestHeaderCredentialExposureIsNeverSampledAway: past the budget, audit and log
// lines are sampled to one per source and cause. Junk failures over plaintext
// use the same cause as a real exposed credential, so they must not be able to
// use up the slot that carries the rotate-it line.
func TestHeaderCredentialExposureIsNeverSampledAway(t *testing.T) {
	cred := mustCredential(t, "team-a")
	junk := mustCredential(t, "nobody")
	clock := newLimiterClock()
	var logs bytes.Buffer
	chain := newCredChain(t, slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		limitedOptions(clock, NewCredentialFailureLimiter(clock.Now), cred))

	for i := 0; i < credentialFailureBurst+3; i++ {
		req, _ := credRequest(junk.Wire(), transportPlainTCP, "local")
		chain.do(req)
	}
	// The source is throttled and its transport_not_allowed slot is spent.
	req, meta := credRequest(junk.Wire(), transportPlainTCP, "local")
	if rec := chain.do(req); rec.Code != http.StatusTooManyRequests || !meta.SkipAudit {
		t.Fatalf("junk past the budget: status %d skipAudit %v, want 429 and sampled out", rec.Code, meta.SkipAudit)
	}

	logs.Reset()
	for i := 0; i < 3; i++ {
		req, meta := credRequest(cred.Wire(), transportPlainTCP, "local")
		if rec := chain.do(req); rec.Code != http.StatusTooManyRequests {
			t.Fatalf("exposed credential attempt %d: status %d, want 429 from the throttled source", i+1, rec.Code)
		}
		if meta.SkipAudit {
			t.Fatalf("exposed credential attempt %d was sampled out of the audit log", i+1)
		}
	}
	out := logs.String()
	if got := strings.Count(out, "rotate it"); got != 3 {
		t.Fatalf("rotate-it lines = %d, want one per exposed attempt (3):\n%s", got, out)
	}
	if !strings.Contains(out, `"credential_id":"team-a"`) {
		t.Fatalf("exposure log does not name the configured credential id: %s", out)
	}
	if strings.Contains(out, cred.Secret) {
		t.Fatal("exposure log leaks the secret")
	}

	// Sampling still applies to everything else.
	req, meta = credRequest(junk.Wire(), transportPlainTCP, "local")
	chain.do(req)
	if !meta.SkipAudit {
		t.Fatal("junk failures stopped being sampled")
	}
}

// within reports whether sub's bytes live inside whole's backing array.
func within(sub, whole string) bool {
	if sub == "" || whole == "" {
		return false
	}
	s := uintptr(unsafe.Pointer(unsafe.StringData(sub)))
	w := uintptr(unsafe.Pointer(unsafe.StringData(whole)))
	return s >= w && s < w+uintptr(len(whole))
}

// TestHeaderCredentialIDDoesNotAliasThePresentedHeader: an id kept as a
// substring of the incoming header pins the whole credential's bytes for as long
// as the id lives (a metrics series key lives for the process). The id handed
// downstream is the configured copy.
func TestHeaderCredentialIDDoesNotAliasThePresentedHeader(t *testing.T) {
	cred := mustCredential(t, "team-a")
	opts := credOptions("ci", cred)
	var fromHook string
	opts.OnAuthenticated = func(_, id string) { fromHook = id }
	chain := newCredChain(t, testLogger(), Options{HeaderCredentials: opts})

	wire := strings.Clone(cred.Wire())
	req, meta := credRequest("", transportUnix, "local")
	req.Header.Set(headercredential.HeaderName, wire)
	if rec := chain.do(req); rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	if chain.cred != "team-a" || meta.CredentialID != "team-a" || fromHook != "team-a" {
		t.Fatalf("ids = context %q meta %q hook %q, want team-a everywhere", chain.cred, meta.CredentialID, fromHook)
	}
	for name, id := range map[string]string{"request context": chain.cred, "request meta": meta.CredentialID, "OnAuthenticated": fromHook} {
		if within(id, wire) {
			t.Errorf("the id in the %s is a substring of the presented credential and keeps its bytes alive", name)
		}
	}
}
