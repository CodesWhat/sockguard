package clientacl

import (
	"net/http"
	"testing"
	"time"
)

// TestHeaderCredentialConfiguredZeroExpiryIsExpired covers an operator writing
// expires: "0001-01-01T00:00:00Z". That parses to the zero time, which used to
// read as "no expiry set" and made the credential unexpiring. Whether an expiry
// was configured is its own fact, so the credential is expired instead.
func TestHeaderCredentialConfiguredZeroExpiryIsExpired(t *testing.T) {
	cred := mustCredential(t, "team-a")
	opts := credOptions("ci", cred)
	opts.Profiles[0].Credentials[0].Expires = time.Time{}
	opts.Profiles[0].Credentials[0].HasExpiry = true
	opts.Now = func() time.Time { return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) }
	chain := newCredChain(t, testLogger(), Options{HeaderCredentials: opts})

	req, meta := credRequest(cred.Wire(), transportUnix, "local")
	if rec := chain.do(req); rec.Code != http.StatusUnauthorized || meta.ReasonCode != reasonCodeCredentialExpired {
		t.Fatalf("status %d code %q, want 401 %q", rec.Code, meta.ReasonCode, reasonCodeCredentialExpired)
	}
	if chain.calls.Load() != 0 {
		t.Fatal("an expired credential reached the handler")
	}
}

// TestHeaderCredentialWithoutExpiryNeverExpires keeps the other half honest: a
// credential with no configured expiry is not affected by the zero time.
func TestHeaderCredentialWithoutExpiryNeverExpires(t *testing.T) {
	cred := mustCredential(t, "team-a")
	opts := credOptions("ci", cred)
	opts.Now = func() time.Time { return time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC) }
	chain := newCredChain(t, testLogger(), Options{HeaderCredentials: opts})

	req, _ := credRequest(cred.Wire(), transportUnix, "local")
	if rec := chain.do(req); rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 for a credential with no expiry", rec.Code)
	}
}
