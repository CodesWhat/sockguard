package logging

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestAuditRecordsClientCertWhenAHeaderCredentialSelectedTheProfile covers an
// mTLS listener that also accepts header credentials. The certificate still
// authenticated the connection, but the header picked the profile, so the audit
// event names both: the credential id and the verified leaf's fingerprint.
func TestAuditRecordsClientCertWhenAHeaderCredentialSelectedTheProfile(t *testing.T) {
	leaf := &x509.Certificate{Raw: []byte("leaf-der-bytes")}
	sum := sha256.Sum256(leaf.Raw)
	wantFingerprint := hex.EncodeToString(sum[:])

	chain := [][]*x509.Certificate{{leaf, {Raw: []byte("ca-der-bytes")}}}

	for name, tc := range map[string]struct {
		credentialID string
		tlsState     *tls.ConnectionState
		want         string
	}{
		"header credential on mTLS":       {"team-a", &tls.ConnectionState{VerifiedChains: chain}, wantFingerprint},
		"cert only, no header credential": {"", &tls.ConnectionState{VerifiedChains: chain}, ""},
		"header credential, TLS no cert":  {"team-a", &tls.ConnectionState{}, ""},
		"header credential, no TLS":       {"team-a", nil, ""},
		"unverified peer cert is ignored": {"team-a", &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			auditLogger := NewAuditLogger(&buf)
			handler := AuditLogMiddleware(auditLogger, AuditOptions{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if meta := MetaFromResponseWriter(w); meta != nil {
					meta.CredentialID = tc.credentialID
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			req := httptest.NewRequest(http.MethodGet, "/_ping", nil)
			req.TLS = tc.tlsState
			handler.ServeHTTP(httptest.NewRecorder(), req)
			closeAuditLogger(t, auditLogger)

			var event map[string]any
			if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &event); err != nil {
				t.Fatalf("json.Unmarshal(audit event): %v\nbody: %s", err, buf.String())
			}
			got, present := event["actor_client_cert_sha256"]
			if tc.want == "" {
				if present {
					t.Fatalf("actor_client_cert_sha256 = %v, want it omitted", got)
				}
				return
			}
			if got != tc.want {
				t.Fatalf("actor_client_cert_sha256 = %v, want %s", got, tc.want)
			}
			if event["actor_credential_id"] != tc.credentialID {
				t.Fatalf("actor_credential_id = %v, want %q", event["actor_credential_id"], tc.credentialID)
			}
		})
	}
}
