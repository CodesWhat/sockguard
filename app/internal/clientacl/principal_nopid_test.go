package clientacl

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
)

// An approval has to survive a CLI retry, which is a new process, so the
// principal it binds to carries uid and gid but not the pid.
func TestRequestPrincipalWithoutPID(t *testing.T) {
	unixRequest := func(creds unixPeerCredentials) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/containers/create", nil)
		req.RemoteAddr = "@"
		return req.WithContext(withUnixPeerCredentials(req.Context(), creds))
	}

	a, err := RequestPrincipalWithoutPID(unixRequest(unixPeerCredentials{UID: 1000, GID: 1000, PID: 41}))
	if err != nil {
		t.Fatalf("RequestPrincipalWithoutPID error = %v", err)
	}
	b, err := RequestPrincipalWithoutPID(unixRequest(unixPeerCredentials{UID: 1000, GID: 1000, PID: 42}))
	if err != nil {
		t.Fatalf("RequestPrincipalWithoutPID error = %v", err)
	}
	if a != b || a != "unix:uid=1000;gid=1000" {
		t.Fatalf("principals = %q and %q, want one pid-less principal", a, b)
	}

	other, err := RequestPrincipalWithoutPID(unixRequest(unixPeerCredentials{UID: 1001, GID: 1000, PID: 41}))
	if err != nil {
		t.Fatalf("RequestPrincipalWithoutPID error = %v", err)
	}
	if other == a {
		t.Fatalf("a different uid resolved to the same principal %q", a)
	}

	// The pid stays in the full principal.
	full, err := RequestPrincipal(unixRequest(unixPeerCredentials{UID: 1000, GID: 1000, PID: 41}))
	if err != nil || full != "unix:uid=1000;gid=1000;pid=41" {
		t.Fatalf("RequestPrincipal = %q, %v", full, err)
	}
}

func TestRequestPrincipalWithoutPIDKeepsCertificateAndRemoteForms(t *testing.T) {
	cert := &x509.Certificate{Raw: []byte("verified-client-certificate")}
	tlsReq := httptest.NewRequest(http.MethodPost, "/x", nil)
	tlsReq.RemoteAddr = "192.0.2.10:41000"
	tlsReq.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{cert},
		VerifiedChains:   [][]*x509.Certificate{{cert}},
	}
	full, err := RequestPrincipal(tlsReq)
	if err != nil {
		t.Fatal(err)
	}
	got, err := RequestPrincipalWithoutPID(tlsReq)
	if err != nil || got != full {
		t.Fatalf("certificate principal = %q, %v, want %q", got, err, full)
	}

	plain := httptest.NewRequest(http.MethodPost, "/x", nil)
	plain.RemoteAddr = "192.0.2.10:41000"
	if got, err := RequestPrincipalWithoutPID(plain); err != nil || got != "remote:192.0.2.10" {
		t.Fatalf("remote principal = %q, %v", got, err)
	}
	if _, err := RequestPrincipalWithoutPID(nil); err == nil {
		t.Fatal("a nil request must not yield a principal")
	}
}
