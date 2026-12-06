package clientacl

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// credTransport names where a test request "arrived".
type credTransport int

const (
	transportUnix     credTransport = iota // inbound identity says unix
	transportTLS                           // r.TLS set, TCP identity
	transportPeerOnly                      // no inbound identity, only captured peer credentials
	transportPlainTCP                      // TCP identity, no TLS
)

func mustCredential(t *testing.T, id string) headercredential.Credential {
	t.Helper()
	cred, err := headercredential.Generate(id)
	if err != nil {
		t.Fatalf("Generate(%q): %v", id, err)
	}
	return cred
}

func credOptions(profile string, creds ...headercredential.Credential) HeaderCredentialOptions {
	assignment := HeaderCredentialProfileAssignment{Profile: profile}
	for _, c := range creds {
		assignment.Credentials = append(assignment.Credentials, HeaderCredentialAssignment{ID: c.ID, SHA256: c.DigestHex()})
	}
	return HeaderCredentialOptions{Profiles: []HeaderCredentialProfileAssignment{assignment}}
}

// credRequest builds a request carrying wire in the credential header (when
// non-empty) on the given transport, with request meta attached so the test can
// read what the layer stamped.
func credRequest(wire string, transport credTransport, listener string) (*http.Request, *logging.RequestMeta) {
	req := httptest.NewRequest(http.MethodGet, "/v1.45/containers/json", nil)
	req.RemoteAddr = "192.0.2.10:4000"
	if wire != "" {
		req.Header.Set(headercredential.HeaderName, wire)
	}
	meta := &logging.RequestMeta{}
	ctx := logging.WithMeta(req.Context(), meta)
	switch transport {
	case transportUnix:
		req.RemoteAddr = "@"
		ctx = inbound.WithIdentity(ctx, inbound.Identity{Name: listener, Role: inbound.RoleMain, Network: inbound.NetworkUnix})
	case transportTLS:
		req.TLS = &tls.ConnectionState{}
		ctx = inbound.WithIdentity(ctx, inbound.Identity{Name: listener, Role: inbound.RoleMain, Network: inbound.NetworkTCP})
	case transportPeerOnly:
		req.RemoteAddr = "@"
		ctx = withUnixPeerCredentials(ctx, unixPeerCredentials{UID: 1000, GID: 1000, PID: 7})
	case transportPlainTCP:
		ctx = inbound.WithIdentity(ctx, inbound.Identity{Name: listener, Role: inbound.RoleMain, Network: inbound.NetworkTCP})
	}
	return req.WithContext(ctx), meta
}

// credChain wires the carrier layer in front of the identity layer, the order
// serve builds them in, with next recording what it saw.
type credChain struct {
	handler http.Handler
	calls   atomic.Int32
	profile string
	header  string
	cred    string
}

func newCredChain(t *testing.T, logger *slog.Logger, opts Options) *credChain {
	t.Helper()
	c := &credChain{}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.calls.Add(1)
		c.profile, _ = RequestProfile(r)
		c.header = r.Header.Get(headercredential.HeaderName)
		c.cred, _ = RequestCredentialID(r)
		w.WriteHeader(http.StatusNoContent)
	})
	c.handler = headercredential.Middleware()(middlewareWithDeps(logger, opts, fakeResolver{}.resolveClient)(next))
	return c
}

func (c *credChain) do(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	c.handler.ServeHTTP(rec, req)
	return rec
}

func TestHeaderCredentialSelectsProfile(t *testing.T) {
	cred := mustCredential(t, "team-a")
	for name, transport := range map[string]credTransport{
		"unix socket":      transportUnix,
		"tls":              transportTLS,
		"unix peer only":   transportPeerOnly,
		"unix and a cert":  transportUnix,
		"tls with a chain": transportTLS,
	} {
		t.Run(name, func(t *testing.T) {
			chain := newCredChain(t, testLogger(), Options{HeaderCredentials: credOptions("ci", cred)})
			req, meta := credRequest(cred.Wire(), transport, "local")
			rec := chain.do(req)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want 204; body %s", rec.Code, rec.Body)
			}
			if chain.profile != "ci" || chain.cred != "team-a" {
				t.Fatalf("profile/credential = %q/%q, want ci/team-a", chain.profile, chain.cred)
			}
			if chain.header != "" {
				t.Fatalf("handler saw the credential header %q", chain.header)
			}
			if meta.Profile != "ci" || meta.CredentialID != "team-a" {
				t.Fatalf("meta = %+v, want profile ci and credential team-a", meta)
			}
		})
	}
}

func TestHeaderCredentialRequestPrincipal(t *testing.T) {
	cred := mustCredential(t, "team-a")
	var principal string
	var err error
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		principal, err = RequestPrincipal(r)
	})
	h := headercredential.Middleware()(middlewareWithDeps(testLogger(), Options{HeaderCredentials: credOptions("ci", cred)}, fakeResolver{}.resolveClient)(next))
	req, _ := credRequest(cred.Wire(), transportPeerOnly, "local")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if err != nil || principal != "credential:team-a" {
		t.Fatalf("RequestPrincipal = %q, %v, want credential:team-a (it must outrank the unix peer)", principal, err)
	}
}

func TestHeaderCredentialFailuresAreUniformAndCoded(t *testing.T) {
	good := mustCredential(t, "team-a")
	other := mustCredential(t, "team-a") // same id, different secret
	stranger := mustCredential(t, "nobody")
	expired := mustCredential(t, "old")
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

	opts := credOptions("ci", good)
	opts.Profiles[0].Credentials = append(opts.Profiles[0].Credentials, HeaderCredentialAssignment{
		ID: expired.ID, SHA256: expired.DigestHex(), Expires: now.Add(-time.Second), HasExpiry: true,
	})
	opts.Now = func() time.Time { return now }

	type testCase struct {
		name      string
		build     func() (*http.Request, *logging.RequestMeta)
		wantCode  string
		wantLogID string
	}
	withHeaders := func(vals ...string) func() (*http.Request, *logging.RequestMeta) {
		return func() (*http.Request, *logging.RequestMeta) {
			req, meta := credRequest("", transportUnix, "local")
			for _, v := range vals {
				req.Header.Add(headercredential.HeaderName, v)
			}
			return req, meta
		}
	}
	tests := []testCase{
		{"unknown id", func() (*http.Request, *logging.RequestMeta) {
			return credRequest(stranger.Wire(), transportUnix, "local")
		}, reasonCodeCredentialUnknown, "nobody"},
		{"wrong secret for a known id", func() (*http.Request, *logging.RequestMeta) {
			return credRequest(other.Wire(), transportUnix, "local")
		}, reasonCodeCredentialMismatch, "team-a"},
		{"expired", func() (*http.Request, *logging.RequestMeta) {
			return credRequest(expired.Wire(), transportUnix, "local")
		}, reasonCodeCredentialExpired, "old"},
		{"garbage value", withHeaders("not-a-credential"), reasonCodeCredentialMalformed, ""},
		{"uppercase hex", withHeaders(strings.ToUpper(good.Wire())), reasonCodeCredentialMalformed, ""},
		{"empty value", withHeaders(""), reasonCodeCredentialMalformed, ""},
		{"two carriers", withHeaders(good.Wire(), good.Wire()), reasonCodeCredentialMalformed, ""},
		{"oversized", withHeaders(strings.Repeat("a", 4096)), reasonCodeCredentialMalformed, ""},
		{"plaintext tcp", func() (*http.Request, *logging.RequestMeta) {
			return credRequest(good.Wire(), transportPlainTCP, "local")
		}, reasonCodeCredentialTransportNotAllowed, "team-a"},
		{"malformed on plaintext tcp", func() (*http.Request, *logging.RequestMeta) {
			req, meta := credRequest("junk", transportPlainTCP, "local")
			return req, meta
		}, reasonCodeCredentialTransportNotAllowed, ""},
	}

	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	chain := newCredChain(t, logger, Options{HeaderCredentials: opts})

	var first *httptest.ResponseRecorder
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logs.Reset()
			req, meta := tc.build()
			rec := chain.do(req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
			if meta.ReasonCode != tc.wantCode || meta.Decision != logging.DecisionDeny {
				t.Fatalf("meta = decision %q code %q, want deny %q", meta.Decision, meta.ReasonCode, tc.wantCode)
			}
			if got := rec.Header().Get("WWW-Authenticate"); got != `Sockguard-Credential realm="sockguard"` {
				t.Fatalf("WWW-Authenticate = %q", got)
			}
			if got := rec.Header().Get("Connection"); got != "close" {
				t.Fatalf("Connection = %q, want close", got)
			}
			if first == nil {
				first = rec
			}
			if rec.Body.String() != first.Body.String() || rec.Header().Get("Content-Type") != first.Header().Get("Content-Type") {
				t.Fatalf("response differs between failure causes: %q vs %q", rec.Body, first.Body)
			}
			if !strings.Contains(rec.Body.String(), `"client credential rejected"`) {
				t.Fatalf("body = %q", rec.Body)
			}
			out := logs.String()
			if !strings.Contains(out, "reason_code="+tc.wantCode) {
				t.Fatalf("failure log %q lacks reason_code=%s", out, tc.wantCode)
			}
			if tc.wantLogID != "" && !strings.Contains(out, "credential_id_presented="+tc.wantLogID) {
				t.Fatalf("failure log %q lacks the presented id %q", out, tc.wantLogID)
			}
			if tc.wantLogID == "" && strings.Contains(out, "credential_id_presented") {
				t.Fatalf("failure log %q names an id for an unusable value", out)
			}
			for _, secret := range []string{good.Secret, other.Secret, stranger.Secret, expired.Secret, good.DigestHex()} {
				if strings.Contains(out, secret) {
					t.Fatalf("failure log leaks secret material: %s", out)
				}
			}
			if meta.CredentialID != "" || meta.Profile != "" {
				t.Fatalf("a failed credential stamped identity: %+v", meta)
			}
		})
	}
	if chain.calls.Load() != 0 {
		t.Fatalf("next ran %d times for rejected credentials", chain.calls.Load())
	}
}

func TestHeaderCredentialNeverFallsThrough(t *testing.T) {
	cred := mustCredential(t, "team-a")
	wrong := mustCredential(t, "team-a")
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "portainer"}}
	opts := Options{
		HeaderCredentials: credOptions("ci", cred),
		Profiles: ProfileOptions{
			DefaultProfile:     "fallback",
			SourceIPs:          []SourceIPProfileAssignment{{Profile: "by-ip", CIDRs: []string{"192.0.2.0/24"}}},
			ClientCertificates: []ClientCertificateProfileAssignment{{Profile: "by-cert", CommonNames: []string{"portainer"}}},
			UnixPeers:          []UnixPeerProfileAssignment{{Profile: "by-peer", UIDs: []uint32{1000}}},
		},
	}
	chain := newCredChain(t, testLogger(), opts)

	for name, wire := range map[string]string{"wrong secret": wrong.Wire(), "garbage": "junk"} {
		t.Run(name, func(t *testing.T) {
			req, _ := credRequest(wire, transportPeerOnly, "local")
			req.TLS = verifiedClientTLS(cert)
			if rec := chain.do(req); rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401: a bad credential must not be rescued by another selector", rec.Code)
			}
		})
	}
	if chain.calls.Load() != 0 {
		t.Fatal("next ran for a rejected credential")
	}

	// A valid credential beats the certificate, the peer, the source IP and the default.
	req, meta := credRequest(cred.Wire(), transportPeerOnly, "local")
	req.TLS = verifiedClientTLS(cert)
	if rec := chain.do(req); rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	if chain.profile != "ci" || meta.Profile != "ci" {
		t.Fatalf("profile = %q / %q, want the credential's profile ci", chain.profile, meta.Profile)
	}

	// No credential presented, optional listener: the other selectors still work.
	req, _ = credRequest("", transportPeerOnly, "local")
	req.TLS = verifiedClientTLS(cert)
	if rec := chain.do(req); rec.Code != http.StatusNoContent || chain.profile != "by-cert" {
		t.Fatalf("no credential: status %d profile %q, want 204 by-cert", rec.Code, chain.profile)
	}
}

func TestHeaderCredentialRequiredListener(t *testing.T) {
	cred := mustCredential(t, "team-a")
	opts := Options{
		HeaderCredentials: credOptions("ci", cred),
		Profiles:          ProfileOptions{DefaultProfile: "fallback"},
	}
	opts.HeaderCredentials.RequiredListeners = []string{"strict"}
	chain := newCredChain(t, testLogger(), opts)

	// A required listener denies a request with no credential, including the
	// health path, because identity sits outside the health route.
	for _, path := range []string{"/v1.45/containers/json", "/health", "/ready", "/metrics"} {
		req, meta := credRequest("", transportUnix, "strict")
		req.URL.Path = path
		if rec := chain.do(req); rec.Code != http.StatusUnauthorized || meta.ReasonCode != reasonCodeCredentialMissing {
			t.Fatalf("%s: status %d code %q, want 401 %s", path, rec.Code, meta.ReasonCode, reasonCodeCredentialMissing)
		}
	}
	// The same request on an optional listener falls through to the default profile.
	req, _ := credRequest("", transportUnix, "lax")
	if rec := chain.do(req); rec.Code != http.StatusNoContent || chain.profile != "fallback" {
		t.Fatalf("optional listener: status %d profile %q, want 204 fallback", rec.Code, chain.profile)
	}
	// A valid credential passes the required listener.
	req, _ = credRequest(cred.Wire(), transportUnix, "strict")
	if rec := chain.do(req); rec.Code != http.StatusNoContent || chain.profile != "ci" {
		t.Fatalf("required listener with credential: status %d profile %q", rec.Code, chain.profile)
	}
}

func TestHeaderCredentialExpiryBoundary(t *testing.T) {
	cred := mustCredential(t, "team-a")
	expires := time.Date(2027, 4, 15, 0, 0, 0, 0, time.UTC)
	now := expires.Add(-time.Nanosecond)
	opts := credOptions("ci", cred)
	opts.Profiles[0].Credentials[0].Expires = expires
	opts.Profiles[0].Credentials[0].HasExpiry = true
	opts.Now = func() time.Time { return now }
	chain := newCredChain(t, testLogger(), Options{HeaderCredentials: opts})

	// One handler reused across requests stands in for a keep-alive connection:
	// nothing is cached, so the flip lands on the very next request.
	for _, tc := range []struct {
		at   time.Time
		want int
		code string
	}{
		{expires.Add(-time.Nanosecond), http.StatusNoContent, ""},
		{expires.Add(-time.Hour), http.StatusNoContent, ""},
		{expires, http.StatusUnauthorized, reasonCodeCredentialExpired},
		{expires.Add(time.Nanosecond), http.StatusUnauthorized, reasonCodeCredentialExpired},
	} {
		now = tc.at
		req, meta := credRequest(cred.Wire(), transportUnix, "local")
		if rec := chain.do(req); rec.Code != tc.want || meta.ReasonCode != tc.code {
			t.Fatalf("at %v: status %d code %q, want %d %q", tc.at, rec.Code, meta.ReasonCode, tc.want, tc.code)
		}
	}
}

func TestHeaderCredentialFeatureOffIgnoresTheHeader(t *testing.T) {
	cred := mustCredential(t, "team-a")
	chain := newCredChain(t, testLogger(), Options{Profiles: ProfileOptions{DefaultProfile: "fallback"}})
	req, _ := credRequest(cred.Wire(), transportUnix, "local")
	if rec := chain.do(req); rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204: with the feature off the header is ignored", rec.Code)
	}
	if chain.profile != "fallback" || chain.cred != "" || chain.header != "" {
		t.Fatalf("profile %q credential %q header %q, want fallback, none, stripped", chain.profile, chain.cred, chain.header)
	}
	// Garbage is ignored too, not denied.
	req, _ = credRequest("junk", transportUnix, "local")
	if rec := chain.do(req); rec.Code != http.StatusNoContent {
		t.Fatalf("garbage with the feature off: status %d, want 204", rec.Code)
	}
}

func TestHeaderCredentialAllowedCIDRsRunFirst(t *testing.T) {
	cred := mustCredential(t, "team-a")
	chain := newCredChain(t, testLogger(), Options{
		AllowedCIDRs:      []string{"203.0.113.0/24"},
		HeaderCredentials: credOptions("ci", cred),
	})
	req, meta := credRequest(cred.Wire(), transportTLS, "local")
	if rec := chain.do(req); rec.Code != http.StatusForbidden || meta.ReasonCode != reasonCodeClientIPNotAllowed {
		t.Fatalf("status %d code %q, want 403 %s: a valid credential cannot bypass allowed_cidrs", rec.Code, meta.ReasonCode, reasonCodeClientIPNotAllowed)
	}
}

func TestHeaderCredentialRolloutModeDoesNotSoftenDenials(t *testing.T) {
	cred := mustCredential(t, "team-a")
	wrong := mustCredential(t, "team-a")
	chain := newCredChain(t, testLogger(), Options{
		HeaderCredentials: credOptions("ci", cred),
		ProfileModes:      map[string]string{"ci": "warn"},
	})
	req, _ := credRequest(wrong.Wire(), transportUnix, "local")
	if rec := chain.do(req); rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 even for a warn-mode profile", rec.Code)
	}
	req, meta := credRequest(cred.Wire(), transportUnix, "local")
	if rec := chain.do(req); rec.Code != http.StatusNoContent || meta.RolloutMode != "warn" {
		t.Fatalf("valid credential: status %d rollout %q, want 204 warn", rec.Code, meta.RolloutMode)
	}
}

func TestHeaderCredentialExposedCredentialIsLoggedForRotation(t *testing.T) {
	cred := mustCredential(t, "team-a")
	stranger := mustCredential(t, "nobody")
	var logs bytes.Buffer
	chain := newCredChain(t, slog.New(slog.NewTextHandler(&logs, nil)), Options{HeaderCredentials: credOptions("ci", cred)})

	req, _ := credRequest(cred.Wire(), transportPlainTCP, "local")
	chain.do(req)
	out := logs.String()
	if !strings.Contains(out, "level=ERROR") || !strings.Contains(out, "rotate it") || !strings.Contains(out, "credential_id=team-a") {
		t.Fatalf("a configured credential over plaintext TCP must log an error naming the id and saying to rotate: %s", out)
	}
	if strings.Contains(out, cred.Secret) {
		t.Fatal("exposure log leaks the secret")
	}

	logs.Reset()
	req, _ = credRequest(stranger.Wire(), transportPlainTCP, "local")
	chain.do(req)
	if strings.Contains(logs.String(), "level=ERROR") {
		t.Fatalf("an unconfigured credential must not claim exposure: %s", logs.String())
	}
}

func TestHeaderCredentialUnknownAndKnownIDsBothReachTheComparison(t *testing.T) {
	cred := mustCredential(t, "team-a")
	wrong := mustCredential(t, "team-a")
	stranger := mustCredential(t, "nobody")
	compiled, err := compileHeaderCredentials(credOptions("ci", cred))
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	compiled.compare = func(a, b []byte) int {
		calls++
		if len(a) != 32 || len(b) != 32 {
			t.Fatalf("compare lengths = %d, %d, want 32, 32", len(a), len(b))
		}
		return 0
	}
	for name, wire := range map[string]string{"wrong secret": wrong.Wire(), "unknown id": stranger.Wire()} {
		calls = 0
		req, _ := credRequest("", transportUnix, "local")
		req = req.WithContext(headercredential.WithPresented(req.Context(), headercredential.Extract(http.Header{headercredential.HeaderName: {wire}})))
		if d := compiled.evaluate(req); d.denyCode == "" || calls != 1 {
			t.Fatalf("%s: denyCode %q, compare calls %d, want a denial after exactly one comparison", name, d.denyCode, calls)
		}
	}
}

func TestHeaderCredentialCompileErrorsFailClosed(t *testing.T) {
	good := mustCredential(t, "team-a")
	dup := credOptions("ci", good)
	dup.Profiles[0].Credentials = append(dup.Profiles[0].Credentials, dup.Profiles[0].Credentials[0])
	tests := map[string]HeaderCredentialOptions{
		"duplicate id": dup,
		"bad id": {Profiles: []HeaderCredentialProfileAssignment{{Profile: "ci", Credentials: []HeaderCredentialAssignment{
			{ID: "BAD", SHA256: good.DigestHex()}}}}},
		"bad digest": {Profiles: []HeaderCredentialProfileAssignment{{Profile: "ci", Credentials: []HeaderCredentialAssignment{
			{ID: "ok", SHA256: "xyz"}}}}},
		"no profile": {Profiles: []HeaderCredentialProfileAssignment{{Credentials: []HeaderCredentialAssignment{
			{ID: "ok", SHA256: good.DigestHex()}}}}},
	}
	for name, opts := range tests {
		t.Run(name, func(t *testing.T) {
			handler := middlewareWithDeps(testLogger(), Options{HeaderCredentials: opts}, fakeResolver{}.resolveClient)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("next ran behind a misconfigured credential layer")
			}))
			req, meta := credRequest("", transportUnix, "local")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusInternalServerError || meta.ReasonCode != reasonCodeClientACLMisconfigured {
				t.Fatalf("status %d code %q, want 500 %s", rec.Code, meta.ReasonCode, reasonCodeClientACLMisconfigured)
			}
		})
	}
}

func TestHeaderCredentialRemovedCredentialStopsWorkingOnNextRequest(t *testing.T) {
	cred := mustCredential(t, "team-a")
	keep := mustCredential(t, "team-b")
	// A reload rebuilds the chain from config. Model it: the old chain accepts
	// the credential, a chain compiled without it rejects it, and a chain
	// compiled with a new one accepts that.
	before := newCredChain(t, testLogger(), Options{HeaderCredentials: credOptions("ci", cred, keep)})
	after := newCredChain(t, testLogger(), Options{HeaderCredentials: credOptions("ci", keep)})
	req, _ := credRequest(cred.Wire(), transportUnix, "local")
	if rec := before.do(req); rec.Code != http.StatusNoContent {
		t.Fatalf("before: status %d", rec.Code)
	}
	req, _ = credRequest(cred.Wire(), transportUnix, "local")
	if rec := after.do(req); rec.Code != http.StatusUnauthorized {
		t.Fatalf("after removal: status %d, want 401", rec.Code)
	}
	req, _ = credRequest(keep.Wire(), transportUnix, "local")
	if rec := after.do(req); rec.Code != http.StatusNoContent {
		t.Fatalf("after removal, remaining credential: status %d", rec.Code)
	}
}
