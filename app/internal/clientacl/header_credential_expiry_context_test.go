package clientacl

import (
	"net/http"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/credentialexpiry"
	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
)

func TestHeaderCredentialAttachesTheStreamExpiry(t *testing.T) {
	cred := mustCredential(t, "team-a")
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name      string
		enabled   bool
		hasExpiry bool
		present   bool
		want      bool
	}{
		{name: "option on with an expiry", enabled: true, hasExpiry: true, present: true, want: true},
		{name: "option off", hasExpiry: true, present: true},
		{name: "credential without an expiry", enabled: true, present: true},
		{name: "no credential presented", enabled: true, hasExpiry: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := credOptions("ci", cred)
			opts.EndStreamsOnExpiry = tt.enabled
			opts.Now = func() time.Time { return now }
			if tt.hasExpiry {
				opts.Profiles[0].Credentials[0].HasExpiry = true
				opts.Profiles[0].Credentials[0].Expires = now.Add(time.Hour)
			}
			var got *credentialexpiry.Expiry
			var deadline bool
			next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got = credentialexpiry.FromContext(r.Context())
				_, deadline = r.Context().Deadline()
			})
			handler := headercredential.Middleware()(middlewareWithDeps(testLogger(), Options{HeaderCredentials: opts}, fakeResolver{}.resolveClient)(next))
			wire := ""
			if tt.present {
				wire = cred.Wire()
			}
			req, _ := credRequest(wire, transportUnix, "local")
			handler.ServeHTTP(discardWriter{}, req)

			if deadline {
				t.Fatal("the request context has a deadline")
			}
			if (got != nil) != tt.want {
				t.Fatalf("expiry = %+v, want attached = %v", got, tt.want)
			}
			if got != nil && (!got.At.Equal(now.Add(time.Hour)) || got.CredentialID != "team-a" || got.Profile != "ci" || got.Expired()) {
				t.Fatalf("expiry = %+v", got)
			}
		})
	}
}

// The option costs nothing for a credential that has no expiry.
func TestHeaderCredentialStreamExpiryAllocations(t *testing.T) {
	cred := mustCredential(t, "team-a")
	allocations := func(enabled bool) float64 {
		opts := credOptions("ci", cred)
		opts.EndStreamsOnExpiry = enabled
		handler := headercredential.Middleware()(middlewareWithDeps(testLogger(), Options{HeaderCredentials: opts}, fakeResolver{}.resolveClient)(
			http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})))
		return testing.AllocsPerRun(200, func() {
			req, _ := credRequest(cred.Wire(), transportUnix, "local")
			handler.ServeHTTP(discardWriter{}, req)
		})
	}
	if off, on := allocations(false), allocations(true); on != off {
		t.Fatalf("allocations = %v with the option off and %v with it on", off, on)
	}
}

type discardWriter struct{}

func (discardWriter) Header() http.Header         { return http.Header{} }
func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }
func (discardWriter) WriteHeader(int)             {}
