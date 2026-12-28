package clientacl

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/credentialstream"
	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
)

// streamHandler is a chain that hands next the Stream of an admitted request.
func streamHandler(opts HeaderCredentialOptions, next func(*credentialstream.Stream, *http.Request)) http.Handler {
	return headercredential.Middleware()(middlewareWithDeps(testLogger(), Options{HeaderCredentials: opts}, fakeResolver{}.resolveClient)(
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			next(credentialstream.FromContext(r.Context()), r)
		})))
}

func TestHeaderCredentialAttachesTheStream(t *testing.T) {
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
		{name: "option on without an expiry", enabled: true, present: true, want: true},
		{name: "option off", hasExpiry: true, present: true},
		{name: "no credential presented", enabled: true, hasExpiry: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := credOptions("ci", cred)
			opts.EndStreams = tt.enabled
			opts.Now = func() time.Time { return now }
			if tt.hasExpiry {
				opts.Profiles[0].Credentials[0].HasExpiry = true
				opts.Profiles[0].Credentials[0].Expires = now.Add(time.Hour)
			}
			var got *credentialstream.Stream
			var deadline bool
			handler := streamHandler(opts, func(s *credentialstream.Stream, r *http.Request) {
				got = s
				_, deadline = r.Context().Deadline()
			})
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
				t.Fatalf("stream = %+v, want attached = %v", got, tt.want)
			}
			if got != nil && (got.CredentialID != "team-a" || got.Profile != "ci" || got.Cause() != "") {
				t.Fatalf("stream = %+v, cause %q", got, got.Cause())
			}
		})
	}
}

// With the option off an admitted request costs no stream and no state.
func TestHeaderCredentialStreamOffAllocations(t *testing.T) {
	cred := mustCredential(t, "team-a")
	allocations := func(enabled, hasExpiry bool, store *credentialstream.Store) float64 {
		opts := credOptions("ci", cred)
		opts.EndStreams = enabled
		opts.Streams = store
		if hasExpiry {
			opts.Profiles[0].Credentials[0].HasExpiry = true
			opts.Profiles[0].Credentials[0].Expires = time.Now().Add(time.Hour)
		}
		handler := streamHandler(opts, func(*credentialstream.Stream, *http.Request) {})
		return testing.AllocsPerRun(200, func() {
			req, _ := credRequest(cred.Wire(), transportUnix, "local")
			handler.ServeHTTP(discardWriter{}, req)
		})
	}
	store := credentialstream.NewStore()
	plain, expiring := allocations(false, false, store), allocations(false, true, store)
	if store.Len() != 0 {
		t.Fatalf("the option is off and the store holds %d states", store.Len())
	}
	if on := allocations(true, false, store); plain != expiring || plain >= on {
		t.Fatalf("allocations = %v off, %v off with an expiry, %v on", plain, expiring, on)
	}
}

// A request a replaced chain verifies sees the reload that removed its
// credential, and re-adding the credential doesn't bring it back.
func TestHeaderCredentialOldChainSeesRemoval(t *testing.T) {
	cred := mustCredential(t, "team-a")
	store := credentialstream.NewStore()
	opts := credOptions("ci", cred)
	opts.EndStreams, opts.Streams = true, store

	var got *credentialstream.Stream
	capture := func(s *credentialstream.Stream, _ *http.Request) { got = s }
	admit := func(h http.Handler) *credentialstream.Stream {
		got = nil
		req, _ := credRequest(cred.Wire(), transportUnix, "local")
		h.ServeHTTP(discardWriter{}, req)
		if got == nil {
			t.Fatal("the request was not admitted with a stream")
		}
		return got
	}

	old := streamHandler(opts, capture)
	before := admit(old)
	ApplyCredentialStreams(store, HeaderCredentialOptions{})
	for name, s := range map[string]*credentialstream.Stream{"opened before": before, "verified after": admit(old)} {
		if s.Cause() != credentialstream.CauseRemoved {
			t.Errorf("%s: cause = %q, want %q", name, s.Cause(), credentialstream.CauseRemoved)
		}
	}

	added := streamHandler(opts, capture)
	ApplyCredentialStreams(store, opts)
	if cause := admit(added).Cause(); cause != "" {
		t.Errorf("re-added credential: cause = %q", cause)
	}
	if before.Cause() != credentialstream.CauseRemoved {
		t.Error("re-adding revived a stream opened before the removal")
	}
	if store.Len() != 1 {
		t.Errorf("store holds %d states, want 1", store.Len())
	}
}

// Requests admitted by the old chain while its credential is being removed are
// all refused or ended: none keeps its stream. Run under -race.
func TestHeaderCredentialRemovalRacingAdmission(t *testing.T) {
	cred := mustCredential(t, "team-a")
	for range 200 {
		store := credentialstream.NewStore()
		opts := credOptions("ci", cred)
		opts.EndStreams, opts.Streams = true, store
		handler := headercredential.Middleware()(middlewareWithDeps(testLogger(), Options{HeaderCredentials: opts}, fakeResolver{}.resolveClient)(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				credentialstream.FromContext(r.Context()).Serve(w, r, func(_ http.ResponseWriter, r *http.Request) {
					<-r.Context().Done()
				})
			})))

		var wg sync.WaitGroup
		recorders := make([]*httptest.ResponseRecorder, 4)
		for i := range recorders {
			recorders[i] = httptest.NewRecorder()
			req, _ := credRequest(cred.Wire(), transportUnix, "local")
			wg.Add(1)
			go func() {
				defer wg.Done()
				handler.ServeHTTP(recorders[i], req)
			}()
		}
		ApplyCredentialStreams(store, HeaderCredentialOptions{})

		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("a stream outlived its credential")
		}
		for _, rec := range recorders {
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401: nothing was written before the removal", rec.Code)
			}
		}
	}
}

type discardWriter struct{}

func (discardWriter) Header() http.Header         { return http.Header{} }
func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }
func (discardWriter) WriteHeader(int)             {}
