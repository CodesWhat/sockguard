package approvals

import (
	"net/http"
	"testing"
)

// newFuzzRegistry builds a registry for a fuzz target. It is built once per
// target, outside the fuzz function, so an iteration costs no setup.
func newFuzzRegistry(tb testing.TB) *Registry {
	tb.Helper()
	r, err := New(testConfig(newFakeClock(), nil))
	if err != nil {
		tb.Fatalf("New() error = %v", err)
	}
	tb.Cleanup(r.Close)
	return r
}

// FuzzApprovalFingerprint checks the encoding in Fingerprint: it is
// deterministic, every bound field is part of the digest, and the length
// prefixes keep a byte moved from one field into its neighbor from
// producing the same digest.
func FuzzApprovalFingerprint(f *testing.F) {
	b := baseBinding()
	f.Add(uint64(1), "main", 0, "ci", "unix:1000;1000", "POST", "/v1.45/containers/create", "name=web", `{"Image":"alpine"}`, "X-Custom", "v")
	f.Add(uint64(0), "", 0, "", "", "", "", "", "", "", "")
	f.Add(uint64(7), b.Listener, 3, b.Profile, b.Principal, "GET", "/a", "b=c", "", "Connection", "x-foo, close")
	f.Add(uint64(1), "ab", 0, "c", "", "", "", "", "", "", "")
	f.Add(uint64(1), "a", 0, "bc", "", "", "", "", "", "", "")

	r := newFuzzRegistry(f)

	f.Fuzz(func(t *testing.T, epoch uint64, listener string, upstream int, profile, principal, method, path, rawQuery, body, hname, hvalue string) {
		mk := func() Binding {
			bd := Binding{
				Epoch: epoch, Listener: listener, UpstreamIndex: upstream, Profile: profile,
				Principal: principal, Method: method, Path: path, RawQuery: rawQuery,
				Header: http.Header{"Content-Type": {"application/json"}},
				Body:   []byte(body),
			}
			if hname != "" {
				bd.Header[hname] = []string{hvalue}
			}
			return bd
		}
		base := r.Fingerprint(mk())
		if again := r.Fingerprint(mk()); again != base {
			t.Fatalf("fingerprint is not deterministic: %v vs %v", base, again)
		}
		if base.Epoch != epoch {
			t.Fatalf("Epoch = %d, want %d", base.Epoch, epoch)
		}

		// Every bound field must move the digest.
		mutations := map[string]func(*Binding){
			"epoch":     func(x *Binding) { x.Epoch++ },
			"listener":  func(x *Binding) { x.Listener += "x" },
			"upstream":  func(x *Binding) { x.UpstreamIndex++ },
			"profile":   func(x *Binding) { x.Profile += "x" },
			"principal": func(x *Binding) { x.Principal += "x" },
			"method":    func(x *Binding) { x.Method += "x" },
			"path":      func(x *Binding) { x.Path += "x" },
			"rawquery":  func(x *Binding) { x.RawQuery += "x" },
			"body":      func(x *Binding) { x.Body = append(x.Body, 'x') },
		}
		for name, mutate := range mutations {
			m := mk()
			mutate(&m)
			if r.Fingerprint(m).Digest == base.Digest {
				t.Fatalf("changing %s did not change the digest", name)
			}
		}

		// Header sensitivity, with a controlled name and values so a fuzzed
		// header name cannot make the mutation a no-op or an ignored header.
		{
			m := mk()
			m.Header = http.Header{"X-Fuzz-Bound-Header": {"1"}}
			before := r.Fingerprint(m)
			m.Header.Set("X-Fuzz-Bound-Header", "2")
			if r.Fingerprint(m).Digest == before.Digest {
				t.Fatal("changing a bound header did not change the digest")
			}
		}

		// Field boundaries: moving the last byte of one field to the front of
		// the next one must not collide.
		if len(path) > 0 {
			m := mk()
			m.Path = path[:len(path)-1]
			m.RawQuery = path[len(path)-1:] + rawQuery
			if r.Fingerprint(m).Digest == base.Digest {
				t.Fatal("moving a byte from Path to RawQuery kept the digest")
			}
		}
		if len(listener) > 0 {
			m := mk()
			m.Listener = listener[:len(listener)-1]
			m.Profile = listener[len(listener)-1:] + profile
			if r.Fingerprint(m).Digest == base.Digest {
				t.Fatal("moving a byte from Listener to Profile kept the digest")
			}
		}

		// Volatile headers never move the digest.
		v := mk()
		v.Header["X-Request-Id"] = []string{"one"}
		v.Header["Traceparent"] = []string{"two"}
		if r.Fingerprint(v).Digest != base.Digest {
			t.Fatal("a volatile header changed the digest")
		}
	})
}

// FuzzConnectionHoldable checks that a Connection header ConnectionHoldable
// accepts nominates no header: an unrelated header stays bound, so the
// fingerprint still covers it.
func FuzzConnectionHoldable(f *testing.F) {
	for _, s := range []string{"", "close", "keep-alive, Upgrade", "x-foo", "close,\xff", " \t,", "TE,trailers"} {
		f.Add(s)
	}
	r := newFuzzRegistry(f)
	f.Fuzz(func(t *testing.T, value string) {
		h := http.Header{"Connection": {value}, "X-Keep": {"1"}}
		fp := r.Fingerprint(Binding{Epoch: 1, Header: h})
		if fp != r.Fingerprint(Binding{Epoch: 1, Header: h}) {
			t.Fatal("fingerprint is not deterministic")
		}
		if ConnectionHoldable(h) {
			without := r.Fingerprint(Binding{Epoch: 1, Header: http.Header{"Connection": {value}}})
			if without == fp {
				t.Fatal("a holdable Connection header swallowed an unrelated header")
			}
		}
	})
}
