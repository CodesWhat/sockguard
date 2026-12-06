package approvals

import (
	"net/http"
	"testing"
)

func newFingerprintRegistry(t *testing.T) *Registry {
	t.Helper()
	r, _, _ := newTestRegistry(t, nil)
	return r
}

func TestFingerprintIsDeterministic(t *testing.T) {
	r := newFingerprintRegistry(t)
	a, b := r.Fingerprint(baseBinding()), r.Fingerprint(baseBinding())
	if a != b {
		t.Fatalf("same binding gave %v and %v", a, b)
	}
	if a.Epoch != 1 {
		t.Fatalf("Epoch = %d, want 1", a.Epoch)
	}
}

func TestFingerprintOmitsConnectionNominatedHeaders(t *testing.T) {
	r := newFingerprintRegistry(t)
	b := baseBinding()
	base := r.Fingerprint(b)
	b.Header.Set("Close", "one")
	b.Header.Set("Trailers", "two")
	if got := r.Fingerprint(b); got == base {
		t.Fatal("headers that reach the upstream must affect the fingerprint")
	}
	b.Header.Set("Connection", "close, trailers")
	if got := r.Fingerprint(b); got != base {
		t.Fatal("headers removed by Connection must not affect the fingerprint")
	}
}

// Every bound field must move the fingerprint.
func TestFingerprintChangesWithEveryBoundField(t *testing.T) {
	r := newFingerprintRegistry(t)
	base := r.Fingerprint(baseBinding())

	tests := []struct {
		name   string
		mutate func(*Binding)
	}{
		{"epoch", func(b *Binding) { b.Epoch++ }},
		{"listener", func(b *Binding) { b.Listener = "other" }},
		{"upstream index", func(b *Binding) { b.UpstreamIndex = 1 }},
		{"profile", func(b *Binding) { b.Profile = "deploy" }},
		{"principal", func(b *Binding) { b.Principal = "unix:1001;1000" }},
		{"method", func(b *Binding) { b.Method = http.MethodPut }},
		{"path", func(b *Binding) { b.Path = "/v1.46/containers/create" }},
		{"path escaping", func(b *Binding) { b.Path = "/v1.45/containers%2Fcreate" }},
		{"query", func(b *Binding) { b.RawQuery = "name=web2" }},
		{"query dropped", func(b *Binding) { b.RawQuery = "" }},
		{"body byte", func(b *Binding) { b.Body = []byte(`{"Image":"alpinf"}`) }},
		{"body dropped", func(b *Binding) { b.Body = nil }},
		{"header value", func(b *Binding) { b.Header.Set("User-Agent", "other") }},
		{"header added", func(b *Binding) { b.Header.Set("X-Registry-Auth", "abc") }},
		{"header removed", func(b *Binding) { b.Header.Del("User-Agent") }},
		{"header repeated", func(b *Binding) { b.Header.Add("User-Agent", "Docker-Client/27.0") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := baseBinding()
			tt.mutate(&b)
			if got := r.Fingerprint(b); got.Digest == base.Digest {
				t.Fatalf("changing %s left the fingerprint unchanged", tt.name)
			}
		})
	}
}

// Moving bytes across a field boundary must not collide, which is what length
// prefixes are for.
func TestFingerprintFieldBoundariesDoNotCollide(t *testing.T) {
	r := newFingerprintRegistry(t)
	tests := []struct {
		name string
		a, b func(*Binding)
	}{
		{
			"profile into principal",
			func(b *Binding) { b.Profile, b.Principal = "ab", "c" },
			func(b *Binding) { b.Profile, b.Principal = "a", "bc" },
		},
		{
			"path into query",
			func(b *Binding) { b.Path, b.RawQuery = "/a?", "b" },
			func(b *Binding) { b.Path, b.RawQuery = "/a", "?b" },
		},
		{
			"method into path",
			func(b *Binding) { b.Method, b.Path = "POST", "/x" },
			func(b *Binding) { b.Method, b.Path = "POS", "T/x" },
		},
		{
			"listener into profile",
			func(b *Binding) { b.Listener, b.Profile = "ma", "inci" },
			func(b *Binding) { b.Listener, b.Profile = "main", "ci" },
		},
		{
			"header name into value",
			func(b *Binding) { b.Header = http.Header{"X-A": {"b"}} },
			func(b *Binding) { b.Header = http.Header{"X-": {"ab"}} },
		},
		{
			"value split across two values",
			func(b *Binding) { b.Header = http.Header{"X-A": {"ab", "c"}} },
			func(b *Binding) { b.Header = http.Header{"X-A": {"a", "bc"}} },
		},
		{
			"last header into body",
			func(b *Binding) { b.Header, b.Body = http.Header{"X-A": {"b"}}, []byte("c") },
			func(b *Binding) { b.Header, b.Body = http.Header{"X-A": {"bc"}}, nil },
		},
		{
			"body into nothing",
			func(b *Binding) { b.Body = []byte("") },
			func(b *Binding) { b.Body = []byte{0} },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, b := baseBinding(), baseBinding()
			tt.a(&a)
			tt.b(&b)
			if r.Fingerprint(a).Digest == r.Fingerprint(b).Digest {
				t.Fatalf("%s collided", tt.name)
			}
		})
	}
}

func TestFingerprintIgnoresVolatileHeaders(t *testing.T) {
	r := newFingerprintRegistry(t)
	base := r.Fingerprint(baseBinding())

	tests := []struct {
		name   string
		mutate func(*Binding)
	}{
		{"request id", func(b *Binding) { b.Header.Set("X-Request-Id", "abc") }},
		{"trace context", func(b *Binding) {
			b.Header.Set("Traceparent", "00-aaaa-bbbb-01")
			b.Header.Set("Tracestate", "k=v")
			b.Header.Set("Baggage", "k=v")
		}},
		{"accept encoding", func(b *Binding) { b.Header.Set("Accept-Encoding", "gzip") }},
		{"content length", func(b *Binding) { b.Header.Set("Content-Length", "18") }},
		{"hop by hop", func(b *Binding) {
			b.Header.Set("Keep-Alive", "timeout=5")
			b.Header.Set("Te", "trailers")
			b.Header.Set("Transfer-Encoding", "chunked")
			b.Header.Set("Proxy-Authorization", "Basic x")
		}},
		{"standard Connection tokens", func(b *Binding) {
			b.Header.Set("Connection", "keep-alive, close")
		}},
		{"lowercase spelling of a volatile name", func(b *Binding) { b.Header["x-request-id"] = []string{"zzz"} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := baseBinding()
			tt.mutate(&b)
			if got := r.Fingerprint(b); got.Digest != base.Digest {
				t.Fatalf("%s changed the fingerprint", tt.name)
			}
		})
	}
}

// A header nobody listed, such as X-Registry-Auth, is bound, whatever its case.
func TestFingerprintBindsOtherHeadersCaseInsensitively(t *testing.T) {
	r := newFingerprintRegistry(t)
	a, b := baseBinding(), baseBinding()
	a.Header["X-Registry-Auth"] = []string{"one"}
	b.Header["x-registry-auth"] = []string{"one"}
	if r.Fingerprint(a).Digest != r.Fingerprint(b).Digest {
		t.Fatal("header name case changed the fingerprint")
	}
	b.Header["x-registry-auth"] = []string{"two"}
	if r.Fingerprint(a).Digest == r.Fingerprint(b).Digest {
		t.Fatal("a swapped X-Registry-Auth did not change the fingerprint")
	}
}

func TestConnectionHoldable(t *testing.T) {
	tests := []struct {
		name  string
		value []string
		want  bool
	}{
		{"none", nil, true},
		{"standard tokens", []string{"keep-alive, Close, Upgrade"}, true},
		{"every standard token", []string{"keep-alive,close,upgrade,te,trailers,proxy-connection,transfer-encoding"}, true},
		{"ascii padding", []string{" \tclose \t"}, true},
		{"empty tokens", []string{",, ,"}, true},
		{"custom header", []string{"X-Registry-Auth"}, false},
		{"custom header on a second line", []string{"close", "X-Registry-Auth"}, false},
		{"nbsp padding", []string{"X-Registry-Auth\u00a0"}, false},
		{"nel padding", []string{"X-Registry-Auth\u0085"}, false},
		{"ideographic space padding", []string{"X-Registry-Auth\u3000"}, false},
		{"nbsp around a standard token", []string{"\u00a0close"}, false},
		{"nel around a standard token", []string{"close\u0085"}, false},
		{"ideographic space around a standard token", []string{"\u3000close"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := http.Header{}
			for _, v := range tt.value {
				h.Add("Connection", v)
			}
			if got := ConnectionHoldable(h); got != tt.want {
				t.Fatalf("ConnectionHoldable(%q) = %v, want %v", tt.value, got, tt.want)
			}
		})
	}
}

func TestFingerprintBindsHeaderNamedByUnholdableConnection(t *testing.T) {
	r := newFingerprintRegistry(t)
	a, b := baseBinding(), baseBinding()
	a.Header.Set("Connection", "X-Registry-Auth\u00a0")
	b.Header.Set("Connection", "X-Registry-Auth\u00a0")
	a.Header.Set("X-Registry-Auth", "one")
	b.Header.Set("X-Registry-Auth", "two")
	if r.Fingerprint(a).Digest == r.Fingerprint(b).Digest {
		t.Fatal("a header named by Connection was dropped from the fingerprint")
	}
}

func TestFingerprintDependsOnKey(t *testing.T) {
	r1 := newFingerprintRegistry(t)
	r2, _, _ := newTestRegistry(t, func(c *Config) { c.Key = make([]byte, 32) })
	if r1.Fingerprint(baseBinding()).Digest == r2.Fingerprint(baseBinding()).Digest {
		t.Fatal("two keys produced the same fingerprint")
	}
}

func TestDigestString(t *testing.T) {
	var d Digest
	d[0], d[31] = 0xab, 0x01
	got := d.String()
	if len(got) != 64 || got[:2] != "ab" || got[62:] != "01" {
		t.Fatalf("Digest.String() = %q", got)
	}
}
