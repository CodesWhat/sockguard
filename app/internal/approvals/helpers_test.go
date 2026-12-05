package approvals

import (
	"bytes"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"
)

// fakeClock is a Clock the test advances by hand. Its times carry no
// monotonic reading, so Before and After compare the plain instants.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// recorder collects the events a Registry emits.
type recorder struct {
	mu     sync.Mutex
	events []Event
}

func (r *recorder) observe(ev Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
}

func (r *recorder) types() []EventType {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]EventType, len(r.events))
	for i, ev := range r.events {
		out[i] = ev.Type
	}
	return out
}

func (r *recorder) count(t EventType) int {
	n := 0
	for _, got := range r.types() {
		if got == t {
			n++
		}
	}
	return n
}

var testKey = bytes.Repeat([]byte{0x42}, 32)

// testConfig is a config with the janitor off, a fake clock and small caps.
func testConfig(clock Clock, rec *recorder) Config {
	cfg := Config{
		AskTTL:               10 * time.Minute,
		GrantTTL:             5 * time.Minute,
		MaxPendingPerProfile: 4,
		MaxNewPerHour:        20,
		Key:                  testKey,
		Clock:                clock,
		JanitorInterval:      -1,
	}
	if rec != nil {
		cfg.Observer = rec.observe
	}
	return cfg
}

func newTestRegistry(t *testing.T, mutate func(*Config)) (*Registry, *fakeClock, *recorder) {
	t.Helper()
	clock := newFakeClock()
	rec := &recorder{}
	cfg := testConfig(clock, rec)
	if mutate != nil {
		mutate(&cfg)
	}
	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(r.Close)
	return r, clock, rec
}

func baseBinding() Binding {
	return Binding{
		Epoch:         1,
		Listener:      "main",
		UpstreamIndex: 0,
		Profile:       "ci",
		Principal:     "unix:1000;1000",
		Method:        http.MethodPost,
		Path:          "/v1.45/containers/create",
		RawQuery:      "name=web",
		Header: http.Header{
			"Content-Type": {"application/json"},
			"User-Agent":   {"Docker-Client/27.0"},
		},
		Body: []byte(`{"Image":"alpine"}`),
	}
}

// ask inserts a pending ask for a request whose body is body.
func ask(t *testing.T, r *Registry, profile string, body string) (Entry, Fingerprint) {
	t.Helper()
	b := baseBinding()
	b.Epoch = r.Epoch()
	b.Profile = profile
	b.Body = []byte(body)
	fp := r.Fingerprint(b)
	e, disp, err := r.Insert(NewAsk{Fingerprint: fp, Out: outDigest(body), Profile: profile, Render: []byte("render of " + body)})
	if err != nil {
		t.Fatalf("Insert(%s, %s) error = %v", profile, body, err)
	}
	if disp != Created {
		t.Fatalf("Insert(%s, %s) disposition = %v, want Created", profile, body, disp)
	}
	return e, fp
}

func outDigest(s string) Digest {
	var d Digest
	copy(d[:], s)
	return d
}

func approve(t *testing.T, r *Registry, e Entry) Entry {
	t.Helper()
	got, err := r.Decide(e.ID, Decision{Approve: true, Seen: e.RenderSHA256, Approver: "tester"})
	if err != nil {
		t.Fatalf("Decide(approve %s) error = %v", e.ID, err)
	}
	return got
}

func wantErr(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("error = %v, want %v", got, want)
	}
}
