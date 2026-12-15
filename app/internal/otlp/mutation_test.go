package otlp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

func mutSpan(name string) Span {
	return Span{
		TraceID: strings.Repeat("a", 32),
		SpanID:  strings.Repeat("b", 16),
		Name:    name,
		Start:   time.Unix(100, 0),
		End:     time.Unix(101, 0),
	}
}

// spanCounts returns the number of spans in each request body the collector saw.
func spanCounts(t *testing.T, c *collector) []int {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	var counts []int
	for _, b := range c.bodies {
		var p payload
		if err := json.Unmarshal(b, &p); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		n := 0
		for _, rs := range p.ResourceSpans {
			for _, ss := range rs.ScopeSpans {
				n += len(ss.Spans)
			}
		}
		counts = append(counts, n)
	}
	return counts
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestNewRequiresPositiveOptions(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Options)
	}{
		{"zero timeout", func(o *Options) { o.Timeout = 0 }},
		{"negative timeout", func(o *Options) { o.Timeout = -time.Second }},
		{"zero flush interval", func(o *Options) { o.FlushInterval = 0 }},
		{"negative flush interval", func(o *Options) { o.FlushInterval = -time.Second }},
		{"zero batch size", func(o *Options) { o.BatchSize = 0 }},
		{"zero queue size", func(o *Options) { o.QueueSize = 0 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := testOptions("http://127.0.0.1:4318/v1/traces")
			tt.mutate(&o)
			e, err := New(o)
			if err == nil {
				_ = e.Close(context.Background())
				t.Fatal("New succeeded, want error")
			}
		})
	}
}

func TestNewCAFileHandling(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})

	dir := t.TempDir()
	good := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(good, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	junk := filepath.Join(dir, "junk.pem")
	if err := os.WriteFile(junk, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		file    string
		wantErr string
	}{
		{"valid bundle", good, ""},
		{"missing file", filepath.Join(dir, "absent.pem"), "otlp: cannot read tls.ca_file"},
		{"no certificates", junk, "otlp: tls.ca_file contains no PEM certificates"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := testOptions(srv.URL)
			o.CAFile = tt.file
			e, err := New(o)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				_ = e.Close(context.Background())
				return
			}
			if err == nil {
				_ = e.Close(context.Background())
				t.Fatal("New succeeded, want error")
			}
			if err.Error() != tt.wantErr {
				t.Errorf("error = %q, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestEnqueueWarnsOnlyWhenSpanIsDropped(t *testing.T) {
	// A batch size of one sends each span at once, and the collector holds
	// that request open, so the worker is stuck mid-export and the queue of one
	// can only fill.
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	c := newCollector(t, func(http.ResponseWriter, *http.Request, int) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
	})
	o := testOptions(c.srv.URL)
	o.FlushInterval = time.Hour
	o.BatchSize = 1
	o.QueueSize = 1
	e := newTestExporter(t, o)
	// Registered after the exporter's own cleanup, so it runs first and lets
	// the held request finish before Close waits on the worker.
	t.Cleanup(func() { close(release) })

	e.Enqueue(mutSpan("sent"))
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("worker never started the export")
	}
	e.Enqueue(mutSpan("kept"))
	if got := e.lastWarn.Load(); got != 0 {
		t.Fatalf("accepted span armed the warning limiter (lastWarn=%d)", got)
	}
	if got := e.Stats().DroppedQueueFull; got != 0 {
		t.Fatalf("DroppedQueueFull = %d before the queue overflowed", got)
	}

	e.Enqueue(mutSpan("dropped"))
	if got := e.Stats().DroppedQueueFull; got != 1 {
		t.Fatalf("DroppedQueueFull = %d, want 1", got)
	}
	if e.lastWarn.Load() == 0 {
		t.Error("dropped span did not warn")
	}
}

func TestWarnIsRateLimitedToOnePerInterval(t *testing.T) {
	// No reporter goroutine runs against this exporter, so warnCh keeps
	// whatever warn queued.
	e := &Exporter{warnCh: make(chan logEvent, 1)}

	tests := []struct {
		name     string
		lastWarn func() int64
		want     bool
	}{
		{"just warned", func() int64 { return time.Now().UnixNano() }, false},
		{"warned 30s ago", func() int64 { return time.Now().Add(-30 * time.Second).UnixNano() }, false},
		{"warned 2m ago", func() int64 { return time.Now().Add(-2 * time.Minute).UnixNano() }, true},
		{"never warned", func() int64 { return 0 }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for drained := false; !drained; {
				select {
				case <-e.warnCh:
				default:
					drained = true
				}
			}
			e.lastWarn.Store(tt.lastWarn())
			e.warn("otlp spans dropped", "reason", "queue full")
			if got := len(e.warnCh) == 1; got != tt.want {
				t.Errorf("warning queued = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIdleFlushSendsNothing(t *testing.T) {
	c := newCollector(t, nil)
	o := testOptions(c.srv.URL)
	o.FlushInterval = 5 * time.Millisecond
	e := newTestExporter(t, o)

	time.Sleep(150 * time.Millisecond)
	closeExporter(t, e)
	if n := c.requests(); n != 0 {
		t.Errorf("idle exporter made %d requests, want 0", n)
	}
	if s := e.Stats(); s.RequestsSuccess != 0 || s.Exported != 0 {
		t.Errorf("stats = %+v, want all zero", s)
	}
}

func TestBatchFlushesExactlyAtBatchSize(t *testing.T) {
	c := newCollector(t, nil)
	o := testOptions(c.srv.URL)
	o.BatchSize = 2
	o.FlushInterval = time.Hour
	e := newTestExporter(t, o)

	e.Enqueue(mutSpan("one"))
	// One span is below the batch size and the timer is an hour out. Once the
	// worker has taken it off the queue it is sitting in the partial batch.
	waitFor(t, "worker to take the span", func() bool { return len(e.queue) == 0 })
	if n := c.requests(); n != 0 {
		t.Fatalf("flushed %d requests with a partial batch", n)
	}
	e.Enqueue(mutSpan("two"))
	waitFor(t, "full batch flush", func() bool { return c.requests() >= 1 })
	// Close flushes anything left, so a stray extra request would show here.
	closeExporter(t, e)

	counts := spanCounts(t, c)
	if len(counts) != 1 || counts[0] != 2 {
		t.Errorf("request span counts = %v, want [2]", counts)
	}
}

func TestShutdownDrainSplitsAtBatchSize(t *testing.T) {
	const total = 200
	c := newCollector(t, nil)
	runCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	e := &Exporter{
		opts: Options{
			Endpoint:      c.srv.URL,
			Timeout:       2 * time.Second,
			FlushInterval: time.Hour,
			BatchSize:     2,
			QueueSize:     total,
			ServiceName:   "sockguard-test",
		},
		client:    c.srv.Client(),
		queue:     make(chan Span, total),
		done:      make(chan struct{}),
		finished:  make(chan struct{}),
		runCtx:    runCtx,
		cancelRun: cancel,
		sleep:     func(context.Context, time.Duration) bool { return true },
		warnCh:    make(chan logEvent, 1),
	}
	for i := 0; i < total; i++ {
		e.queue <- mutSpan("queued")
	}
	// Queue and done are both ready, so the worker takes the shutdown drain
	// branch with a non-empty queue on most iterations.
	close(e.done)
	e.run()

	counts := spanCounts(t, c)
	sum := 0
	for _, n := range counts {
		if n != 2 {
			t.Fatalf("request carried %d spans, want exactly the batch size 2 (counts=%v)", n, counts)
		}
		sum += n
	}
	if sum != total {
		t.Errorf("exported %d spans, want %d", sum, total)
	}
}

func TestSuccessfulExportOnlyWarnsOnRejection(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		wantWarn bool
	}{
		{"clean success", ``, false},
		{"empty partial success", `{"partialSuccess":{}}`, false},
		{"rejected spans", `{"partialSuccess":{"rejectedSpans":1}}`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newCollector(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
				_, _ = w.Write([]byte(tt.body))
			})
			e := newTestExporter(t, testOptions(c.srv.URL))
			e.send([]Span{mutSpan("a"), mutSpan("b")})
			if got := e.lastWarn.Load() != 0; got != tt.wantWarn {
				t.Errorf("warned = %v, want %v", got, tt.wantWarn)
			}
		})
	}
}

func TestParseRetryAfterValues(t *testing.T) {
	future := func(d time.Duration) string { return time.Now().Add(d).UTC().Format(http.TimeFormat) }
	tests := []struct {
		name   string
		in     string
		lo, hi time.Duration
	}{
		{"empty", "", 0, 0},
		{"zero", "0", 0, 0},
		{"negative", "-3", 0, 0},
		{"one second", "1", time.Second, time.Second},
		{"below cap", "4", 4 * time.Second, 4 * time.Second},
		{"at cap", "5", maxRetryDelay, maxRetryDelay},
		{"above cap", "6", maxRetryDelay, maxRetryDelay},
		{"huge", "9223372036854775807", maxRetryDelay, maxRetryDelay},
		{"garbage", "soon", 0, 0},
		// The header has whole-second resolution and the cap is 5s, so 4s
		// leaves seconds of margin on both sides for a slow test run.
		{"http date near future", future(4 * time.Second), time.Second, 4 * time.Second},
		{"http date far future", future(time.Hour), maxRetryDelay, maxRetryDelay},
		{"http date past", time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat), 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseRetryAfter(tt.in)
			if got < tt.lo || got > tt.hi {
				t.Errorf("parseRetryAfter(%q) = %v, want in [%v, %v]", tt.in, got, tt.lo, tt.hi)
			}
		})
	}
}

func TestRootSamplerHonorsRatio(t *testing.T) {
	const draws = 20000
	tests := []struct {
		ratio  float64
		lo, hi int
	}{
		{0, 0, 0},
		{-1, 0, 0},
		{1, draws, draws},
		{2, draws, draws},
		{0.1, 1500, 2500},
		{0.9, 17500, 18500},
	}
	for _, tt := range tests {
		s := RootSampler(tt.ratio)
		hit := 0
		for i := 0; i < draws; i++ {
			if s() {
				hit++
			}
		}
		if hit < tt.lo || hit > tt.hi {
			t.Errorf("ratio %v sampled %d/%d, want in [%d, %d]", tt.ratio, hit, draws, tt.lo, tt.hi)
		}
	}
}

func TestCapStringBoundaries(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"exactly at the limit", strings.Repeat("a", maxSpanString), strings.Repeat("a", maxSpanString)},
		{"one over the limit", strings.Repeat("a", maxSpanString+1), strings.Repeat("a", maxSpanString)},
		{"continuation bytes only", strings.Repeat("\x80", maxSpanString+44), ""},
		{"multibyte straddles the limit", strings.Repeat("a", maxSpanString-1) + "€", strings.Repeat("a", maxSpanString-1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := capString(tt.in); got != tt.want {
				t.Errorf("capString len %d -> len %d, want len %d", len(tt.in), len(got), len(tt.want))
			}
		})
	}
}

func TestBuildSpanErrorStatusThreshold(t *testing.T) {
	tests := []struct {
		status int
		want   bool
	}{
		{200, false},
		{404, false},
		{499, false},
		{500, true},
		{503, true},
	}
	for _, tt := range tests {
		s := buildSpan(logging.RequestSummary{
			Method: "GET", Status: tt.status, TraceID: strings.Repeat("a", 32), SpanID: strings.Repeat("b", 16),
		})
		if s.Error != tt.want {
			t.Errorf("status %d: Error = %v, want %v", tt.status, s.Error, tt.want)
		}
	}
}

func TestWarnBoundaryAtExactlyOneInterval(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	tests := []struct {
		name string
		age  time.Duration
		want bool
	}{
		{"one nanosecond inside the interval", warnInterval - 1, false},
		{"exactly one interval", warnInterval, true},
		{"one nanosecond past the interval", warnInterval + 1, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := &Exporter{warnCh: make(chan logEvent, 1), now: func() time.Time { return base }}
			e.lastWarn.Store(base.Add(-tt.age).UnixNano())
			e.warn("otlp spans dropped", "reason", "queue full")
			if got := len(e.warnCh) == 1; got != tt.want {
				t.Errorf("warning queued = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCAFileExtendsSystemRoots(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	sys, err := x509.SystemCertPool()
	if err != nil || sys == nil {
		t.Skip("system cert pool unavailable")
	}
	want := sys.Clone()
	if !want.AppendCertsFromPEM(certPEM) {
		t.Fatal("append to reference pool failed")
	}

	o := testOptions(srv.URL)
	o.CAFile = caFile
	e := newTestExporter(t, o)
	got := e.client.Transport.(*http.Transport).TLSClientConfig.RootCAs
	if got == nil || !got.Equal(want) {
		t.Error("RootCAs is not the system pool plus the CA bundle")
	}
}

func TestStatusCodeSuccessRangeIsHalfOpen(t *testing.T) {
	tests := []struct {
		status      int
		wantOK      bool
		wantRetries bool
	}{
		{200, true, false},
		{299, true, false},
		{300, false, false},
		{429, false, true},
		{502, false, true},
		{503, false, true},
		{504, false, true},
		{500, false, false},
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			c := newCollector(t, func(w http.ResponseWriter, _ *http.Request, _ int) { w.WriteHeader(tt.status) })
			e := newTestExporter(t, testOptions(c.srv.URL))
			retryable, _, ok, _, _ := e.post([]byte(`{}`))
			if ok != tt.wantOK || retryable != tt.wantRetries {
				t.Errorf("status %d: ok=%v retryable=%v, want ok=%v retryable=%v", tt.status, ok, retryable, tt.wantOK, tt.wantRetries)
			}
		})
	}
}

func TestToJSONSpanOmitsEmptyAttributeSlice(t *testing.T) {
	if got := toJSONSpan(mutSpan("a")).Attributes; got != nil {
		t.Errorf("Attributes = %#v, want nil for a span without attributes", got)
	}
	s := mutSpan("b")
	s.Attrs = []Attr{StringAttr("k", "v")}
	if got := toJSONSpan(s).Attributes; len(got) != 1 {
		t.Errorf("Attributes len = %d, want 1", len(got))
	}
}
