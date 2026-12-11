package logging

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEffectiveStatusPrefersHijackedStatus(t *testing.T) {
	tests := []struct {
		name     string
		meta     *RequestMeta
		captured int
		want     int
	}{
		{"nil meta", nil, 200, 200},
		{"no hijacked status", &RequestMeta{}, 200, 200},
		{"hijacked status recorded", &RequestMeta{HijackedStatus: 101}, 200, 101},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.meta.EffectiveStatus(tt.captured); got != tt.want {
				t.Errorf("EffectiveStatus(%d) = %d, want %d", tt.captured, got, tt.want)
			}
		})
	}
}

func TestAccessLogCredentialAndApprovalIDsOnlyWhenSet(t *testing.T) {
	tests := []struct {
		name         string
		credentialID string
		approvalID   string
	}{
		{"neither set", "", ""},
		{"credential only", "cred-7", ""},
		{"approval only", "", "appr-9"},
		{"both set", "cred-7", "appr-9"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				m := MetaFromResponseWriter(w)
				m.Decision = "allow"
				m.NormPath = "/_ping"
				m.CredentialID = tt.credentialID
				m.ApprovalID = tt.approvalID
				w.WriteHeader(http.StatusOK)
			})
			AccessLogMiddleware(logger)(inner).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_ping", nil))

			var got map[string]any
			if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &got); err != nil {
				t.Fatalf("decode %q: %v", buf.String(), err)
			}
			for key, want := range map[string]string{
				"client_credential_id": tt.credentialID,
				"approval_id":          tt.approvalID,
			} {
				v, present := got[key]
				if want == "" {
					if present {
						t.Errorf("%s present (%v) with no value set", key, v)
					}
					continue
				}
				if v != want {
					t.Errorf("%s = %v, want %q", key, v, want)
				}
			}
		})
	}
}

// scriptedWriter returns the next scripted (n, err) result; n < 0 means
// "accept everything". Accepted bytes are recorded in order.
type scriptedWriter struct {
	script []scriptedResult
	got    bytes.Buffer
}

type scriptedResult struct {
	n   int
	err error
}

func (w *scriptedWriter) Write(p []byte) (int, error) {
	r := scriptedResult{n: -1}
	if len(w.script) > 0 {
		r, w.script = w.script[0], w.script[1:]
	}
	n := r.n
	if n < 0 || n > len(p) {
		n = len(p)
	}
	w.got.Write(p[:n])
	return n, r.err
}

func TestAuditWriteOnlyMarksPartialOnTruncatedWrites(t *testing.T) {
	sinkErr := errors.New("sink failed")
	tests := []struct {
		name         string
		first        scriptedResult
		wantTerminat bool
	}{
		{"nothing written", scriptedResult{n: 0, err: sinkErr}, false},
		{"whole record written then error", scriptedResult{n: -1, err: sinkErr}, false},
		{"prefix written", scriptedResult{n: 4, err: sinkErr}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := &scriptedWriter{script: []scriptedResult{tt.first}}
			l := &AuditLogger{w: w}
			if err := l.write(auditEvent{EventType: "http_request", Method: "GET"}); err == nil {
				t.Fatal("first write succeeded, want sink error")
			}
			w.got.Reset()
			if err := l.write(auditEvent{EventType: "http_request", Method: "POST"}); err != nil {
				t.Fatalf("second write: %v", err)
			}
			second := w.got.String()
			if got := strings.HasPrefix(second, "\n"); got != tt.wantTerminat {
				t.Errorf("second record starts with newline = %v, want %v (%q)", got, tt.wantTerminat, second)
			}
			if !strings.HasSuffix(second, "}\n") {
				t.Errorf("second record = %q, want a complete JSON line", second)
			}
		})
	}
}

func TestAuditLostWarningIsRateLimited(t *testing.T) {
	sinkErr := errors.New("sink failed")
	tests := []struct {
		name        string
		lastWarn    func() int64
		wantUpdated bool
	}{
		{"first loss", func() int64 { return 0 }, true},
		{"loss right after a warning", func() int64 { return time.Now().UnixNano() }, false},
		{"loss 30s after a warning", func() int64 { return time.Now().Add(-30 * time.Second).UnixNano() }, false},
		{"loss 2m after a warning", func() int64 { return time.Now().Add(-2 * time.Minute).UnixNano() }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := &AuditLogger{}
			prev := tt.lastWarn()
			l.lastLostWarn.Store(prev)
			l.recordLoss(sinkErr)
			if l.LostEvents() != 1 {
				t.Errorf("LostEvents = %d, want 1", l.LostEvents())
			}
			if updated := l.lastLostWarn.Load() != prev; updated != tt.wantUpdated {
				t.Errorf("warning emitted = %v, want %v", updated, tt.wantUpdated)
			}
		})
	}
}

func TestApprovalAuditRecordsZeroBasedRuleAndSourceIP(t *testing.T) {
	tests := []struct {
		name       string
		remoteAddr string
		wantIP     string
	}{
		{"ipv4 host and port", "192.0.2.7:4242", "192.0.2.7"},
		{"ipv6 host and port", "[2001:db8::1]:8080", "2001:db8::1"},
		{"unix peer marker", "@", ""},
		{"bare host without port", "192.0.2.7", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			l := NewAuditLogger(&buf)
			ok := l.RecordApproval(ApprovalAudit{
				Step: ApprovalStepApproved, ApprovalID: "abc", Method: "POST", Path: "/containers/create",
				Rule:     3,
				Approver: &ApprovalApprover{Kind: "tcp", RemoteAddr: tt.remoteAddr},
			})
			if !ok {
				t.Fatal("RecordApproval refused a record")
			}
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			var got map[string]any
			if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &got); err != nil {
				t.Fatalf("decode %q: %v", buf.String(), err)
			}
			if got["matched_rule"] != float64(2) {
				t.Errorf("matched_rule = %v, want 2 (rule 3, 0-based)", got["matched_rule"])
			}
			if got["actor_source_ip"] != tt.wantIP {
				t.Errorf("actor_source_ip = %v, want %q", got["actor_source_ip"], tt.wantIP)
			}
		})
	}
}

func TestBufferedWriterPendingBoundaries(t *testing.T) {
	t.Run("record that exactly fills the buffer is kept without flushing", func(t *testing.T) {
		f := &flakyFile{}
		w, diag := newTestSink(f, 1<<20, 10)
		defer w.Close()

		for i := 0; i < 2; i++ {
			if n, err := w.Write([]byte("12345")); err != nil || n != 5 {
				t.Fatalf("write %d = (%d, %v), want (5, nil)", i, n, err)
			}
		}
		w.mu.Lock()
		recs, pending := w.droppedRecs, len(w.pending)
		w.mu.Unlock()
		if recs != 0 || pending != 10 {
			t.Errorf("dropped=%d pending=%d, want 0 and 10", recs, pending)
		}
		if f.String() != "" {
			t.Errorf("file = %q, want no flush before the buffer is over capacity", f.String())
		}
		if diag.Len() != 0 {
			t.Errorf("unexpected diagnostic %q", diag.String())
		}
	})

	t.Run("flush triggers when pending reaches flushSize", func(t *testing.T) {
		f := &flakyFile{}
		w, _ := newTestSink(f, 5, 1<<20)
		defer w.Close()

		if _, err := w.Write([]byte("12345")); err != nil {
			t.Fatal(err)
		}
		if got := f.String(); got != "12345" {
			t.Errorf("file = %q, want the record flushed at exactly flushSize", got)
		}
	})
}

func TestBufferedWriterDiagnosticReemitsAtExactInterval(t *testing.T) {
	f := &flakyFile{failErr: errors.New("EIO")}
	w, diag := newTestSink(f, 1, 1<<20)
	defer w.Close()
	now := time.Unix(1000, 0)
	w.diagNow = func() time.Time { return now }

	_, _ = w.Write([]byte("x\n"))
	if got := strings.Count(diag.String(), "write failed"); got != 1 {
		t.Fatalf("first diagnostics = %d, want 1", got)
	}
	now = now.Add(w.diagInterval - time.Nanosecond)
	_, _ = w.Write([]byte("x\n"))
	if got := strings.Count(diag.String(), "write failed"); got != 1 {
		t.Fatalf("diagnostics just inside the interval = %d, want 1", got)
	}
	now = time.Unix(1000, 0).Add(w.diagInterval)
	_, _ = w.Write([]byte("x\n"))
	if got := strings.Count(diag.String(), "write failed"); got != 2 {
		t.Fatalf("diagnostics at the interval = %d, want 2", got)
	}
}

func TestBufferedWriterCloseOmitsUnflushedCountWhenNothingIsPending(t *testing.T) {
	f := &flakyFile{}
	w, _ := newTestSink(f, 1<<20, 1<<20)
	if _, err := w.Write([]byte("lost\n")); err != nil {
		t.Fatal(err)
	}
	// The sink takes the whole record and still reports an error, so the
	// flush fails with nothing left pending.
	f.set(func() { f.partial = 5 })
	err := w.Close()
	if err == nil || !strings.Contains(err.Error(), "injected partial write") {
		t.Fatalf("Close error = %v, want the sink error", err)
	}
	if strings.Contains(err.Error(), "unflushed") {
		t.Errorf("Close error %q reports unflushed bytes with an empty buffer", err)
	}
}
