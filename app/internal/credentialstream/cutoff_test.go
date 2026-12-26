package credentialstream

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// A reload that moves the expiry between a check's read of the state and its
// read of the clock must not leave the old expiry standing.
func TestCauseReadsAnExpiryExtendedDuringTheCheck(t *testing.T) {
	t.Parallel()
	stream, clock, store := newTestStream()
	clock.jump(time.Hour)
	calls := 0
	stream.Now = func() time.Time {
		if calls++; calls == 1 {
			store.Apply(map[Credential]Lifetime{testCredential: expiresAt(2 * time.Hour)})
		}
		return time.Unix(0, clock.now.Load())
	}
	if cause := stream.Cause(); cause != "" {
		t.Fatalf("Cause() = %q, want the extended credential to be good", cause)
	}
}

func TestRenewalDoesNotReviveAnExpiredStream(t *testing.T) {
	t.Parallel()
	stream, clock, store := newTestStream()
	// A watcher that wakes only when the test says, as one that hasn't noticed
	// a clock change yet.
	waiting := make(chan struct{}, 1)
	wake := make(chan time.Time)
	stream.NewTimer = func(time.Duration) (<-chan time.Time, func()) {
		select {
		case waiting <- struct{}{}:
		default:
		}
		return wake, func() {}
	}
	ended := make(chan Cause, 1)
	stop := stream.Watch(func(cause Cause) { ended <- cause })
	defer stop()
	<-waiting
	clock.jump(time.Hour)

	renewed := store.State(testCredential, expiresAt(3*time.Hour))
	store.Apply(map[Credential]Lifetime{testCredential: expiresAt(3 * time.Hour)})

	select {
	case wake <- time.Time{}:
	case cause := <-ended:
		ended <- cause
	}
	select {
	case cause := <-ended:
		if cause != CauseExpired {
			t.Fatalf("cause = %q, want %q", cause, CauseExpired)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the renewal kept the expired stream open")
	}

	fresh := &Stream{State: renewed, Now: stream.Now}
	stopFresh := fresh.Watch(func(cause Cause) { t.Errorf("the renewed stream ended: %s", cause) })
	defer stopFresh()
	if cause := fresh.Cause(); cause != "" {
		t.Fatalf("Cause() on the renewed credential = %q", cause)
	}
	// The next reload reaches the new State.
	store.Apply(map[Credential]Lifetime{testCredential: expiresAt(3 * time.Hour)})
	if store.State(testCredential, expiresAt(3*time.Hour)) != renewed || store.Len() != 1 {
		t.Fatalf("the renewed State was not kept, Len() = %d", store.Len())
	}
}

func TestRejectedReloadsOfAnExpiredCredentialDoNotAccumulate(t *testing.T) {
	t.Parallel()
	stream, clock, store := newTestStream()
	clock.jump(time.Hour)
	for range 100 {
		store.State(testCredential, expiresAt(time.Hour))
		store.State(testCredential, expiresAt(3*time.Hour))
	}
	if store.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", store.Len())
	}
	if cause := stream.Cause(); cause != CauseExpired {
		t.Fatalf("Cause() on the old State = %q, want %q", cause, CauseExpired)
	}
}

// Every way a forwarded request can be cut off before its response head is
// logged and counted once, and keeps a would_deny verdict on its audit event.
func TestCutoffBeforeTheHeadIsReportedOnce(t *testing.T) {
	t.Parallel()
	handlers := map[string]func(http.ResponseWriter, *http.Request){
		"handler writes nothing": func(http.ResponseWriter, *http.Request) {},
		"handler writes a head": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data")
		},
		"handler aborts after the rejection": func(w http.ResponseWriter, _ *http.Request) {
			if _, err := io.WriteString(w, "data"); err != nil {
				panic(http.ErrAbortHandler)
			}
		},
	}
	verdicts := []struct {
		name                             string
		wouldDeny                        bool
		decision, reasonCode, reasonText string
	}{
		{name: "allowed", decision: logging.DecisionDeny, reasonCode: ReasonCodeRemoved, reasonText: RejectedMessage},
		{name: "would_deny", wouldDeny: true, decision: logging.DecisionWouldDeny, reasonCode: "rule_denied", reasonText: "no rule"},
	}
	for name, handler := range handlers {
		for _, verdict := range verdicts {
			t.Run(name+" "+verdict.name, func(t *testing.T) {
				t.Parallel()
				stream, _, store := newTestStream()
				var lines, audit bytes.Buffer
				stream.Logger = slog.New(slog.NewTextHandler(&lines, nil))
				ended := 0
				stream.OnStreamEnd = func(string, string, Cause) { ended++ }

				auditLogger := logging.NewAuditLogger(&audit)
				chain := logging.AuditLogMiddleware(auditLogger, logging.AuditOptions{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if verdict.wouldDeny {
						logging.SetWouldDenyWithCode(w, r, "rule_denied", "no rule", apipath.NormalizePath)
					}
					stream.Serve(w, r, func(w http.ResponseWriter, r *http.Request) {
						store.Apply(nil)
						handler(w, r)
					})
				}))
				rec := httptest.NewRecorder()
				chain.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/events", nil))
				if err := auditLogger.Close(); err != nil {
					t.Fatal(err)
				}

				if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), RejectedMessage) {
					t.Fatalf("status = %d body = %q, want the credential 401", rec.Code, rec.Body)
				}
				if got := strings.Count(lines.String(), "stream ended"); got != 1 || ended != 1 {
					t.Fatalf("log lines = %d, ended = %d, want 1 each: %s", got, ended, lines.String())
				}
				var event struct {
					Decision   string `json:"decision"`
					ReasonCode string `json:"reason_code"`
					Reason     string `json:"reason"`
					Status     int    `json:"status"`
				}
				if err := json.Unmarshal(audit.Bytes(), &event); err != nil {
					t.Fatalf("audit event %q: %v", audit.String(), err)
				}
				if event.Decision != verdict.decision || event.ReasonCode != verdict.reasonCode || event.Reason != verdict.reasonText || event.Status != http.StatusUnauthorized {
					t.Fatalf("audit event = %+v, want %s %s %q 401", event, verdict.decision, verdict.reasonCode, verdict.reasonText)
				}
			})
		}
	}
}
