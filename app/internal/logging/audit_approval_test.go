package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"
)

func TestRecordApprovalWritesAnApprovalEvent(t *testing.T) {
	var buf bytes.Buffer
	l := NewAuditLogger(&buf)
	uid, gid, pid := uint32(1000), uint32(100), int32(4242)
	ok := l.RecordApproval(ApprovalAudit{
		Step: ApprovalStepApproved, ApprovalID: "abc123", RequestFingerprint: "ff", RenderSHA256: "ee",
		PolicyVersion: 3, Profile: "ci", Listener: "default", Method: "POST", Path: "/containers/create",
		Rule: 2, Principal: "uid:1000", OriginRequestID: "req-1", RequestID: "admin-9", Flags: []string{"privileged"}, OverLimit: true,
		Approver: &ApprovalApprover{Kind: "unix_peer", UID: &uid, GID: &gid, PID: &pid, RemoteAddr: "@"},
		Note:     "ok", Remember: true,
	})
	if !ok {
		t.Fatal("RecordApproval refused a record on an empty queue")
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	var got map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &got); err != nil {
		t.Fatalf("decode %q: %v", buf.String(), err)
	}
	if got["event_type"] != "approval" || got["approval_id"] != "abc123" || got["request_id"] != "admin-9" ||
		got["selected_profile"] != "ci" || got["listener_name"] != "default" || got["normalized_path"] != "/containers/create" ||
		got["actor_peer_uid"] != float64(1000) || got["actor_peer_pid"] != float64(4242) {
		t.Fatalf("event = %v", got)
	}
	ap, _ := got["approval"].(map[string]any)
	if ap["step"] != "approved" || ap["render_sha256"] != "ee" || ap["request_fingerprint"] != "ff" ||
		ap["policy_version"] != float64(3) || ap["origin_request_id"] != "req-1" || ap["note"] != "ok" || ap["remember"] != true || ap["over_limit"] != true {
		t.Fatalf("approval = %v", ap)
	}
	if actor, _ := ap["approver"].(map[string]any); actor["kind"] != "unix_peer" {
		t.Fatalf("approver = %v", ap["approver"])
	}
}

func TestRecordApprovalReportsRefusal(t *testing.T) {
	var nilLogger *AuditLogger
	if nilLogger.RecordApproval(ApprovalAudit{Step: "requested"}) {
		t.Fatal("a nil logger accepted a record")
	}

	// A full queue refuses, and a closed logger refuses.
	full := &AuditLogger{events: make(chan auditEvent, 1), done: make(chan struct{}), now: func() string { return "t" }}
	if !full.RecordApproval(ApprovalAudit{Step: "requested"}) {
		t.Fatal("first record refused")
	}
	if full.RecordApproval(ApprovalAudit{Step: "requested"}) {
		t.Fatal("a record was accepted into a full queue")
	}
	if full.DroppedEvents() != 1 {
		t.Fatalf("dropped = %d, want 1", full.DroppedEvents())
	}

	closed := NewAuditLogger(&bytes.Buffer{})
	_ = closed.Close()
	if closed.RecordApproval(ApprovalAudit{Step: "requested"}) {
		t.Fatal("a closed logger accepted a record")
	}
}

// writeProbe reports each write it takes, so a test can tell whether an acked
// record returned before or after the sink had it.
type writeProbe struct {
	wrote chan struct{}
	err   error
	gate  chan struct{}
}

func (w *writeProbe) Write(p []byte) (int, error) {
	if w.gate != nil {
		<-w.gate
	}
	if w.err != nil {
		return 0, w.err
	}
	close(w.wrote)
	return len(p), nil
}

func TestRecordApprovalAckedReturnsAfterTheSinkTookTheRecord(t *testing.T) {
	w := &writeProbe{wrote: make(chan struct{})}
	l := NewAuditLogger(w)
	t.Cleanup(func() { _ = l.Close() })
	if err := l.RecordApprovalAcked(context.Background(), ApprovalAudit{Step: ApprovalStepApproved, ApprovalID: "a"}); err != nil {
		t.Fatalf("RecordApprovalAcked = %v", err)
	}
	select {
	case <-w.wrote:
	default:
		t.Fatal("returned before the sink had the record")
	}
}

type auditWaitContext struct {
	context.Context
	beforeDone func()
}

func (c auditWaitContext) Done() <-chan struct{} {
	c.beforeDone()
	return c.Context.Done()
}

func TestRecordApprovalAckedRefusesAnAcknowledgmentAfterCancellation(t *testing.T) {
	for range 32 {
		logger := NewAuditLogger(&bytes.Buffer{})
		ctx, cancel := context.WithCancel(context.Background())
		wait := auditWaitContext{
			Context: ctx,
			beforeDone: func() {
				cancel()
				// The logger drains its queue before Close returns. Both the
				// acknowledgment and cancellation are ready at selection.
				if err := logger.Close(); err != nil {
					t.Fatalf("close audit logger: %v", err)
				}
			},
		}
		err := logger.RecordApprovalAcked(wait, ApprovalAudit{Step: ApprovalStepApproveAttempted})
		if !errors.Is(err, ErrApprovalAuditNotWritten) || !errors.Is(err, context.Canceled) {
			t.Fatalf("acknowledgment observed after cancellation: got %v, want an audit cancellation", err)
		}
	}
}

func TestRecordApprovalAckedFailsWhenTheSinkFailsOrTheWaitEnds(t *testing.T) {
	failing := NewAuditLogger(&writeProbe{err: io.ErrClosedPipe})
	t.Cleanup(func() { _ = failing.Close() })
	err := failing.RecordApprovalAcked(context.Background(), ApprovalAudit{Step: ApprovalStepApproved})
	if !errors.Is(err, ErrApprovalAuditNotWritten) || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("failing sink err = %v", err)
	}

	gate := make(chan struct{})
	stuck := NewAuditLogger(&writeProbe{wrote: make(chan struct{}), gate: gate})
	t.Cleanup(func() {
		close(gate)
		_ = stuck.Close()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := stuck.RecordApprovalAcked(ctx, ApprovalAudit{Step: ApprovalStepApproved}); !errors.Is(err, ErrApprovalAuditNotWritten) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("stuck sink err = %v", err)
	}

	closed := NewAuditLogger(&bytes.Buffer{})
	_ = closed.Close()
	if err := closed.RecordApprovalAcked(context.Background(), ApprovalAudit{}); !errors.Is(err, ErrApprovalAuditNotWritten) {
		t.Fatalf("closed logger err = %v", err)
	}
	var nilLogger *AuditLogger
	if err := nilLogger.RecordApprovalAcked(context.Background(), ApprovalAudit{}); !errors.Is(err, ErrApprovalAuditNotWritten) {
		t.Fatalf("nil logger err = %v", err)
	}
}

func TestRecordApprovalWritesTheCancellationReason(t *testing.T) {
	var buf bytes.Buffer
	l := NewAuditLogger(&buf)
	l.RecordApproval(ApprovalAudit{Step: ApprovalStepCanceled, ApprovalID: "a", Reason: ApprovalReasonStaleDigest})
	_ = l.Close()
	var got map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &got); err != nil {
		t.Fatal(err)
	}
	ap, _ := got["approval"].(map[string]any)
	if ap["step"] != "canceled" || ap["reason"] != "stale_digest" {
		t.Fatalf("approval = %v", ap)
	}
}
