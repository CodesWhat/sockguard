package logging

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestRecordApprovalWritesAnApprovalEvent(t *testing.T) {
	var buf bytes.Buffer
	l := NewAuditLogger(&buf)
	uid, gid, pid := uint32(1000), uint32(100), int32(4242)
	ok := l.RecordApproval(ApprovalAudit{
		Step: ApprovalStepApproved, ApprovalID: "abc123", RequestFingerprint: "ff", RenderSHA256: "ee",
		PolicyVersion: 3, Profile: "ci", Listener: "default", Method: "POST", Path: "/containers/create",
		Rule: 2, Principal: "uid:1000", OriginRequestID: "req-1", RequestID: "admin-9", Flags: []string{"privileged"},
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
		ap["policy_version"] != float64(3) || ap["origin_request_id"] != "req-1" || ap["note"] != "ok" || ap["remember"] != true {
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
