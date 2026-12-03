package logging

import "net"

// ApprovalAuditType is the event_type of an approval lifecycle audit record.
const ApprovalAuditType = "approval"

// Approval audit steps. Each one is a single record.
const (
	ApprovalStepRequested = "requested"
	ApprovalStepViewed    = "viewed"
	ApprovalStepApproved  = "approved"
	ApprovalStepDenied    = "denied"
	ApprovalStepExpired   = "expired"
	ApprovalStepCanceled  = "canceled"
	ApprovalStepConsumed  = "consumed"
)

// ApprovalApprover is who decided or viewed an approval, taken from the
// transport of the admin connection and never from a request header or body.
type ApprovalApprover struct {
	// Kind is "unix_peer" or "mtls".
	Kind string
	// UID, GID and PID are the unix peer credentials. PID is nil when the
	// kernel did not report one.
	UID *uint32
	GID *uint32
	PID *int32
	// CertSubject and CertSHA256 name the verified client certificate.
	CertSubject string
	CertSHA256  string
	RemoteAddr  string
}

// ApprovalAudit is one approval lifecycle record. It carries the request
// envelope and the rendering digest, never a leaf value of the request.
type ApprovalAudit struct {
	Step               string
	ApprovalID         string
	RequestFingerprint string
	RenderSHA256       string
	PolicyVersion      int64
	Profile            string
	Listener           string
	Method             string
	Path               string
	// Rule is the 1-based number of the matched hold rule.
	Rule      int
	Principal string
	// OriginRequestID is the request id of the held request. RequestID is the
	// id of the admin request that caused the step, when there was one.
	OriginRequestID string
	RequestID       string
	Flags           []string
	// Approver, Note and Remember are set on viewed, approved and denied.
	Approver *ApprovalApprover
	Note     string
	Remember bool
}

type auditApprovalRecord struct {
	Step               string              `json:"step"`
	RequestFingerprint string              `json:"request_fingerprint"`
	RenderSHA256       string              `json:"render_sha256"`
	PolicyVersion      int64               `json:"policy_version,omitempty"`
	Principal          string              `json:"client_principal,omitempty"`
	OriginRequestID    string              `json:"origin_request_id,omitempty"`
	Rule               int                 `json:"rule,omitempty"`
	Flags              []string            `json:"risk_flags,omitempty"`
	Approver           *auditApprovalActor `json:"approver,omitempty"`
	Note               string              `json:"note,omitempty"`
	Remember           bool                `json:"remember,omitempty"`
}

type auditApprovalActor struct {
	Kind        string `json:"kind"`
	CertSubject string `json:"cert_subject,omitempty"`
	CertSHA256  string `json:"cert_sha256,omitempty"`
}

// RecordApproval writes one approval audit record and reports whether the
// writer accepted it. A false result means the record was not queued: the
// queue was full or the logger had closed. A nil logger accepts nothing.
func (l *AuditLogger) RecordApproval(rec ApprovalAudit) bool {
	if l == nil {
		return false
	}
	return l.enqueue(l.approvalEvent(rec))
}

func (l *AuditLogger) approvalEvent(rec ApprovalAudit) auditEvent {
	requestID := rec.RequestID
	if requestID == "" {
		requestID = rec.OriginRequestID
	}
	event := auditEvent{
		EventType:       ApprovalAuditType,
		Timestamp:       l.now(),
		RequestID:       requestID,
		Method:          rec.Method,
		NormalizedPath:  rec.Path,
		ApprovalID:      rec.ApprovalID,
		MatchedRule:     rec.Rule - 1, // 0-based, like http_request records
		SelectedProfile: rec.Profile,
		ListenerName:    rec.Listener,
		Approval: &auditApprovalRecord{
			Step:               rec.Step,
			RequestFingerprint: rec.RequestFingerprint,
			RenderSHA256:       rec.RenderSHA256,
			PolicyVersion:      rec.PolicyVersion,
			Principal:          rec.Principal,
			OriginRequestID:    rec.OriginRequestID,
			Rule:               rec.Rule,
			Flags:              append([]string(nil), rec.Flags...),
			Note:               rec.Note,
			Remember:           rec.Remember,
		},
	}
	if a := rec.Approver; a != nil {
		event.ActorRemoteAddr = a.RemoteAddr
		if host, _, err := net.SplitHostPort(a.RemoteAddr); err == nil {
			event.ActorSourceIP = host
		}
		event.ActorPeerUID, event.ActorPeerGID, event.ActorPeerPID = a.UID, a.GID, a.PID
		event.Approval.Approver = &auditApprovalActor{Kind: a.Kind, CertSubject: a.CertSubject, CertSHA256: a.CertSHA256}
	}
	return event
}
