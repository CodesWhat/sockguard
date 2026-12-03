package filter

// ReasonCodeMatchedDenyRule, ReasonCodeMatchedHoldRule and
// ReasonCodeNoMatchingAllowRule are the reason_code values the rule layer
// writes to the access log. They are exported for tooling that reads the log
// (sockguard policy suggest), which must tell a rule-layer miss, one an allow
// rule can fix, from every other guard's deny.
const (
	ReasonCodeMatchedDenyRule     = reasonCodeMatchedDenyRule
	ReasonCodeMatchedHoldRule     = reasonCodeMatchedHoldRule
	ReasonCodeNoMatchingAllowRule = reasonCodeNoMatchingAllowRule
)

// The reason_code values of the operator-approval hold flow. They are exported
// for the admin API and for tooling that reads the log.
const (
	ReasonCodeApprovalPending     = reasonCodeApprovalPending
	ReasonCodeApprovalDenied      = reasonCodeApprovalDenied
	ReasonCodeApprovalExpired     = reasonCodeApprovalExpired
	ReasonCodeApprovalCancelled   = reasonCodeApprovalCancelled
	ReasonCodeApprovalQueueFull   = reasonCodeApprovalQueueFull
	ReasonCodeApprovalRateLimited = reasonCodeApprovalRateLimited
	ReasonCodeApprovalNotHoldable = reasonCodeApprovalNotHoldable
	ReasonCodeApprovalStale       = reasonCodeApprovalStale
	ReasonCodeApprovedByOperator  = reasonCodeApprovedByOperator
)
