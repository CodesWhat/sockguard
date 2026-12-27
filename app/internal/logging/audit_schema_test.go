package logging

import (
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/schematest"
)

// The JSON Schema for audit events is generated from auditEvent and committed
// under website/public/schema/. Regenerate with:
//
//	cd app && go test ./internal/logging/ -run TestAuditEventJSONSchemaIsCurrent -update-schema
//
// internal/cmd validates lines from the real middleware against it.

var (
	auditDecisions     = []string{"", "allow", DecisionDeny, DecisionWouldDeny}
	auditRolloutModes  = []string{"enforce", "warn", "audit"}
	auditMutationModes = []string{"enforce", "warn", "audit"}
	auditEventTypes    = []string{"http_request", ApprovalAuditType}

	auditMutationOutcomes = []string{"applied", "noop", "would_apply", "would_noop", "failed"}
	auditResourceKinds    = []string{"container", "service"}
	auditApprovalSteps    = []string{
		ApprovalStepRequested, ApprovalStepViewed, ApprovalStepApproveAttempted, ApprovalStepApproveFailed,
		ApprovalStepApproved, ApprovalStepDenied, ApprovalStepExpired, ApprovalStepCanceled,
		ApprovalStepConsumed, ApprovalStepRuleSuggested,
	}
	auditRiskFlags = []string{
		"privileged", "cap_add", "bind_mount", "volume_mount", "mount", "devices", "device_requests",
		"host_network", "host_pid", "host_ipc", "host_uts", "host_userns", "host_cgroupns",
		"container_namespace_join", "security_opt", "user", "published_ports", "runtime", "volumes_from",
		"memory_unlimited", "pids_unlimited", "tty", "stdin", "clears_default_paths", "over_limit",
	}
)

// auditFieldDocs is written for people reading the published schema. The
// struct comments explain the implementation, so they aren't used.
var auditFieldDocs = map[string]string{
	"auditEvent.EventType":             "http_request for a request, approval for one step in the life of a held request.",
	"auditEvent.Timestamp":             "When the event was built, RFC 3339 in UTC with up to nanoseconds.",
	"auditEvent.RequestID":             "The request id sockguard assigned. On an approval event, the id of the admin request that caused the step, or of the held request when there was none.",
	"auditEvent.ClientRequestID":       "The X-Request-Id the client sent, or empty.",
	"auditEvent.TraceID":               "W3C trace id. Empty on approval events.",
	"auditEvent.TraceParentID":         "Span id of the incoming traceparent, or empty.",
	"auditEvent.TraceSpanID":           "Span id of sockguard's span. Empty on approval events.",
	"auditEvent.TraceSampled":          "Whether the incoming trace was sampled.",
	"auditEvent.Method":                "HTTP method.",
	"auditEvent.RawPath":               "URL-decoded request path, before policy normalization. Empty on approval events.",
	"auditEvent.NormalizedPath":        "Path the policy matched.",
	"auditEvent.Decision":              "Empty on approval events and on requests answered before rule evaluation that weren't refused.",
	"auditEvent.ReasonCode":            "Stable code for the decision, or empty. New codes get added.",
	"auditEvent.Reason":                "Free text. Don't match on the wording.",
	"auditEvent.ApprovalID":            "The operator approval this event belongs to.",
	"auditEvent.MatchedRule":           "Index of the rule that matched, counting from 0, or -1 when no rule matched. It is also 0 when the request was answered before rule evaluation, so read it with reason_code.",
	"auditEvent.SelectedProfile":       "Client profile, or empty.",
	"auditEvent.RolloutMode":           "Rollout mode of the profile, when one was set on the request.",
	"auditEvent.Status":                "HTTP status sent to the client. 0 on approval events, and on an interrupted response that had sent nothing.",
	"auditEvent.ActorRemoteAddr":       "Remote address of the caller. On an approval event, of the operator, or empty.",
	"auditEvent.ActorSourceIP":         "IP of actor_remote_addr, or empty when it has none.",
	"auditEvent.ActorCredentialID":     "Public id of the header credential that authenticated the request.",
	"auditEvent.ActorClientCertSHA256": "SHA-256 of the verified client certificate, recorded when a header credential selected the profile on a mutual TLS connection.",
	"auditEvent.ActorPeerUID":          "Unix peer user id.",
	"auditEvent.ActorPeerGID":          "Unix peer group id.",
	"auditEvent.ActorPeerPID":          "Unix peer process id, when the kernel reports one.",
	"auditEvent.TransportListener":     "unix or tcp. Empty on approval events.",
	"auditEvent.TransportScheme":       "http or https. Empty on approval events.",
	"auditEvent.TransportProtocol":     "HTTP protocol version. Empty on approval events.",
	"auditEvent.OwnershipContext":      "Owner isolation applied to the request. All zero values on approval events.",
	"auditEvent.ResourcePolicy":        "Outcome of the resource limit guard, when it evaluated the request.",
	"auditEvent.ListenerName":          "Configured listener name.",
	"auditEvent.Mutation":              "Admission mutation rules evaluated against the request.",
	"auditEvent.ResponseInterrupted":   "The response was aborted. The daemon may already have acted on the request.",
	"auditEvent.Approval":              "Set on approval events only.",

	"auditOwnershipContext.Scope": "owner when owner scoping applies, all when the profile lifted it, empty when ownership is off.",

	"auditResourcePolicyContext.Operation":    "create, update, manual_rollback or automatic_rollback.",
	"auditResourcePolicyContext.StateSource":  "Where the validated values came from: request, effective_state, previous_spec or current_spec.",
	"auditResourcePolicyContext.Requirements": "Comma-separated requirement classes that were active.",
	"auditResourcePolicyContext.Result":       "allow, deny, would_deny, invalid, lookup_failed or state_changed.",
	"auditResourcePolicyContext.Violation":    "The requirement class that failed.",
	"auditResourcePolicyContext.StateLookup":  "The guard asked the daemon for the current state.",

	"auditMutationRecord.ActualChanged": "An enforce rule rewrote the forwarded body.",
	"auditMutationRuleOutcome.ID":       "Configured rule id.",
	"auditMutationRuleOutcome.Type":     "Kind of mutation, such as inject_labels or set_container_fields.",

	"auditApprovalRecord.RequestFingerprint": "Keyed digest of the held request. The key lasts as long as the process.",
	"auditApprovalRecord.RenderSHA256":       "SHA-256 of the rendering the operator is shown.",
	"auditApprovalRecord.PolicyVersion":      "Policy version the request was held under.",
	"auditApprovalRecord.Principal":          "Client principal of the held request.",
	"auditApprovalRecord.OriginRequestID":    "Request id of the held request.",
	"auditApprovalRecord.Rule":               "Number of the rule that asked, counting from 1. matched_rule is the same rule counting from 0.",
	"auditApprovalRecord.OverLimit":          "True when the request was held under the rule's over_limit block. Absent otherwise.",
	"auditApprovalRecord.Flags":              "Risk flags found in the request.",
	"auditApprovalRecord.Reason":             "Why an attempt failed or an approval was canceled, such as stale_digest, decision_not_committed or audit_unavailable.",
	"auditApprovalRecord.SuggestedPath":      "Path of the suggested rule, on rule_suggested.",
	"auditApprovalActor.Kind":                "unix_peer or mtls.",
}

func TestAuditEventJSONSchemaIsCurrent(t *testing.T) {
	root, err := schematest.Object(reflect.TypeFor[auditEvent](), auditFieldDocs, map[string][]string{
		"auditEvent.EventType":             auditEventTypes,
		"auditEvent.Decision":              auditDecisions,
		"auditEvent.RolloutMode":           auditRolloutModes,
		"auditMutationRuleOutcome.Mode":    auditMutationModes,
		"auditMutationRuleOutcome.Outcome": auditMutationOutcomes,
		"auditResourcePolicyContext.Kind":  auditResourceKinds,
		"auditApprovalRecord.Step":         auditApprovalSteps,
	})
	if err != nil {
		t.Fatal(err)
	}
	approval := root["properties"].(map[string]any)["approval"].(map[string]any)
	flags := approval["properties"].(map[string]any)["risk_flags"].(map[string]any)
	flags["items"].(map[string]any)["enum"] = schematest.Values(auditRiskFlags)

	eventType := func(value string) map[string]any {
		return map[string]any{"event_type": map[string]any{"const": value}}
	}
	root["anyOf"] = []any{
		map[string]any{"properties": eventType("http_request")},
		map[string]any{"properties": eventType(ApprovalAuditType), "required": []any{"approval", "approval_id"}},
	}
	root["$schema"] = schematest.Draft
	root["$id"] = "https://getsockguard.com/schema/audit-event.schema.json"
	root["title"] = "Sockguard audit event"
	root["description"] = "One line of the audit log. Every event carries the same required keys, so on an approval event many of them are empty or zero: branch on event_type first. Ignore fields you don't know. Generated from app/internal/logging; do not edit by hand."
	got, err := schematest.Encode(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := schematest.Sync(filepath.Join("..", "..", "..", "website", "public", "schema", "audit-event.schema.json"), got); err != nil {
		t.Fatal(err)
	}
}

func TestAuditSchemaEnumsCoverEveryConstant(t *testing.T) {
	prefixed := func(prefix string) func(string, string) bool {
		return func(name, _ string) bool { return strings.HasPrefix(name, prefix) }
	}
	typed := func(want string) func(string, string) bool {
		return func(_, typeName string) bool { return typeName == want }
	}
	for _, tc := range []struct {
		name, dir string
		enum      []string
		match     func(string, string) bool
	}{
		// "" is the unstamped decision, which reads as allow.
		{"decision", ".", []string{DecisionDeny, DecisionWouldDeny}, prefixed("Decision")},
		{"rule action", "../filter", []string{"allow", "deny"}, typed("Action")},
		{"rollout mode", "../config", auditRolloutModes, typed("RolloutMode")},
		{"mutation outcome", "../filter", auditMutationOutcomes, prefixed("mutationOutcome")},
		{"resource kind", "../filter", auditResourceKinds, prefixed("resourcePolicyKind")},
		{"approval step", ".", auditApprovalSteps, prefixed("ApprovalStep")},
		{"risk flag", "../approvals", auditRiskFlags, prefixed("Flag")},
	} {
		want, err := schematest.Constants(tc.dir, tc.match)
		if err != nil {
			t.Fatal(err)
		}
		got := slices.Sorted(slices.Values(tc.enum))
		if len(want) == 0 || !slices.Equal(got, want) {
			t.Errorf("%s enum = %q, constants = %q", tc.name, got, want)
		}
	}
}
