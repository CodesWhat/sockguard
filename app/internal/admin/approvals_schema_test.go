package admin

import (
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/schematest"
)

// The JSON Schema for the approval endpoints is generated from the response
// types and committed under website/public/schema/. Regenerate with:
//
//	cd app && go test ./internal/admin/ -run JSONSchemaIsCurrent -update-schema
//
// internal/cmd validates responses from the real admin chain against it.

var (
	approvalSchemaStates = []string{
		string(approvals.StatePending), string(approvals.StateApproved), string(approvals.StateDenied),
		string(approvals.StateConsumed), string(approvals.StateExpired), string(approvals.StateCancelled),
	}
	approvalSchemaRiskFlags = []string{
		approvals.FlagPrivileged, approvals.FlagCapAdd, approvals.FlagBindMount, approvals.FlagVolumeMount,
		approvals.FlagMount, approvals.FlagDevices, approvals.FlagDeviceRequests, approvals.FlagHostNetwork,
		approvals.FlagHostPID, approvals.FlagHostIPC, approvals.FlagHostUTS, approvals.FlagHostUserns,
		approvals.FlagHostCgroupns, approvals.FlagContainerJoin, approvals.FlagSecurityOpt, approvals.FlagUser,
		approvals.FlagPublishedPorts, approvals.FlagRuntime, approvals.FlagVolumesFrom,
		approvals.FlagMemoryUnlimited, approvals.FlagPidsUnlimited, approvals.FlagTTY, approvals.FlagStdin,
		approvals.FlagClearsPaths, approvals.FlagOverLimit,
	}
)

var approvalFieldDocs = map[string]string{
	"approvalSummary.ID":        "32 lowercase hex characters.",
	"approvalSummary.State":     "Where the ask is in its life. A list holds pending, approved and denied asks. consumed, expired and canceled only come back from the detail of one that finished recently.",
	"approvalSummary.Profile":   "Client profile the request was held under, or _anonymous when it had none.",
	"approvalSummary.Listener":  "Configured listener name.",
	"approvalSummary.Principal": "Client principal.",
	"approvalSummary.Method":    "HTTP method.",
	"approvalSummary.Path":      "Normalized request path. It comes from the client, so treat it as untrusted text.",
	"approvalSummary.Rule":      "Number of the rule that asked, counting from 1.",
	"approvalSummary.OverLimit": "True when the normal limits refuse the request and the rule's over_limit block passes it. Absent otherwise.",
	"approvalSummary.Flags":     "Risk flags found in the request.",
	"approvalSummary.Created":   "When the ask was created.",
	"approvalSummary.Expires":   "When the entry runs out: the ask while pending, the grant once approved, the memory of a denial.",
	"approvalSummary.Decided":   "When an operator decided. Absent until then.",
	"approvalSummary.Approver":  "Who decided, as identified from the admin connection.",
	"approvalSummary.Note":      "The operator's note.",

	"approvalDetail.Render":       "The full rendering of the held request. It comes from the client, so treat it as untrusted text.",
	"approvalDetail.RenderSHA256": "SHA-256 of render in hex. Send it back as seen to approve.",

	"decidedResponse.Suggestion": "Present only when an approval asked to be remembered.",

	"suggestionView.Snippet": "YAML for one allow rule. Sockguard writes no config.",
	"suggestionView.Reason":  "Why there is no snippet.",
}

const approvalsSchemaName = "approvals-api.schema.json"

func publishedSchemaPath(name string) string {
	return filepath.Join("..", "..", "..", "website", "public", "schema", name)
}

// syncSchema writes the header every published schema carries and compares the
// result with the committed file.
func syncSchema(t *testing.T, name, title, description string, root map[string]any) {
	t.Helper()
	root["$schema"] = schematest.Draft
	root["$id"] = "https://getsockguard.com/schema/" + name
	root["title"] = title
	root["description"] = description + " Ignore fields you don't know. Generated from app/internal/admin; do not edit by hand."
	got, err := schematest.Encode(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := schematest.Sync(publishedSchemaPath(name), got); err != nil {
		t.Fatal(err)
	}
}

func schemaObject(t *testing.T, typ reflect.Type, docs map[string]string, enums map[string][]string) map[string]any {
	t.Helper()
	object, err := schematest.Object(typ, docs, enums)
	if err != nil {
		t.Fatal(err)
	}
	return object
}

// extendObject returns base with extra's own properties added. Object skips an
// embedded struct, so the types that embed approvalSummary are joined here.
func extendObject(base, extra map[string]any) map[string]any {
	props := maps.Clone(base["properties"].(map[string]any))
	maps.Copy(props, extra["properties"].(map[string]any))
	return map[string]any{
		"type":       "object",
		"properties": props,
		"required":   slices.Concat(base["required"].([]any), extra["required"].([]any)),
	}
}

func schemaRef(name string) map[string]any {
	return map[string]any{"$ref": "#/$defs/" + name}
}

func TestApprovalsAPIJSONSchemaIsCurrent(t *testing.T) {
	enums := map[string][]string{"approvalSummary.State": approvalSchemaStates}
	approval := schemaObject(t, reflect.TypeFor[approvalSummary](), approvalFieldDocs, enums)
	flags := approval["properties"].(map[string]any)["risk_flags"].(map[string]any)
	flags["items"].(map[string]any)["enum"] = schematest.Values(approvalSchemaRiskFlags)
	approval["description"] = "One ask, with no request body values. An item of a list."

	detail := extendObject(approval, schemaObject(t, reflect.TypeFor[approvalDetail](), approvalFieldDocs, nil))
	detail["description"] = "GET /admin/approvals/{id}, and sockguard approvals show --json."

	suggestion := schemaObject(t, reflect.TypeFor[suggestionView](), approvalFieldDocs, nil)
	suggestion["description"] = "A rule suggestion: a snippet, or the reason there is none."
	suggestion["anyOf"] = []any{
		map[string]any{"required": []any{"snippet"}},
		map[string]any{"required": []any{"reason"}},
	}

	decided := schemaObject(t, reflect.TypeFor[decidedResponse](), approvalFieldDocs, nil)
	decided["properties"].(map[string]any)["suggestion"] = map[string]any{
		"$ref": "#/$defs/suggestion", "description": approvalFieldDocs["decidedResponse.Suggestion"],
	}
	decision := extendObject(approval, decided)
	decision["description"] = "The 200 body of POST /admin/approvals/{id}."

	list := map[string]any{
		"type":        "object",
		"description": "GET /admin/approvals, and sockguard approvals list --json.",
		"properties":  map[string]any{"approvals": map[string]any{"type": "array", "items": schemaRef("approval"), "description": "Oldest first."}},
		"required":    []any{"approvals"},
	}

	syncSchema(t, approvalsSchemaName, "Sockguard approvals API responses",
		"Success bodies of the approval endpoints on the admin listener. Point at the $defs entry for the endpoint you call: list, detail or decision. The root accepts a list or an entry, which detail and decision are. Refusals use refusal.schema.json.",
		map[string]any{
			"$defs": map[string]any{"approval": approval, "list": list, "detail": detail, "decision": decision, "suggestion": suggestion},
			"anyOf": []any{schemaRef("list"), schemaRef("approval")},
		})
}

func TestApprovalsSchemaEnumsCoverEveryConstant(t *testing.T) {
	for _, tc := range []struct {
		name  string
		enum  []string
		match func(name, typeName string) bool
	}{
		{"state", approvalSchemaStates, func(_, typeName string) bool { return typeName == "State" }},
		{"risk flag", approvalSchemaRiskFlags, func(name, _ string) bool { return strings.HasPrefix(name, "Flag") }},
	} {
		want, err := schematest.Constants("../approvals", tc.match)
		if err != nil {
			t.Fatal(err)
		}
		got := slices.Sorted(slices.Values(tc.enum))
		if len(want) == 0 || !slices.Equal(got, want) {
			t.Errorf("%s enum = %q, constants = %q", tc.name, got, want)
		}
	}
}
