package approvals

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/schematest"
)

// The JSON Schema for the approval webhook body is generated from
// webhookPayload and committed under website/public/schema/. Regenerate with:
//
//	cd app && go test ./internal/approvals/ -run TestWebhookJSONSchemaIsCurrent -update-schema

var webhookSchemaRiskFlags = []string{
	FlagPrivileged, FlagCapAdd, FlagBindMount, FlagVolumeMount, FlagMount, FlagDevices, FlagDeviceRequests,
	FlagHostNetwork, FlagHostPID, FlagHostIPC, FlagHostUTS, FlagHostUserns, FlagHostCgroupns,
	FlagContainerJoin, FlagSecurityOpt, FlagUser, FlagPublishedPorts, FlagRuntime, FlagVolumesFrom,
	FlagMemoryUnlimited, FlagPidsUnlimited, FlagTTY, FlagStdin, FlagClearsPaths,
	FlagOverLimit,
}

var webhookFieldDocs = map[string]string{
	"webhookPayload.Event":      "What happened.",
	"webhookPayload.SentAt":     "When the post was built. It is inside the signed body, so a receiver can refuse a stale one.",
	"webhookPayload.Approval":   "The envelope of the ask. No request value is in it.",
	"webhookApproval.ID":        "Pass it to sockguard approvals show.",
	"webhookApproval.Profile":   "Client profile the request was held under.",
	"webhookApproval.Listener":  "Configured listener name.",
	"webhookApproval.Principal": "Client principal.",
	"webhookApproval.Method":    "HTTP method.",
	"webhookApproval.Path":      "Normalized request path, cut to 512 bytes. It comes from the client, so treat it as untrusted text.",
	"webhookApproval.Rule":      "Number of the hold rule, counting from 1.",
	"webhookApproval.RiskFlags": "Risk flags found in the request.",
	"webhookApproval.Created":   "When the ask was created.",
	"webhookApproval.Expires":   "When the ask expires if nobody decides it.",
}

const webhookSchemaName = "approval-webhook.schema.json"

func webhookSchemaPath() string {
	return filepath.Join("..", "..", "..", "website", "public", "schema", webhookSchemaName)
}

func TestWebhookJSONSchemaIsCurrent(t *testing.T) {
	root, err := schematest.Object(reflect.TypeFor[webhookPayload](), webhookFieldDocs, map[string][]string{
		"webhookPayload.Event": {WebhookEventRequested},
	})
	if err != nil {
		t.Fatal(err)
	}
	approval := root["properties"].(map[string]any)["approval"].(map[string]any)
	flags := approval["properties"].(map[string]any)["risk_flags"].(map[string]any)
	flags["items"].(map[string]any)["enum"] = schematest.Values(webhookSchemaRiskFlags)

	root["$schema"] = schematest.Draft
	root["$id"] = "https://getsockguard.com/schema/" + webhookSchemaName
	root["title"] = "Sockguard approval webhook body"
	root["description"] = "The signed JSON body Sockguard posts to approvals.webhook for each new ask. Verify the X-Sockguard-Signature header against the raw bytes before parsing. Ignore fields you don't know. Generated from app/internal/approvals; do not edit by hand."
	got, err := schematest.Encode(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := schematest.Sync(webhookSchemaPath(), got); err != nil {
		t.Fatal(err)
	}
}

func TestWebhookSchemaEnumsCoverEveryConstant(t *testing.T) {
	for _, tc := range []struct {
		name   string
		enum   []string
		prefix string
	}{
		{"event", []string{WebhookEventRequested}, "WebhookEvent"},
		{"risk flag", webhookSchemaRiskFlags, "Flag"},
	} {
		want, err := schematest.Constants(".", func(name, _ string) bool { return strings.HasPrefix(name, tc.prefix) })
		if err != nil {
			t.Fatal(err)
		}
		got := slices.Sorted(slices.Values(tc.enum))
		if len(want) == 0 || !slices.Equal(got, want) {
			t.Errorf("%s enum = %q, constants = %q", tc.name, got, want)
		}
	}
}

// A body posted to a real receiver fits the schema, with every optional field
// set and with none of them.
func TestWebhookPostFitsSchema(t *testing.T) {
	if *schematest.Update {
		t.Skip("the schema is being rewritten")
	}
	schema, err := schematest.Load(webhookSchemaPath())
	if err != nil {
		t.Fatal(err)
	}
	bodies := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies <- body
	}))
	defer srv.Close()

	secretFile := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secretFile, []byte(strings.Repeat("k", 64)), 0o600); err != nil {
		t.Fatal(err)
	}
	hook, err := NewWebhook(WebhookConfig{URL: srv.URL, SecretFile: secretFile})
	if err != nil {
		t.Fatal(err)
	}
	defer hook.Close()

	now := time.Now()
	full := Entry{ID: "0a1b", Profile: "ci", Created: now, Expires: now.Add(time.Minute), Info: Info{
		Listener: "main", Principal: "unix:uid=1000;gid=1000", Method: "POST", Path: "/containers/create",
		Rule: 2, Flags: []string{FlagPrivileged, FlagBindMount},
	}}
	var last []byte
	for _, entry := range []Entry{full, {ID: "0a1b", Created: now, Expires: now}} {
		hook.Notify(Event{Type: EventRequested, Entry: entry})
		select {
		case last = <-bodies:
		case <-time.After(5 * time.Second):
			t.Fatal("no webhook post")
		}
		if problems := schematest.Check(schema, last); len(problems) > 0 {
			t.Errorf("%s: %v", last, problems)
		}
	}

	for name, bad := range map[string]string{
		"missing approval": `{"event":"approval.requested","sent_at":"2026-01-01T00:00:00Z"}`,
		"unknown event":    strings.Replace(string(last), WebhookEventRequested, "approval.other", 1),
		"unknown field":    strings.Replace(string(last), `{`, `{"body":"x",`, 1),
		"unknown flag":     strings.Replace(string(last), `"risk_flags":[]`, `"risk_flags":["other"]`, 1),
	} {
		if len(schematest.Check(schema, []byte(bad))) == 0 {
			t.Errorf("%s: %s was accepted", name, bad)
		}
	}
}
