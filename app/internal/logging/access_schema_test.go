package logging

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/schematest"
)

// The access log has no Go type, so its JSON Schema is generated from the slog
// calls in the files that build the line. A new attribute fails the test until
// it has a description here, and then until the schema is regenerated:
//
//	cd app && go test ./internal/logging/ -run TestAccessLogJSONSchemaIsCurrent -update-schema
//
// internal/cmd validates lines from the real middleware against it.

var accessLogSources = []string{"access.go", "resource_policy.go"}

var accessLogSlogTypes = map[string]string{
	"String": "string", "Int": "integer", "Int64": "integer", "Uint64": "integer",
	"Float64": "number", "Bool": "boolean",
}

var accessLogDocs = map[string]string{
	"method":                       "HTTP method.",
	"path":                         "URL-decoded request path, before policy normalization.",
	"request_id":                   "The request id sockguard assigned.",
	"client_request_id":            "The X-Request-Id the client sent.",
	"listener_name":                "Configured listener name.",
	"peer_uid":                     "Unix peer user id.",
	"peer_gid":                     "Unix peer group id.",
	"peer_pid":                     "Unix peer process id, when the kernel reports one.",
	"normalized_path":              "Path the policy matched. Empty when the request was answered before rule evaluation.",
	"decision":                     "Empty on requests answered before rule evaluation that weren't refused.",
	"rule":                         "Index of the rule that matched, counting from 0, or -1 when no rule matched. It is also 0 when the request was answered before rule evaluation, so read it with reason_code.",
	"profile":                      "Client profile.",
	"client_credential_id":         "Public id of the header credential that authenticated the request.",
	"rollout_mode":                 "Present when the profile is in warn or audit mode.",
	"reason_code":                  "Stable code for the decision. New codes get added.",
	"reason":                       "Free text. Don't match on the wording.",
	"approval_id":                  "The operator approval a held request was asked under.",
	"trace_id":                     "W3C trace id.",
	"trace_parent_id":              "Span id of the incoming traceparent.",
	"trace_span_id":                "Span id of sockguard's span.",
	"trace_sampled":                "Whether the incoming trace was sampled.",
	"resource_policy_evaluated":    "The resource limit guard evaluated the request.",
	"resource_policy_kind":         "container or service.",
	"resource_policy_operation":    "create, update, manual_rollback or automatic_rollback.",
	"resource_policy_source":       "Where the validated values came from: request, effective_state, previous_spec or current_spec.",
	"resource_policy_requirements": "Comma-separated requirement classes that were active.",
	"resource_policy_result":       "allow, deny, would_deny, invalid, lookup_failed or state_changed.",
	"resource_policy_state_lookup": "The guard asked the daemon for the current state.",
	"resource_policy_violation":    "The requirement class that failed.",
	"status":                       "HTTP status sent to the client.",
	"latency_ms":                   "Time to handle the request, in milliseconds.",
	"bytes":                        "Response body bytes written.",
	"client":                       "Remote address, or unix when there is none.",
	"response_interrupted":         "The response was aborted. The daemon may already have acted on the request.",
	"mutation_rule_ids":            "Comma-separated ids of the mutation rules evaluated.",
	"mutation_changed":             "An enforce rule rewrote the forwarded body.",
}

// accessLogRequired are the keys every line carries.
var accessLogRequired = []string{
	"time", "level", "msg", "method", "path", "normalized_path", "decision", "rule",
	"status", "latency_ms", "bytes", "client",
}

// accessLogFields reads the attribute names and types, and the message names,
// from the sources.
func accessLogFields(t *testing.T) (fields map[string]string, messages []string) {
	t.Helper()
	fields = map[string]string{}
	for _, name := range accessLogSources {
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			literal := func(i int) string {
				lit, ok := call.Args[i].(*ast.BasicLit)
				if !ok {
					t.Fatalf("%s: slog.%s has a name that isn't a literal", name, sel.Sel.Name)
				}
				value, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				return value
			}
			if sel.Sel.Name == "LogAttrs" {
				messages = append(messages, literal(2))
				return true
			}
			if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "slog" {
				return true
			}
			kind, ok := accessLogSlogTypes[sel.Sel.Name]
			if !ok {
				t.Fatalf("%s: slog.%s has no schema type", name, sel.Sel.Name)
			}
			fields[literal(0)] = kind
			return true
		})
	}
	slices.Sort(messages)
	return fields, slices.Compact(messages)
}

func TestAccessLogJSONSchemaIsCurrent(t *testing.T) {
	fields, messages := accessLogFields(t)
	if got, want := slices.Sorted(maps.Keys(fields)), slices.Sorted(maps.Keys(accessLogDocs)); !slices.Equal(got, want) {
		t.Fatalf("attributes logged = %q, attributes described = %q", got, want)
	}

	props := map[string]any{
		"time":  map[string]any{"type": "string", "format": "date-time"},
		"level": map[string]any{"type": "string", "enum": schematest.Values([]string{"INFO", "WARN"})},
		"msg":   map[string]any{"type": "string", "enum": schematest.Values(messages)},
	}
	for name, kind := range fields {
		props[name] = map[string]any{"type": kind, "description": accessLogDocs[name]}
	}
	props["decision"].(map[string]any)["enum"] = schematest.Values(auditDecisions)
	props["rollout_mode"].(map[string]any)["enum"] = schematest.Values([]string{"warn", "audit"})
	props["resource_policy_kind"].(map[string]any)["enum"] = schematest.Values(auditResourceKinds)

	got, err := schematest.Encode(map[string]any{
		"$schema":     schematest.Draft,
		"$id":         "https://getsockguard.com/schema/access-log.schema.json",
		"title":       "Sockguard access log line",
		"description": "A JSON access log line, with msg request, request_denied or request_would_deny. The application log shares the stream and its other lines aren't covered, so select by msg first. The text log format isn't covered. Ignore fields you don't know. Generated from app/internal/logging; do not edit by hand.",
		"type":        "object",
		"properties":  props,
		"required":    schematest.Values(accessLogRequired),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := schematest.Sync(filepath.Join("..", "..", "..", "website", "public", "schema", "access-log.schema.json"), got); err != nil {
		t.Fatal(err)
	}
}
