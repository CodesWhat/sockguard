package filter

import (
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/ratelimit"
	"github.com/codeswhat/sockguard/v3/app/internal/schematest"
)

// The JSON Schema for refusal bodies is generated from the four response types
// and committed under website/public/schema/. Regenerate with:
//
//	cd app && go test ./internal/filter/ -run TestRefusalJSONSchemaIsCurrent -update-schema

var (
	throttleSchemaReasons = []string{
		string(ratelimit.ReasonRateLimit), string(ratelimit.ReasonConcurrency),
		string(ratelimit.ReasonPriorityFloor), string(ratelimit.ReasonStreamCap),
	}
	// reasonCodeApprovedByOperator is left out: it marks a forwarded request
	// and never reaches a refusal body.
	holdSchemaReasons = []string{
		reasonCodeApprovalPending, reasonCodeApprovalDenied, reasonCodeApprovalExpired,
		reasonCodeApprovalCancelled, reasonCodeApprovalQueueFull, reasonCodeApprovalRateLimited,
		reasonCodeApprovalNotHoldable, reasonCodeApprovalStale,
	}
	holdSchemaStates = []string{
		string(approvals.StatePending), string(approvals.StateApproved), string(approvals.StateDenied),
		string(approvals.StateConsumed), string(approvals.StateExpired), string(approvals.StateCancelled),
	}
)

// refusalShapes lists the response types in the order their field docs are
// joined, with the package each one's docs are read from.
var refusalShapes = []struct {
	typ reflect.Type
	dir string
}{
	{reflect.TypeFor[httpjson.ErrorResponse](), "../httpjson"},
	{reflect.TypeFor[DenialResponse](), "."},
	{reflect.TypeFor[ratelimit.ThrottleResponse](), "../ratelimit"},
	{reflect.TypeFor[holdResponse](), "."},
}

// generateRefusalSchema merges the four shapes into one object. They overlap
// too much for a union to tell them apart: every body that fits one also fits
// the plain error shape. One object gives a client a single type with every
// field optional but message. The anyOf keeps the one rule a flat object would
// lose, that reason comes from a closed set unless method is present.
func generateRefusalSchema(t *testing.T) []byte {
	t.Helper()
	props := map[string]any{}
	fieldDocs := map[string][]string{}
	var required []any
	for i, shape := range refusalShapes {
		docs, err := schematest.SourceDocs(shape.dir)
		if err != nil {
			t.Fatal(err)
		}
		object, err := schematest.Object(shape.typ, docs, map[string][]string{"holdApproval.State": holdSchemaStates})
		if err != nil {
			t.Fatal(err)
		}
		for name, raw := range object["properties"].(map[string]any) {
			prop := raw.(map[string]any)
			if doc, ok := prop["description"].(string); ok && !slices.Contains(fieldDocs[name], doc) {
				fieldDocs[name] = append(fieldDocs[name], doc)
			}
			if old, ok := props[name].(map[string]any); ok && old["type"] != prop["type"] {
				t.Fatalf("%s is %v in one shape and %v in %s", name, old["type"], prop["type"], shape.typ)
			}
			props[name] = prop
		}
		// Required in the merged object means required in every shape.
		own := object["required"].([]any)
		if i == 0 {
			required = own
		}
		required = slices.DeleteFunc(required, func(name any) bool { return !slices.Contains(own, name) })
	}
	for _, name := range slices.Sorted(maps.Keys(fieldDocs)) {
		props[name].(map[string]any)["description"] = strings.Join(fieldDocs[name], " ")
	}

	got, err := schematest.Encode(map[string]any{
		"$schema": schematest.Draft,
		"$id":     "https://getsockguard.com/schema/refusal.schema.json",
		"title":   "Sockguard refusal body",
		"description": "The JSON body of a request sockguard refuses or can't complete. Only message is always present, so branch on the HTTP status first, then reason_code or reason when they're there. " +
			"Ignore fields you don't know. Not covered: mediated BuildKit refusals, which are gRPC statuses; image pull progress lines, which are Docker's stream; " +
			"error bodies passed through from the daemon; and the admin validate and diff results. Generated from app/internal; do not edit by hand.",
		"type":       "object",
		"properties": props,
		"required":   required,
		"anyOf": []any{
			map[string]any{"required": []any{"method"}},
			map[string]any{"properties": map[string]any{"reason": map[string]any{
				"enum": schematest.Values(slices.Concat(throttleSchemaReasons, holdSchemaReasons)),
			}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestRefusalJSONSchemaIsCurrent(t *testing.T) {
	path := filepath.Join("..", "..", "..", "website", "public", "schema", "refusal.schema.json")
	if err := schematest.Sync(path, generateRefusalSchema(t)); err != nil {
		t.Fatal(err)
	}
}

func TestRefusalSchemaEnumsCoverEveryConstant(t *testing.T) {
	for _, tc := range []struct {
		name, dir string
		enum      []string
		match     func(name, typeName string) bool
	}{
		{"throttle reason", "../ratelimit", throttleSchemaReasons, func(_, typeName string) bool { return typeName == "ThrottleReason" }},
		{"hold reason", ".", holdSchemaReasons, func(name, _ string) bool {
			return strings.HasPrefix(name, "reasonCodeApproval") && name != "reasonCodeApprovedByOperator"
		}},
		{"approval state", "../approvals", holdSchemaStates, func(_, typeName string) bool { return typeName == "State" }},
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
