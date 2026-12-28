package cmd

import (
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/schematest"
)

// The JSON Schemas for the match, verify, credential new and version output.
// Regenerate with:
//
//	cd app && go test ./internal/cmd/ -run TestCLIJSONSchemasAreCurrent -update-schema
//
// cli_output_schema_test.go validates the real commands against them.

var (
	matchSchemaDecisions    = []string{string(filter.ActionAllow), string(filter.ActionDeny)}
	matchSchemaActions      = []string{string(filter.ActionAllow), string(filter.ActionDeny), "hold"}
	matchSchemaReasonCodes  = []string{filter.ReasonCodeMatchedHoldRule}
	matchSchemaRolloutModes = []string{"enforce", "warn", "audit"}
	matchSchemaStrategies   = []string{
		matchSelectionNone, matchSelectionExplicit, matchSelectionSourceIP, matchSelectionDefaultProfile,
	}
	matchSchemaBodyDecisions = []string{matchBodyAllow, matchBodyDeny, matchBodyNoCheck, matchBodySkipped}

	verifySchemaChecks = []string{
		verifyCheckNameConfig, verifyCheckNameUpstream, verifyCheckNameListener,
		verifyCheckNameTLS, verifyCheckNameImageTrust,
	}
	verifySchemaStatuses = []string{verifyStatusOK, verifyStatusFail, verifyStatusSkip}
)

var matchFieldDocs = map[string]string{
	"matchResult.Config":         "Config file path.",
	"matchResult.ConfigNotFound": "No file was found at that path, so the built-in defaults were used.",
	"matchResult.Method":         "HTTP method, uppercased.",
	"matchResult.Path":           "Path as given, without its query.",
	"matchResult.Query":          "Query string as given.",
	"matchResult.RequestBody":    "The --body argument, trimmed. It repeats what you passed, secrets included.",
	"matchResult.NormalizedPath": "Path the rules matched.",
	"matchResult.Decision":       "What the policy decides.",
	"matchResult.Reason":         "Free text. Don't match on the wording.",
	"matchResult.ReasonCode":     "Set when a hold rule decided the request.",
	"matchResult.CompatMode":     "Tecnativa compatibility rules are in effect. Absent when false.",
	"matchResult.MatchedRule":    "The rule that decided. Absent when none matched.",
	"matchResult.SkippedRules":   "Rules passed over because of their query_keys.",
	"matchResult.Selection":      "Which rule set ran.",
	"matchResult.RolloutMode":    "Mode of the selected profile. Absent for the root rules.",
	"matchResult.PassThrough":    "The denial would still reach Docker. Absent when false.",
	"matchResult.Body":           "Set with --body-file.",
	"matchResult.Ownership":      "Ownership settings of the rule set, read from config.",
	"matchResult.Response":       "Response policy of the rule set, read from config.",
	"matchResult.NotInspected":   "What this offline run didn't look at. Text for a person.",
	"matchResult.OverLimit":      "Present when --body-file holds a create the normal limits refuse and the matched rule's over_limit block passes.",

	"matchOverLimit.Held":    "The proxy would hold the create for an operator. Always true when present.",
	"matchOverLimit.Refused": "Why the normal limits refuse it. Free text, don't match on the wording.",

	"matchOverLimit.Exceeded": "Every over_limit key the request is past, not only the one the refusal names.",

	"matchSelection.Strategy": "How the rule set was chosen.",
	"matchSelection.Profile":  "Absent when the root rules ran.",
	"matchSelection.SourceIP": "The --source-ip address.",

	"matchedRuleInfo.Index":           "Rule number, counting from 1.",
	"matchedRuleInfo.Method":          "The rule's match.method.",
	"matchedRuleInfo.Path":            "The rule's match.path.",
	"matchedRuleInfo.Query":           "The rule's match.query.",
	"matchedRuleInfo.QueryMatched":    "Absent when false.",
	"matchedRuleInfo.QueryParseError": "The query didn't parse and a deny rule matched fail-closed. Absent when false.",
	"matchedRuleInfo.QueryKeys":       "The rule's match.query_keys. An empty list is [], an unset one is absent.",
	"matchedRuleInfo.Body":            "The rule's match.body.",
	"matchedRuleInfo.BodyMatched":     "Absent when false.",
	"matchedRuleInfo.BodyUnreadable":  "The body couldn't be read and the rule matched fail-closed. Absent when false.",
	"matchedRuleInfo.Action":          "The rule's action.",
	"matchedRuleInfo.Reason":          "The rule's reason.",

	"skippedRuleInfo.Index":             "Rule number, counting from 1.",
	"skippedRuleInfo.UnlistedQueryKeys": "Parameter names the rule doesn't allow.",
	"skippedRuleInfo.QueryParseError":   "The query didn't parse. Absent when false.",

	"matchBody.Source":       "The --body-file path, or stdin.",
	"matchBody.Decision":     "not_inspected when no inspector ran, skipped when the rules already denied.",
	"matchBody.Reason":       "Free text, on deny.",
	"matchBody.ReasonCode":   "Stable code, on deny. New codes get added.",
	"matchBody.Status":       "HTTP status the proxy would send, on deny.",
	"matchBody.Hard":         "The denial holds in warn and audit modes too. Absent when false.",
	"matchBody.Note":         "Text for a person.",
	"matchBody.NotEvaluated": "Checks that need a live daemon or registry. Text for a person.",

	"matchOwnership.Source":    "root, or profile followed by its name.",
	"matchOwnership.Owner":     "Absent when ownership is off.",
	"matchOwnership.AllOwners": "Absent when false.",

	"matchResponsePolicy.Redaction":  "Effective redaction switches.",
	"matchResponsePolicy.Root":       "Root visibility lists, when set.",
	"matchResponsePolicy.Profile":    "Profile visibility lists, when set.",
	"matchResponsePolicy.Visibility": "Text for a person.",
}

var versionFieldDocs = map[string]string{
	"versionInfo.Version": "Sockguard version.",
	"versionInfo.Commit":  "Commit the build was made from.",
	"versionInfo.Built":   "Build date.",
	"versionInfo.Go":      "Go toolchain version.",
}

var verifyFieldDocs = map[string]string{
	"verifyReport.Config":         "Config file path.",
	"verifyReport.ConfigNotFound": "No file was found at that path, so the built-in defaults were checked.",
	"verifyReport.Version":        "Sockguard version.",
	"verifyReport.Status":         "fail when any check failed.",
	"verifyReport.Checks":         "Every check, in the order it ran.",

	"verifyCheck.Name":   "Which check.",
	"verifyCheck.Status": "A skipped check doesn't apply and doesn't fail the run.",
	"verifyCheck.Detail": "Text for a person. Don't match on the wording.",
}

var credentialFieldDocs = map[string]string{
	"credentialJSON.Credential": "SECRET. The credential itself, shown only this once. Don't log or store this output where others can read it. Absent with --out.",
	"credentialJSON.File":       "File the credential was written to, with --out.",
	"credentialJSON.ID":         "Public credential id.",
	"credentialJSON.SHA256":     "Digest to put in the config entry.",
	"credentialJSON.Expires":    "Expiry in UTC, or null with --no-expiry.",
}

func publishedSchemaPath(name string) string {
	return filepath.Join("..", "..", "..", "website", "public", "schema", name)
}

func TestCLIJSONSchemasAreCurrent(t *testing.T) {
	object := func(typ reflect.Type, docs map[string]string, enums map[string][]string) map[string]any {
		t.Helper()
		out, err := schematest.Object(typ, docs, enums)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	match := object(reflect.TypeFor[matchResult](), matchFieldDocs, map[string][]string{
		"matchResult.Decision":    matchSchemaDecisions,
		"matchResult.ReasonCode":  matchSchemaReasonCodes,
		"matchResult.RolloutMode": matchSchemaRolloutModes,
		"matchSelection.Strategy": matchSchemaStrategies,
		"matchedRuleInfo.Action":  matchSchemaActions,
		"matchBody.Decision":      matchSchemaBodyDecisions,
	})

	verify := object(reflect.TypeFor[verifyReport](), verifyFieldDocs, map[string][]string{
		"verifyReport.Status": {verifyStatusOK, verifyStatusFail},
		"verifyCheck.Name":    verifySchemaChecks,
		"verifyCheck.Status":  verifySchemaStatuses,
	})

	credential := object(reflect.TypeFor[credentialJSON](), credentialFieldDocs, nil)
	expires := credential["properties"].(map[string]any)["expires"].(map[string]any)
	expires["type"] = []any{"string", "null"}
	expires["format"] = "date-time"
	credential["anyOf"] = []any{
		map[string]any{"required": []any{"credential"}},
		map[string]any{"required": []any{"file"}},
	}

	version := object(reflect.TypeFor[versionInfo](), versionFieldDocs, nil)

	for _, s := range []struct {
		name, title, description string
		root                     map[string]any
	}{
		{"match.schema.json", "Sockguard match result", "The output of sockguard match -o json.", match},
		{"verify.schema.json", "Sockguard verify report", "The output of sockguard verify --json.", verify},
		{"credential.schema.json", "Sockguard new credential", "The output of sockguard credential new --format json. It can hold a secret.", credential},
		{"version.schema.json", "Sockguard version", "The output of sockguard version -o json.", version},
	} {
		s.root["$schema"] = schematest.Draft
		s.root["$id"] = "https://getsockguard.com/schema/" + s.name
		s.root["title"] = s.title
		s.root["description"] = s.description + " Ignore fields you don't know. Generated from app/internal/cmd; do not edit by hand."
		got, err := schematest.Encode(s.root)
		if err != nil {
			t.Fatal(err)
		}
		if err := schematest.Sync(publishedSchemaPath(s.name), got); err != nil {
			t.Error(err)
		}
	}
}

func TestCLISchemaEnumsCoverEveryConstant(t *testing.T) {
	prefixed := func(prefix string) func(string, string) bool {
		return func(name, _ string) bool { return strings.HasPrefix(name, prefix) }
	}
	typed := func(want string) func(string, string) bool {
		return func(_, typeName string) bool { return typeName == want }
	}
	constants := func(dir string, match func(string, string) bool) []string {
		t.Helper()
		values, err := schematest.Constants(dir, match)
		if err != nil {
			t.Fatal(err)
		}
		if len(values) == 0 {
			t.Fatalf("no constants found in %s", dir)
		}
		return values
	}
	for _, tc := range []struct {
		name       string
		enum, want []string
	}{
		{"decision", matchSchemaDecisions, constants("../filter", typed("Action"))},
		{"rule action", matchSchemaActions, slices.Concat(constants("../filter", typed("Action")), constants("../config", prefixed("RuleAction")))},
		{"rollout mode", matchSchemaRolloutModes, constants("../config", typed("RolloutMode"))},
		{"selection strategy", matchSchemaStrategies, constants(".", prefixed("matchSelection"))},
		{"body decision", matchSchemaBodyDecisions, constants(".", prefixed("matchBody"))},
		{"check name", verifySchemaChecks, constants(".", prefixed("verifyCheckName"))},
		{"check status", verifySchemaStatuses, constants(".", prefixed("verifyStatus"))},
	} {
		got, want := slices.Sorted(slices.Values(tc.enum)), slices.Sorted(slices.Values(tc.want))
		if !slices.Equal(got, want) {
			t.Errorf("%s enum = %q, constants = %q", tc.name, got, want)
		}
	}
}
