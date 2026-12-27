package admin

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/schematest"
)

// The JSON Schema for the validate, policy version and policy diff responses.
// Regenerate as for the approvals schema. internal/cmd validates responses from
// the real admin chain against it.

var (
	policySchemaSources     = []string{PolicySourceStartup, PolicySourceReload}
	policySchemaKinds       = []string{config.PolicyChangeAdded, config.PolicyChangeRemoved, config.PolicyChangeModified}
	policySchemaValidations = []string{PolicyDiffValidationStructural}
)

var adminFieldDocs = map[string]string{
	"ValidateResponse.OK":           "Whether the candidate parsed, validated and compiled.",
	"ValidateResponse.Errors":       "The validator's own messages, on failure. Don't match on the wording.",
	"ValidateResponse.Rules":        "Compiled top-level rules. Absent when 0.",
	"ValidateResponse.Profiles":     "Client profiles. Absent when 0.",
	"ValidateResponse.CompatActive": "Tecnativa compatibility variables added rules. Absent when false.",

	"PolicySnapshot.Version":      "Policy generation, counting from 1.",
	"PolicySnapshot.LoadedAt":     "When this generation became active.",
	"PolicySnapshot.Rules":        "Compiled top-level rules in the active policy.",
	"PolicySnapshot.Profiles":     "Client profiles.",
	"PolicySnapshot.CompatActive": "Tecnativa compatibility rules are in effect.",
	"PolicySnapshot.Source":       "How this generation was loaded.",
	"PolicySnapshot.ConfigSHA256": "SHA-256 of the effective config's JSON encoding, without header and log option values.",
	"PolicySnapshot.BundleSource": "Filename of the policy bundle. Absent without policy_bundle.",
	"PolicySnapshot.BundleSigner": "keyed:<spki-fingerprint> or keyless:<issuer>:<san>. Absent without policy_bundle.",
	"PolicySnapshot.BundleDigest": "SHA-256 of the verified YAML bytes. Absent without policy_bundle.",

	"PolicyDiffResponse.OK":              "Whether the candidate could be compared.",
	"PolicyDiffResponse.BaseVersion":     "Generation the candidate was compared with. Absent on failure.",
	"PolicyDiffResponse.Changed":         "The candidate differs from the active policy. False on failure.",
	"PolicyDiffResponse.Changes":         "Changed config paths, sorted. Values are never included. Empty on failure.",
	"PolicyDiffResponse.UnknownKeys":     "Ignored configuration keys. Absent when 0.",
	"PolicyDiffResponse.Validation":      "How far the candidate was checked. Absent on failure.",
	"PolicyDiffResponse.RestartRequired": "A changed setting can't be reloaded. False on failure.",
	"PolicyDiffResponse.Error":           "Why the candidate could not be compared. Don't match on the wording.",

	"PolicyChange.Path": "Dotted config path, with list positions as indices.",
	"PolicyChange.Kind": "What happened at that path.",
}

const adminSchemaName = "admin-api.schema.json"

func TestAdminAPIJSONSchemaIsCurrent(t *testing.T) {
	enums := map[string][]string{
		"PolicySnapshot.Source":         policySchemaSources,
		"PolicyDiffResponse.Validation": policySchemaValidations,
		"PolicyChange.Kind":             policySchemaKinds,
	}
	validate := schemaObject(t, reflect.TypeFor[ValidateResponse](), adminFieldDocs, enums)
	validate["description"] = "POST admin.path, the validate endpoint: 200 when ok, 422 when not."
	version := schemaObject(t, reflect.TypeFor[PolicySnapshot](), adminFieldDocs, enums)
	version["description"] = "GET admin.policy_version_path: 200."
	diff := schemaObject(t, reflect.TypeFor[PolicyDiffResponse](), adminFieldDocs, enums)
	diff["description"] = "POST admin.policy_diff_path: 200 when ok, 422 when not."

	syncSchema(t, adminSchemaName, "Sockguard admin API responses",
		"Result bodies of the validate, policy version and policy diff endpoints. Point at the $defs entry for the endpoint you call: validate, policy_version or policy_diff. Refusals such as 405 or 413 use refusal.schema.json.",
		map[string]any{
			"$defs": map[string]any{"validate": validate, "policy_version": version, "policy_diff": diff},
			"anyOf": []any{schemaRef("validate"), schemaRef("policy_version"), schemaRef("policy_diff")},
		})
}

func TestAdminSchemaEnumsCoverEveryConstant(t *testing.T) {
	for _, tc := range []struct {
		name, dir, prefix string
		enum              []string
	}{
		{"source", ".", "PolicySource", policySchemaSources},
		{"validation", ".", "PolicyDiffValidation", policySchemaValidations},
		{"change kind", "../config", "PolicyChange", policySchemaKinds},
	} {
		want, err := schematest.Constants(tc.dir, func(name, _ string) bool { return strings.HasPrefix(name, tc.prefix) })
		if err != nil {
			t.Fatal(err)
		}
		got := slices.Sorted(slices.Values(tc.enum))
		if len(want) == 0 || !slices.Equal(got, want) {
			t.Errorf("%s enum = %q, constants = %q", tc.name, got, want)
		}
	}
}
