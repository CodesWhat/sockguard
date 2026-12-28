package compliance

import (
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/schematest"
)

// The JSON Schema for sockguard report -o json is generated from Report and
// committed under website/public/schema/. Regenerate with:
//
//	cd app && go test ./internal/compliance/ -run TestReportJSONSchemaIsCurrent -update-schema
//
// internal/cmd validates output from the real command against it.

var (
	reportSchemaCategories = []string{string(CategoryEnforced), string(CategoryInfluenced), string(CategoryOutsideScope)}
	reportSchemaStatuses   = []string{
		string(StatusConfigured), string(StatusNotConfigured), string(StatusPartial),
		string(StatusAlwaysOn), string(StatusNeedsEvidence), string(StatusOutsideScope),
	}
)

var reportFieldDocs = map[string]string{
	"Report.Benchmark":        "Benchmark release the control table mirrors.",
	"Report.SockguardVersion": "Sockguard build that made the report.",
	"Report.ConfigSHA256":     "SHA-256 of the config file bytes.",
	"Report.ConfigNotFound":   "No file was found at the config path, so the report describes the built-in defaults.",
	"Report.Disclaimer":       "What the report does and doesn't prove.",
	"Report.Summary":          "Controls counted per status.",
	"Report.Notes":            "Notes on the whole report.",
	"Report.Controls":         "One result per control.",

	"ControlResult.ID":       "Benchmark control number, or a group such as 1.x.",
	"ControlResult.Category": "How Sockguard relates to the control.",
	"ControlResult.Status":   "Configuration verdict.",
	"ControlResult.Evidence": "Configuration facts behind the verdict.",

	"Evidence.Path":          "Dotted config path, with profiles addressed by index.",
	"Evidence.Expected":      "Text for a person. Don't match on the wording.",
	"Evidence.Observed":      "What the config has, as text for a person. Don't match on the wording.",
	"Evidence.Met":           "Absent when the line has no verdict.",
	"Evidence.Informational": "The line doesn't count toward the status. Absent when false.",
}

func TestReportJSONSchemaIsCurrent(t *testing.T) {
	const name = "report.schema.json"
	root, err := schematest.Object(reflect.TypeFor[Report](), reportFieldDocs, map[string][]string{
		"ControlResult.Category": reportSchemaCategories,
		"ControlResult.Status":   reportSchemaStatuses,
	})
	if err != nil {
		t.Fatal(err)
	}
	root["$schema"] = schematest.Draft
	root["$id"] = "https://getsockguard.com/schema/" + name
	root["title"] = "Sockguard compliance report"
	root["description"] = "The output of sockguard report -o json. Ignore fields you don't know. Generated from app/internal/compliance; do not edit by hand."
	got, err := schematest.Encode(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := schematest.Sync(filepath.Join("..", "..", "..", "website", "public", "schema", name), got); err != nil {
		t.Fatal(err)
	}
}

func TestReportSchemaEnumsCoverEveryConstant(t *testing.T) {
	for _, tc := range []struct {
		typeName string
		enum     []string
	}{
		{"Category", reportSchemaCategories},
		{"Status", reportSchemaStatuses},
	} {
		want, err := schematest.Constants(".", func(_, typeName string) bool { return typeName == tc.typeName })
		if err != nil {
			t.Fatal(err)
		}
		got := slices.Sorted(slices.Values(tc.enum))
		if len(want) == 0 || !slices.Equal(got, want) {
			t.Errorf("%s enum = %q, constants = %q", tc.typeName, got, want)
		}
	}
}
