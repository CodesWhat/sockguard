package filter

import (
	"reflect"
	"strings"
	"testing"
)

// Every json name on the inspector's request struct is a known root field,
// and the placeholder names an untagged or skipped field would produce never
// become known ones. The pinned SpecGenerator snapshot alone must already
// carry each name, which keeps the struct walk in
// libpodContainerCreateKnownRootFields a backstop rather than a source.
// libpod_container_create_unknown_fields.go `name != "" && name != "-"`.
func TestLibpodKnownRootFieldsAreExactlyTheStructJSONNames(t *testing.T) {
	known := libpodContainerCreateKnownRootFields()
	snapshot := foldedNames(libpodSpecGeneratorRootFields...)
	for field := range reflect.TypeFor[libpodContainerCreateRequest]().Fields() {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			t.Errorf("field %s has json tag %q; the known-field walk skips it", field.Name, field.Tag.Get("json"))
			continue
		}
		if _, ok := known[canonicalFoldKey(name)]; !ok {
			t.Errorf("json name %q of field %s is not a known libpod root field", name, field.Name)
		}
		if _, ok := snapshot[canonicalFoldKey(name)]; !ok {
			t.Errorf("json name %q of field %s is missing from libpodSpecGeneratorRootFields", name, field.Name)
		}
	}
	for _, placeholder := range []string{"", "-"} {
		if _, ok := known[canonicalFoldKey(placeholder)]; ok {
			t.Errorf("%q is a known libpod root field; it is not a field name", placeholder)
		}
	}
}

// The known-field list is built once at init with a capacity that is the sum of
// its five source lists, so no append regrows it. Any sign flip in that sum
// leaves the capacity off from the final length.
// libpod_container_update.go:300-303 ARITHMETIC_BASE (make capacity sum).
func TestBuildLibpodContainerUpdateKnownFieldsIsSizedExactly(t *testing.T) {
	fields := buildLibpodContainerUpdateKnownFields()
	want := len(libpodContainerUpdateUngoverned) +
		len(libpodContainerUpdateBlindWriteFields) +
		len(libpodContainerUpdateDeviceFields) +
		len(libpodContainerUpdateLifecycleFields) +
		len(libpodContainerUpdateResourceControlFields)
	if len(fields) != want || cap(fields) != want {
		t.Fatalf("len=%d cap=%d, want both %d", len(fields), cap(fields), want)
	}
	// A short capacity can still land on the right size once append rounds
	// its growth up, but it cannot do that without a second allocation.
	if allocs := testing.AllocsPerRun(10, func() { _ = buildLibpodContainerUpdateKnownFields() }); allocs != 1 {
		t.Fatalf("allocs per build = %v, want 1", allocs)
	}
}

// ---------------------------------------------------------------------------
// Equivalent mutants (unkillable) from the 2026-12-10 g-l pass, each checked
// by hand-applying it to dev/v3.5 and running ./internal/filter. The rest of
// this file's survivors are recorded in mutation_pass3_test.go.
//
// libpod_container_create.go:593 CONDITIONALS_BOUNDARY (len(ResourceLimits.Devices) > 0):
//   Same site mutation_pass3_test.go lists at :564 before the file shifted. An
//   empty device list builds an empty rules slice, and the gate that denies is
//   guarded by len(rules) > 0.
//
// libpod_container_create_unknown_fields.go:97 CONDITIONALS_NEGATION (name != ""):
// libpod_container_create_unknown_fields.go:97 CONDITIONALS_NEGATION (name != "-"):
//   The snapshot in libpodSpecGeneratorRootFields already carries every json
//   name on libpodContainerCreateRequest, and no field has an empty or "-"
//   tag, so the walk adds nothing the snapshot lacks either way. The test
//   above fails if a struct field ever outgrows the snapshot or gains such a
//   tag, which is when these mutants would start to matter.
// ---------------------------------------------------------------------------
