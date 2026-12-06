package filter

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestCheckDuplicateCaseVariantKeysCrossesTheFanoutLimit pins the decoded-value
// walk to the same verdict as the raw scanner on both sides of
// caseVariantFoldFanoutLimit. The decoded walk used to compare every pair of
// siblings, which is quadratic in a client-controlled width.
func TestCheckDuplicateCaseVariantKeysCrossesTheFanoutLimit(t *testing.T) {
	tests := []struct {
		name       string
		count      int
		duplicate  bool
		wantReject bool
	}{
		{name: "one under the limit, all distinct", count: caseVariantFoldFanoutLimit - 1},
		{name: "at the limit, all distinct", count: caseVariantFoldFanoutLimit},
		{name: "far over the limit, all distinct", count: 4 * caseVariantFoldFanoutLimit},
		{name: "pairwise sibling case variant", count: caseVariantFoldFanoutLimit - 1, duplicate: true, wantReject: true},
		{name: "first hashed sibling case variant", count: caseVariantFoldFanoutLimit, duplicate: true, wantReject: true},
		{name: "much later hashed sibling case variant", count: 10 * caseVariantFoldFanoutLimit, duplicate: true, wantReject: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var decoded any
			if err := json.Unmarshal(wideCaseVariantBody(tt.count, tt.duplicate), &decoded); err != nil {
				t.Fatalf("fixture does not decode: %v", err)
			}
			err := checkDuplicateCaseVariantKeys(decoded, false)
			if !tt.wantReject {
				if err != nil {
					t.Fatalf("checkDuplicateCaseVariantKeys() error = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatal("checkDuplicateCaseVariantKeys() = nil, want a duplicate-key error")
			}
			if !strings.Contains(err.Error(), "duplicate case-variant JSON keys") ||
				!strings.Contains(err.Error(), `"k0000000"`) || !strings.Contains(err.Error(), `"K0000000"`) {
				t.Fatalf("error = %q, want the k0000000/K0000000 pair", err.Error())
			}
		})
	}
}

// TestCheckDuplicateCaseVariantKeysFoldsKelvinInWideObjects keeps the hashed
// path on the same equivalence strings.EqualFold tests.
func TestCheckDuplicateCaseVariantKeysFoldsKelvinInWideObjects(t *testing.T) {
	obj := make(map[string]any, caseVariantFoldFanoutLimit+2)
	for i := range caseVariantFoldFanoutLimit {
		obj[strings.Repeat("a", i+1)] = true
	}
	obj["k"] = true
	obj["K"] = true // Kelvin sign folds to k
	if err := checkDuplicateCaseVariantKeys(obj, false); err == nil {
		t.Fatal("checkDuplicateCaseVariantKeys() = nil for k and the Kelvin sign, want an error")
	}
}

// TestCheckDuplicateCaseVariantKeysWideDataMapStaysExempt confirms a wide
// case-sensitive data map keeps its exemption.
func TestCheckDuplicateCaseVariantKeysWideDataMapStaysExempt(t *testing.T) {
	labels := make(map[string]any, 2*caseVariantFoldFanoutLimit)
	for i := range caseVariantFoldFanoutLimit {
		labels[strings.Repeat("a", i+1)] = "x"
		labels[strings.Repeat("A", i+1)] = "y"
	}
	if err := checkDuplicateCaseVariantKeys(map[string]any{"Labels": labels}, false); err != nil {
		t.Fatalf("checkDuplicateCaseVariantKeys() error = %v, want nil for a wide Labels map", err)
	}
}

func BenchmarkCheckDuplicateCaseVariantKeysWideObject(b *testing.B) {
	var decoded any
	if err := json.Unmarshal(wideCaseVariantBody(80_000, false), &decoded); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for range b.N {
		if err := checkDuplicateCaseVariantKeys(decoded, false); err != nil {
			b.Fatal(err)
		}
	}
}
