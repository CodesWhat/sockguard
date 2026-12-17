package responsefilter

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"testing"
)

// decodeFuzzJSON reads one JSON document with numbers kept as written, so a
// comparison is not fooled by float64 rounding.
func decodeFuzzJSON(t *testing.T, raw []byte) any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("output %q is not JSON: %v", raw, err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		t.Fatalf("output %q has trailing data: %v", raw, err)
	}
	return out
}

// expectScopedImage applies the documented projection to a decoded image
// object by hand: a non-null Containers count becomes -1 (summaries only) and
// every non-null manifest ImageData.Containers list becomes empty.
func expectScopedImage(item map[string]any, withCount bool) {
	if withCount && item["Containers"] != nil {
		item["Containers"] = json.Number("-1")
	}
	manifests, _ := item["Manifests"].([]any)
	for _, entry := range manifests {
		manifest, _ := entry.(map[string]any)
		data, _ := manifest["ImageData"].(map[string]any)
		if data != nil && data["Containers"] != nil {
			data["Containers"] = []any{}
		}
	}
}

// FuzzScopeImageProjection feeds arbitrary bodies to the image and volume
// scoping projections that hide daemon-wide container counts and IDs from a
// narrowly scoped caller. A body the projection cannot prove safe is an error
// with no output. An accepted body must still be exactly one JSON document,
// differ from the input only by the documented rewrites (Containers -> -1,
// manifest container lists -> []), and be a fixed point: scoping an already
// scoped body changes nothing.
func FuzzScopeImageProjection(f *testing.F) {
	f.Add([]byte(`{"Id":"sha256:aa","Containers":3,"Size":100}`), uint8(0))
	f.Add([]byte(`{"Id":"sha256:aa","Containers":null}`), uint8(0))
	f.Add([]byte(`{"Id":"sha256:aa","Manifests":[{"ImageData":{"Containers":["c1","c2"]}},{"ImageData":null},{}]}`), uint8(1))
	f.Add([]byte(`{"Id":"sha256:aa","Containers":2,"Manifests":[{"ImageData":{"Containers":["c1"],"Size":{"Content":1}}}]}`), uint8(0))
	f.Add([]byte(`{"Manifests":"x"}`), uint8(0))
	f.Add([]byte(`{"Manifests":[{"ImageData":[]}]}`), uint8(1))
	f.Add([]byte(`{"Manifests":[null]}`), uint8(1))
	f.Add([]byte(`[{"Id":"a","Containers":1},{"Id":"b","Containers":-1},{"Id":"c"}]`), uint8(2))
	f.Add([]byte(`[]`), uint8(2))
	f.Add([]byte(`null`), uint8(2))
	f.Add([]byte(`{}`), uint8(2))
	f.Add([]byte(`[1]`), uint8(2))
	f.Add([]byte(`{"Name":"vol","UsageData":{"RefCount":4,"Size":10}}`), uint8(3))
	f.Add([]byte(`{"Name":"vol","UsageData":{"RefCount":null,"Size":10}}`), uint8(3))
	f.Add([]byte(`{"Name":"vol","UsageData":[]}`), uint8(3))
	f.Add([]byte(`{"Name":"vol<>& "} trailing`), uint8(3))
	f.Add([]byte(``), uint8(0))

	f.Fuzz(func(t *testing.T, body []byte, mode uint8) {
		if len(body) > maxResponseFuzzBytes {
			t.Skip()
		}

		var out []byte
		var err error
		switch mode % 4 {
		case 0:
			out, err = ScopeImageInspect(body)
		case 1:
			out, err = scopeImageObject(body, true)
		case 2:
			out, err = ScopeImageList(body)
		default:
			out, err = ScopeVolumeSummary(body)
		}
		if err != nil {
			if out != nil {
				t.Fatalf("mode %d(%q) returned output %q alongside error %v", mode%4, body, out, err)
			}
			return
		}
		if len(bytes.TrimSpace(body)) == 0 && mode%4 != 3 {
			if !bytes.Equal(out, body) {
				t.Fatalf("mode %d: empty body %q came back as %q", mode%4, body, out)
			}
			return
		}

		got := decodeFuzzJSON(t, out)
		in := decodeFuzzJSON(t, body)
		switch mode % 4 {
		case 0:
			if item, ok := in.(map[string]any); ok {
				expectScopedImage(item, false)
			}
		case 1:
			if item, ok := in.(map[string]any); ok {
				expectScopedImage(item, true)
			}
		case 2:
			items, _ := in.([]any)
			for _, entry := range items {
				if item, ok := entry.(map[string]any); ok {
					expectScopedImage(item, true)
				}
			}
		default:
			if item, ok := in.(map[string]any); ok {
				if usage, ok := item["UsageData"].(map[string]any); ok && usage["RefCount"] != nil {
					usage["RefCount"] = json.Number("-1")
				}
			}
		}
		if !reflect.DeepEqual(got, in) {
			t.Fatalf("mode %d(%q) = %q, which differs from the documented projection %v", mode%4, body, out, in)
		}

		var again []byte
		switch mode % 4 {
		case 0:
			again, err = ScopeImageInspect(out)
		case 1:
			again, err = scopeImageObject(out, true)
		case 2:
			again, err = ScopeImageList(out)
		default:
			again, err = ScopeVolumeSummary(out)
		}
		if err != nil || !bytes.Equal(again, out) {
			t.Fatalf("mode %d: scoping the scoped body %q gave %q, %v", mode%4, out, again, err)
		}
	})
}
