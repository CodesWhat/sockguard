package logging

import (
	"reflect"
	"testing"
)

func TestInspectedLabelsRoundTrip(t *testing.T) {
	m := &RequestMeta{}
	if _, _, ok := m.InspectedLabels("container", "web"); ok {
		t.Fatal("empty meta reported a recorded inspect")
	}

	src := map[string]string{"a": "1"}
	m.RecordInspectedLabels("container", "web", src, true)
	src["a"] = "mutated"

	labels, found, ok := m.InspectedLabels("container", "web")
	if !ok || !found || !reflect.DeepEqual(labels, map[string]string{"a": "1"}) {
		t.Fatalf("InspectedLabels = %v, %v, %v", labels, found, ok)
	}
	labels["a"] = "changed"
	if again, _, _ := m.InspectedLabels("container", "web"); again["a"] != "1" {
		t.Fatalf("returned map aliases the stored record: %v", again)
	}

	if _, _, ok := m.InspectedLabels("network", "web"); ok {
		t.Fatal("kind is not part of the key")
	}

	m.RecordInspectedLabels("container", "gone", nil, false)
	if labels, found, ok := m.InspectedLabels("container", "gone"); !ok || found || labels != nil {
		t.Fatalf("not-found record = %v, %v, %v", labels, found, ok)
	}
}

func TestInspectedLabelsNilMeta(t *testing.T) {
	var m *RequestMeta
	m.RecordInspectedLabels("container", "web", map[string]string{"a": "1"}, true)
	if _, _, ok := m.InspectedLabels("container", "web"); ok {
		t.Fatal("nil meta reported a recorded inspect")
	}
}

func TestInspectedIdentity(t *testing.T) {
	m := &RequestMeta{}
	if _, _, ok := m.InspectedIdentity("containers", "web"); ok {
		t.Fatal("empty meta reported a recorded identity")
	}

	m.RecordInspectedIdentity("containers", "web", "id1", true)
	if id, found, ok := m.InspectedIdentity("containers", "web"); !ok || !found || id != "id1" {
		t.Fatalf("identity = %q, %v, %v", id, found, ok)
	}
	// The same answer again is not a conflict.
	m.RecordInspectedIdentity("containers", "web", "id1", true)
	if id, _, _ := m.InspectedIdentity("containers", "web"); id != "id1" {
		t.Fatalf("repeat record changed the ID to %q", id)
	}
	// A different answer means the name moved mid-request: no usable identity.
	m.RecordInspectedIdentity("containers", "web", "id2", true)
	if id, found, ok := m.InspectedIdentity("containers", "web"); !ok || !found || id != "" {
		t.Fatalf("conflicting identity = %q, %v, %v; want found with empty ID", id, found, ok)
	}
	// And it stays conflicted.
	m.RecordInspectedIdentity("containers", "web", "id1", true)
	if id, _, _ := m.InspectedIdentity("containers", "web"); id != "" {
		t.Fatalf("conflict was forgotten: %q", id)
	}

	m.RecordInspectedIdentity("containers", "gone", "", false)
	if id, found, ok := m.InspectedIdentity("containers", "gone"); !ok || found || id != "" {
		t.Fatalf("not-found identity = %q, %v, %v", id, found, ok)
	}
	// found flipping between inspects is also a conflict.
	m.RecordInspectedIdentity("containers", "gone", "id3", true)
	if id, found, _ := m.InspectedIdentity("containers", "gone"); !found || id != "" {
		t.Fatalf("not-found then found = %q, %v; want found with empty ID", id, found)
	}

	var nilMeta *RequestMeta
	nilMeta.RecordInspectedIdentity("containers", "web", "id1", true)
	if _, _, ok := nilMeta.InspectedIdentity("containers", "web"); ok {
		t.Fatal("nil meta recorded an identity")
	}
}
