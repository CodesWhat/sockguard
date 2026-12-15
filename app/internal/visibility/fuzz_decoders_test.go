package visibility

import (
	"encoding/json"
	"strings"
	"testing"
)

// FuzzDecodeStreamEvent drives one daemon event record through the stream
// decoder. The records come off the upstream /events stream, so what the
// decoder accepts decides what the filter judges. The invariants: it is
// deterministic, an error carries no event, an accepted record is one JSON
// object that encoding/json decodes to the same fields, and the visibility
// verdict on it is stable and never panics for any policy axis.
func FuzzDecodeStreamEvent(f *testing.F) {
	f.Add([]byte(`{"Type":"container","Action":"start","Actor":{"ID":"abc","Attributes":{"name":"web","image":"nginx"}}}`))
	f.Add([]byte(`{"status":"die","Name":"/web","Image":"nginx","Actor":{}}`))
	f.Add([]byte(`{"Type":"network","Action":"connect","Actor":{"Attributes":{"network":"proxy","container":"abc"}}}`))
	f.Add([]byte(`{"Type":"image","Action":"pull","Actor":{"ID":"sha256:abc","Attributes":{"name":"alpine:3"}}}`))
	f.Add([]byte(`{"Type":"container","Type":"volume"}`))
	f.Add([]byte(`{"Actor":{"Attributes":{"a":1}}}`))
	f.Add([]byte(`{"Actor":null}`))
	f.Add([]byte(`{"Type":"container"} {"Type":"volume"}`))
	f.Add([]byte(` {"Type":"container"}`))
	f.Add([]byte(`[{"Type":"container"}]`))
	f.Add([]byte(`{`))
	f.Add([]byte(``))

	namePatterns, _ := compilePatterns([]string{"web*"})
	imagePatterns, _ := compilePatterns([]string{"nginx*"})
	policies := []*compiledPolicy{
		{},
		{namePatterns: namePatterns},
		{imagePatterns: imagePatterns},
		{namePatterns: namePatterns, imagePatterns: imagePatterns, networks: []string{"proxy"}},
	}

	f.Fuzz(func(t *testing.T, record []byte) {
		ev, err := decodeStreamEvent(record)
		ev2, err2 := decodeStreamEvent(record)
		if (err == nil) != (err2 == nil) {
			t.Fatalf("decodeStreamEvent is not deterministic for %q", record)
		}
		if err != nil {
			if ev != nil {
				t.Fatalf("event returned alongside error %v", err)
			}
			return
		}
		if ev == nil || ev2 == nil {
			t.Fatalf("nil event without an error for %q", record)
		}
		if len(record) == 0 || record[0] != '{' {
			t.Fatalf("accepted a record that does not open an object: %q", record)
		}
		var ref streamEvent
		if json.Unmarshal(record, &ref) != nil {
			t.Fatalf("accepted a record encoding/json rejects: %q", record)
		}
		if ev.Type != ref.Type || ev.Action != ref.Action || ev.Status != ref.Status ||
			ev.Name != ref.Name || ev.Image != ref.Image || ev.Actor.ID != ref.Actor.ID {
			t.Fatalf("decoded fields differ from encoding/json for %q", record)
		}
		for _, p := range policies {
			if p.eventVisible(ev) != p.eventVisible(ev2) {
				t.Fatalf("visibility verdict is not stable for %q", record)
			}
		}
	})
}

// FuzzParseSelector covers the visibility label selector grammar. Beyond the
// shared determinism and no-partial-state checks, an accepted selector has a
// trimmed non-empty key, a non-empty value whenever it has one, came from
// input without a comma, and survives a format-and-reparse round trip.
func FuzzParseSelector(f *testing.F) {
	f.Add("com.sockguard.visible=true")
	f.Add("app")
	f.Add("  app = web  ")
	f.Add("app=")
	f.Add("=web")
	f.Add("")
	f.Add("a,b")
	f.Add("a=b=c")
	f.Add("a==b")
	f.Add("\tkey\t=\tvalue\n")
	f.Add("a=b,c=d")

	f.Fuzz(func(t *testing.T, raw string) {
		sel, err := parseSelector(raw)
		sel2, err2 := parseSelector(raw)
		if sel != sel2 || (err == nil) != (err2 == nil) {
			t.Fatalf("parseSelector is not deterministic for %q", raw)
		}
		if err != nil {
			if sel != (compiledSelector{}) {
				t.Fatalf("selector %+v returned alongside error %v", sel, err)
			}
			if err.Error() == "" {
				t.Fatalf("empty rejection reason for %q", raw)
			}
			return
		}
		if strings.Contains(raw, ",") {
			t.Fatalf("accepted a selector containing a comma: %q", raw)
		}
		if sel.key == "" || sel.key != strings.TrimSpace(sel.key) || sel.value != strings.TrimSpace(sel.value) {
			t.Fatalf("untrimmed or empty key/value in %+v from %q", sel, raw)
		}
		if sel.hasValue && sel.value == "" {
			t.Fatalf("hasValue with an empty value from %q", raw)
		}
		if !sel.hasValue && sel.value != "" {
			t.Fatalf("value %q without hasValue from %q", sel.value, raw)
		}
		formatted := sel.key
		if sel.hasValue {
			formatted += "=" + sel.value
		}
		again, err := parseSelector(formatted)
		if err != nil || again != sel {
			t.Fatalf("round trip of %q via %q gave %+v, %v; want %+v", raw, formatted, again, err, sel)
		}
		// A selector must match labels built from itself and miss without its key.
		labels := map[string]string{sel.key: sel.value}
		if !matchesSelectors(labels, []compiledSelector{sel}) {
			t.Fatalf("selector %+v does not match its own label", sel)
		}
		if matchesSelectors(map[string]string{sel.key + "x": sel.value}, []compiledSelector{sel}) {
			t.Fatalf("selector %+v matched a different key", sel)
		}
	})
}
