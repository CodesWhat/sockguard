package queryparam

import (
	"net/url"
	"strings"
	"testing"
)

// FuzzQueryParam parses an arbitrary raw query and checks the three readers
// against each other. The rule they share: a parameter is read only when it
// is sent once, spelled exactly, and anything else is ambiguous.
//
// Run with:
//
//	go test -run='^$' -fuzz='^FuzzQueryParam$' -fuzztime=20s ./internal/queryparam/
func FuzzQueryParam(f *testing.F) {
	f.Add("t=1", "t")
	f.Add("t=1&t=2", "t")
	f.Add("T=1", "t")
	f.Add("t=1&T=2", "t")
	f.Add("", "t")
	f.Add("t", "t")
	f.Add("t=", "t")
	f.Add("%C5%BF=1", "s")
	f.Add("%E2%84%AA=1", "k")
	f.Add("volume=a&volume=b&Volume=c", "volume")
	f.Add("a=1&b=2&%zz=3", "a")

	f.Fuzz(func(t *testing.T, raw, name string) {
		query, _ := url.ParseQuery(raw)

		value, present, ok := Scalar(query, name)
		isPresent := Present(query, name)
		list, listOK := List(query, name)

		if present != isPresent && ok {
			t.Fatalf("Scalar present=%v but Present=%v for %q in %q", present, isPresent, name, raw)
		}
		if !ok && !present {
			t.Fatal("ambiguous parameter reported absent")
		}
		if !present && (value != "" || !ok) {
			t.Fatalf("absent parameter gave (%q, %v, %v)", value, present, ok)
		}
		if !ok && value != "" {
			t.Fatalf("ambiguous parameter returned value %q", value)
		}
		if ok && present {
			exact := query[name]
			if len(exact) > 1 {
				t.Fatalf("repeated parameter read as scalar: %v", exact)
			}
			if len(exact) == 1 && value != exact[0] {
				t.Fatalf("Scalar value %q, want %q", value, exact[0])
			}
			// An unambiguous scalar has exactly one spelling.
			spellings := 0
			for key := range query {
				if strings.EqualFold(key, name) {
					spellings++
				}
			}
			if spellings != 1 {
				t.Fatalf("scalar read with %d spellings", spellings)
			}
		}

		// Adding another spelling or another value can only turn a read into a refusal.
		more := cloneValues(query)
		more.Add(name, "extra")
		if _, _, ok2 := Scalar(more, name); ok2 && present {
			t.Fatalf("scalar still readable after a repeat: %q", raw)
		}
		upper := cloneValues(query)
		// Only a key that folds to name is another spelling of it. ToUpper can
		// leave the fold class: "ı" (U+0131) upper-cases to "I", which
		// strings.EqualFold, and so the readers, treat as a different key.
		if swapped := strings.ToUpper(name); swapped != name && strings.EqualFold(swapped, name) {
			upper.Add(swapped, "x")
			if _, _, ok2 := Scalar(upper, name); ok2 && Present(query, name) {
				t.Fatalf("scalar still readable after a second spelling: %q", raw)
			}
			if _, ok2 := List(upper, name); ok2 {
				t.Fatalf("list still readable after a second spelling: %q", raw)
			}
		}

		if listOK {
			want := query[name]
			if len(list) != len(want) {
				t.Fatalf("List returned %d values, query holds %d", len(list), len(want))
			}
			for i := range list {
				if list[i] != want[i] {
					t.Fatalf("List value %d = %q, want %q", i, list[i], want[i])
				}
			}
		} else if list != nil {
			t.Fatal("ambiguous list returned values")
		}
		if listOK && !isPresent && len(list) != 0 {
			t.Fatal("absent list returned values")
		}
	})
}

func cloneValues(in url.Values) url.Values {
	out := make(url.Values, len(in)+1)
	for k, v := range in {
		out[k] = append([]string(nil), v...)
	}
	return out
}
