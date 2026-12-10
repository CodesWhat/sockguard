package imageselector

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func FuzzImageselectorParse(f *testing.F) {
	for _, seed := range []string{
		"",
		"images=alpine",
		"images=alpine&images=busybox%3Alatest",
		"Images=a&images=b&IMAGES=c",
		"images=",
		"images=a;b",
		"images=%zz",
		"&&images=a&&",
		"names=a=b=c",
		"k",
		"a+b=c%20d",
		"images=%E2%82%AC",
		strings.Repeat("&", 10000) + "images=a",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, rawQuery string) {
		query, err := Parse(rawQuery)
		if err != nil {
			return
		}

		// Must agree with net/url on values for the same query.
		want, wantErr := url.ParseQuery(rawQuery)
		if wantErr != nil && strings.Contains(wantErr.Error(), "exceeded limit") {
			// net/url caps the parameter count (GODEBUG urlmaxqueryparams); Parse
			// skips empty fields, so it can accept a query the oracle won't count.
			return
		}
		if wantErr != nil {
			t.Fatalf("Parse accepted %q but url.ParseQuery rejected it: %v", rawQuery, wantErr)
		}
		if got := query.Values(); !reflect.DeepEqual(got, want) {
			t.Fatalf("Values() differs from url.ParseQuery for %q: %v vs %v", rawQuery, got, want)
		}

		// An identity rewrite re-encodes to a query that parses back to the same fields.
		rewritten, ok := query.Rewrite("images", func(v string) (string, bool) { return v, true })
		if !ok {
			t.Fatalf("identity rewrite refused for %q", rawQuery)
		}
		again, err := Parse(rewritten)
		if err != nil {
			t.Fatalf("rewritten query %q failed to parse: %v", rewritten, err)
		}
		if len(query) == 0 && len(again) == 0 {
			return
		}
		if !reflect.DeepEqual(again, query) {
			t.Fatalf("rewrite round trip differs for %q: %v vs %v", rawQuery, query, again)
		}

		_, _ = query.References("images")
	})
}
