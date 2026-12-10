package logging

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func isLowerHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func FuzzParseTraceparent(f *testing.F) {
	for _, seed := range []string{
		"",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00",
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
		"00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
		"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0g",
		"00_4bf92f3577b34da6a3ce929d0e0e4736_00f067aa0ba902b7_01",
		" 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		traceID, parentID, flags, ok := parseTraceparent(value)
		if !ok {
			if traceID != "" || parentID != "" || flags != "" {
				t.Fatalf("parseTraceparent(%q) returned values with ok=false", value)
			}
			return
		}
		if len(traceID) != 32 || !isLowerHexString(traceID) || strings.Trim(traceID, "0") == "" {
			t.Fatalf("bad traceID %q from %q", traceID, value)
		}
		if len(parentID) != 16 || !isLowerHexString(parentID) || strings.Trim(parentID, "0") == "" {
			t.Fatalf("bad parentID %q from %q", parentID, value)
		}
		if len(flags) != 2 || !isLowerHexString(flags) {
			t.Fatalf("bad flags %q from %q", flags, value)
		}
		rebuilt := traceVersion + "-" + traceID + "-" + parentID + "-" + flags
		t2, p2, f2, ok2 := parseTraceparent(rebuilt)
		if !ok2 || t2 != traceID || p2 != parentID || f2 != flags {
			t.Fatalf("round trip of %q failed: %q %q %q %v", rebuilt, t2, p2, f2, ok2)
		}
		if rebuilt != value {
			t.Fatalf("accepted %q but canonical form is %q", value, rebuilt)
		}
	})
}

func FuzzParseRequestQuery(f *testing.F) {
	for _, seed := range []string{
		"",
		"a=b",
		"a=b&a=c&d=e",
		"filters=%7B%22label%22%3A%5B%22x%22%5D%7D",
		"a=%zz",
		"a=b;c=d",
		"=",
		"&&&",
		"k=%00",
		"a+b=c+d",
		"%E2%82%AC=%E2%82%AC",
		"a=1&a=2&a=3&b",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, rawQuery string) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.URL.RawQuery = rawQuery
		values, err := ParseRequestQuery(req)
		if err != nil {
			return
		}

		// The memoized path must agree with the plain path.
		meta := &RequestMeta{}
		memoReq := req.WithContext(WithMeta(req.Context(), meta))
		first, firstErr := ParseRequestQuery(memoReq)
		second, secondErr := ParseRequestQuery(memoReq)
		if firstErr != nil || secondErr != nil {
			t.Fatalf("memoized parse errored where plain parse did not: %v %v", firstErr, secondErr)
		}
		if !reflect.DeepEqual(first, values) || !reflect.DeepEqual(second, values) {
			t.Fatalf("memoized parse differs for %q", rawQuery)
		}

		reparsed, err := url.ParseQuery(values.Encode())
		if err != nil {
			t.Fatalf("re-encoded query failed to parse: %v", err)
		}
		if !reflect.DeepEqual(reparsed, values) {
			t.Fatalf("re-encode round trip differs for %q: %v vs %v", rawQuery, values, reparsed)
		}
	})
}
