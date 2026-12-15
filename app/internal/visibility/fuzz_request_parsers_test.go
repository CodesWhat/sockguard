package visibility

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerfilters"
)

// The targets in this file cover the request-side parsers the visibility
// middleware runs on client bytes: the create body name scan and the label
// filter injection on list queries. Each asserts a property checked against
// encoding/json or net/url rather than against the code under test.
//
// Run with:
//
//	go test -run='^$' -fuzz='^FuzzReadCreateNames$' -fuzztime=20s ./internal/visibility/

// FuzzReadCreateNames fuzzes readCreateNames. The body must always reach the
// daemon byte for byte, whatever the scan decided, and a body the scan accepts
// must yield exactly the Name strings an independent decode finds.
func FuzzReadCreateNames(f *testing.F) {
	f.Add([]byte(`{"Name":"web"}`), true)
	f.Add([]byte(`{"name":"web","NAME":"db"}`), true)
	f.Add([]byte(`{"Name":"a","Name":"b"}`), false)
	f.Add([]byte(`{"Name":1,"name":null,"nAmE":["x"]}`), true)
	f.Add([]byte(`{"Name":"web"} trailing`), true)
	f.Add([]byte(`  `), false)
	f.Add([]byte(`null`), true)
	f.Add([]byte(`[]`), true)
	f.Add([]byte(`{"Name":"web"}`), true)
	f.Add([]byte(`{"Name":"web"`), false)
	f.Add([]byte(`{"Image":"nginx","HostConfig":{"Name":"nested"}}`), true)
	f.Add([]byte{}, true)

	f.Fuzz(func(t *testing.T, body []byte, declared bool) {
		if len(body) > 4096 {
			body = body[:4096]
		}
		newReq := func() *http.Request {
			r := &http.Request{
				Method: http.MethodPost,
				URL:    &url.URL{Path: "/containers/create"},
				Body:   io.NopCloser(bytes.NewReader(body)),
			}
			if declared {
				r.ContentLength = int64(len(body))
			} else {
				r.ContentLength = -1
			}
			return r
		}

		r := newReq()
		names, err := readCreateNames(r)
		if err != nil {
			// The body is far under the cap, so an error here is a bug.
			t.Fatalf("readCreateNames(%q) error = %v", body, err)
		}

		restored, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			t.Fatalf("restored body unreadable: %v", readErr)
		}
		if !bytes.Equal(restored, body) {
			t.Fatalf("body not restored for the daemon: got %q want %q", restored, body)
		}
		if len(body) > 0 && r.ContentLength != int64(len(body)) {
			t.Fatalf("ContentLength = %d, want %d", r.ContentLength, len(body))
		}

		want := independentNames(body)
		got := slices.Clone(names)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("names = %q, want %q for body %q", got, want, body)
		}

		// Map iteration order must not leak into the result.
		again, err := readCreateNames(newReq())
		if err != nil {
			t.Fatalf("second readCreateNames error = %v", err)
		}
		slices.Sort(again)
		if !slices.Equal(again, got) {
			t.Fatalf("names not deterministic: %q then %q", got, again)
		}
	})
}

// independentNames collects Name string values from a create body without
// using the decoder readCreateNames uses.
func independentNames(body []byte) []string {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil
	}
	var out []string
	for key, value := range raw {
		if !strings.EqualFold(key, "name") {
			continue
		}
		var s string
		// A JSON null unmarshals into a string without error, so it has to
		// be excluded here to match a decode into any.
		if string(bytes.TrimSpace(value)) == "null" {
			continue
		}
		if err := json.Unmarshal(value, &s); err == nil {
			out = append(out, s)
		}
	}
	return out
}

// FuzzAddVisibilityLabelFilters fuzzes the label filter injection on list
// requests. The raw query takes either the append-only fast path or the
// parse-and-re-encode path, and both must leave every other parameter and every
// client label untouched and carry each selector in the forwarded filters.
func FuzzAddVisibilityLabelFilters(f *testing.F) {
	f.Add("", uint8(0), "env=prod", "team")
	f.Add("all=1", uint8(0), "env=prod", "")
	f.Add("all=1&limit=5", uint8(1), "a=b", "c=d")
	f.Add("filters=%7B%22label%22%3A%5B%22x%3Dy%22%5D%7D", uint8(0), "env=prod", "")
	f.Add("filters=%7B%22label%22%3A%7B%22x%22%3Atrue%7D%7D&all=1", uint8(2), "env", "")
	f.Add("filter%73=%7B%7D", uint8(0), "env=prod", "")
	f.Add("a=1;b=2", uint8(0), "env=prod", "")
	f.Add("&&", uint8(0), "env=prod", "")
	f.Add("filters=notjson", uint8(0), "env=prod", "")
	f.Add("filters=%7B%22Label%22%3A%5B%22x%22%5D%7D", uint8(3), "env=prod", "env=prod")
	f.Add("a=%zz", uint8(0), "env=prod", "")

	paths := []string{"/containers/json", "/images/json", "/networks", "/volumes", "/events"}

	f.Fuzz(func(t *testing.T, rawQuery string, pathIdx uint8, selA, selB string) {
		if len(rawQuery) > 2048 {
			rawQuery = rawQuery[:2048]
		}
		var selectors []compiledSelector
		for _, raw := range []string{selA, selB} {
			// Selectors come from the operator's YAML, which cannot hold
			// invalid UTF-8, and JSON encoding would rewrite it to U+FFFD.
			if !utf8.ValidString(raw) {
				continue
			}
			if sel, err := parseSelector(raw); err == nil {
				selectors = appendUniqueSelectors(selectors, sel)
			}
		}
		if len(selectors) == 0 {
			return
		}
		normPath := paths[int(pathIdx)%len(paths)]
		key := visibilityLabelFilterKey(normPath)

		newReq := func() *http.Request {
			return &http.Request{Method: http.MethodGet, URL: &url.URL{Path: normPath, RawQuery: rawQuery}}
		}

		origQuery, _ := url.ParseQuery(rawQuery)

		out, err := addVisibilityLabelFilters(newReq(), normPath, selectors)
		out2, err2 := addVisibilityLabelFilters(newReq(), normPath, selectors)
		if (err == nil) != (err2 == nil) {
			t.Fatalf("error not deterministic: %v vs %v", err, err2)
		}
		if err != nil {
			if out.URL.RawQuery != rawQuery {
				t.Fatalf("refused request was rewritten: %q -> %q", rawQuery, out.URL.RawQuery)
			}
			return
		}
		if out.URL.RawQuery != out2.URL.RawQuery {
			t.Fatalf("query not deterministic: %q vs %q", out.URL.RawQuery, out2.URL.RawQuery)
		}

		got, err := url.ParseQuery(out.URL.RawQuery)
		if err != nil {
			t.Fatalf("forwarded query %q does not parse: %v", out.URL.RawQuery, err)
		}
		for k, v := range origQuery {
			if k == "filters" {
				continue
			}
			if !reflect.DeepEqual(got[k], v) {
				t.Fatalf("parameter %q changed: %q -> %q (query %q -> %q)", k, v, got[k], rawQuery, out.URL.RawQuery)
			}
		}

		filters, err := dockerfilters.Decode(got.Get("filters"))
		if err != nil {
			t.Fatalf("forwarded filters %q do not decode: %v", got.Get("filters"), err)
		}
		for _, sel := range selectors {
			want := sel.key
			if sel.hasValue {
				want += "=" + sel.value
			}
			if !slices.Contains(filters[key], want) {
				t.Fatalf("selector %q missing from %s filters %q (query %q)", want, key, filters[key], rawQuery)
			}
		}
		if orig := origQuery.Get("filters"); orig != "" {
			if prior, err := dockerfilters.Decode(orig); err == nil {
				for _, v := range prior[key] {
					if !slices.Contains(filters[key], v) {
						t.Fatalf("client %s filter %q dropped (query %q -> %q)", key, v, rawQuery, out.URL.RawQuery)
					}
				}
			}
		}
	})
}

// FuzzReadTarget fuzzes the path to resource mapping the gate keys every read
// on. It must be a pure function of the path, and a resolved target must carry
// a kind and a name unless it is an exec session.
func FuzzReadTarget(f *testing.F) {
	for _, p := range []string{
		"/containers/abc/json", "/containers/abc/logs", "/images/alpine:3.20/json",
		"/libpod/containers/a/b/json", "/libpod/images/reg.io/x/y/json",
		"/libpod/containers/json", "/exec/abc/json", "/networks/net1", "/volumes/v1",
		"/services/s1", "/secrets/x", "/info", "/", "", "/libpod/containers//json",
		"/libpod/images/a/b/c/exists", "/images/get", "/containers/../json",
	} {
		f.Add(p)
	}

	f.Fuzz(func(t *testing.T, normPath string) {
		a := readTarget(normPath)
		b := readTarget(normPath)
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("readTarget(%q) not deterministic: %+v vs %+v", normPath, a, b)
		}
		p := pathTarget(normPath)
		if a.ok && !reflect.DeepEqual(p, a) {
			t.Fatalf("pathTarget(%q) = %+v, readTarget = %+v", normPath, p, a)
		}
		if !a.ok {
			return
		}
		if a.kind == "" && !a.exec {
			t.Fatalf("readTarget(%q) ok with neither kind nor exec: %+v", normPath, a)
		}
		if a.identifier != "" && !strings.Contains(normPath, a.identifier) {
			t.Fatalf("readTarget(%q) identifier %q is not part of the path", normPath, a.identifier)
		}
		if a.libpod != strings.HasPrefix(normPath, libpodPrefix) {
			t.Fatalf("readTarget(%q) libpod = %v", normPath, a.libpod)
		}
	})
}
