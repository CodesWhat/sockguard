package ownership

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

// The targets in this file cover the two request parsers that turn client
// bytes into the resource references the owner check inspects: the image batch
// query (export and native removal) and the network connect and disconnect
// body. A reference that goes missing here is a resource the owner check never
// sees, so each asserts against an independent decode of the same bytes.
//
// Run with:
//
//	go test -run='^$' -fuzz='^FuzzImageBatchReferences$' -fuzztime=20s ./internal/ownership/

// batchQueryTruthy mirrors the Podman bool decoder for the oracle.
func batchQueryTruthy(v string) bool {
	if v == "on" {
		return true
	}
	b, err := strconv.ParseBool(v)
	return err == nil && b
}

// batchSpellings returns, for every exact spelling of key (case-folded), the
// last value that spelling carries.
func batchSpellings(q url.Values, key string) []string {
	var last []string
	for k, vs := range q {
		if strings.EqualFold(k, key) && len(vs) > 0 {
			last = append(last, vs[len(vs)-1])
		}
	}
	return last
}

func FuzzImageBatchReferences(f *testing.F) {
	f.Add("images=alpine&noprune=true", uint8(0))
	f.Add("images=alpine&images=busybox:1&noprune=1", uint8(0))
	f.Add("images=alpine&noprune=true&force=true", uint8(0))
	f.Add("images=alpine&noprune=false", uint8(0))
	f.Add("images=alpine", uint8(0))
	f.Add("noprune=true", uint8(0))
	f.Add("images=alpine&NoPrune=true&noprune=false", uint8(0))
	f.Add("images=alpine&noprune=true&lookupManifest=on", uint8(0))
	f.Add("images=alpine&noprune=true&all=maybe", uint8(0))
	f.Add("images=alpine&noprune=true&FORCE=T&force=0", uint8(0))
	f.Add("images=sha256:"+strings.Repeat("a", 64)+"&noprune=true", uint8(0))
	f.Add("references=alpine&references=busybox", uint8(1))
	f.Add("names=alpine", uint8(2))
	f.Add("names=alpine&names=busybox", uint8(2))
	f.Add("", uint8(2))
	f.Add("names=%zz", uint8(2))
	f.Add("names=a;b", uint8(2))

	type shape struct{ method, path string }
	shapes := []shape{
		{http.MethodDelete, libpodPrefix + "images/remove"},
		{http.MethodGet, libpodPrefix + "images/export"},
		{http.MethodGet, "/images/get"},
	}

	f.Fuzz(func(t *testing.T, rawQuery string, shapeIdx uint8) {
		if len(rawQuery) > 4096 {
			rawQuery = rawQuery[:4096]
		}
		sh := shapes[int(shapeIdx)%len(shapes)]
		if !isImageBatchOwnershipPath(sh.method, sh.path) {
			t.Fatalf("seed shape %s %s is not an image batch path", sh.method, sh.path)
		}
		newReq := func() *http.Request {
			return &http.Request{Method: sh.method, URL: &url.URL{Path: sh.path, RawQuery: rawQuery}}
		}

		batch, err := parseImageBatchOwnershipReferences(newReq(), sh.path)
		again, err2 := parseImageBatchOwnershipReferences(newReq(), sh.path)
		if (err == nil) != (err2 == nil) || !reflect.DeepEqual(batch, again) {
			t.Fatalf("not deterministic for %q: (%+v, %v) vs (%+v, %v)", rawQuery, batch, err, again, err2)
		}
		if err != nil {
			if batch != nil {
				t.Fatalf("error %v returned a batch %+v", err, batch)
			}
			return
		}
		if batch == nil {
			t.Fatalf("nil batch with nil error for %q", rawQuery)
		}

		isRemove := sh.path == libpodPrefix+"images/remove"
		if batch.denialReason != "" {
			if len(batch.identifiers) != 0 || len(batch.lockKeys) != 0 || batch.removal {
				t.Fatalf("denied batch still carries work: %+v", batch)
			}
			return
		}
		if batch.removal != isRemove {
			t.Fatalf("removal = %v for %s", batch.removal, sh.path)
		}
		if isRemove && len(batch.identifiers) == 0 {
			t.Fatalf("removal with no named image was not denied: %q", rawQuery)
		}
		if sh.path == "/images/get" && len(batch.identifiers) > 0 {
			t.Fatalf("compat multi-image export was not denied: %q -> %+v", rawQuery, batch)
		}
		for _, id := range batch.identifiers {
			if id == "" {
				t.Fatalf("empty identifier kept for %q", rawQuery)
			}
		}

		if !isRemove {
			return
		}
		// An undenied removal has to be one the oracle also finds safe:
		// noprune set and truthy under every spelling, no force, no
		// manifest lookup. The oracle only judges queries net/url parses.
		q, perr := url.ParseQuery(rawQuery)
		if perr != nil {
			return
		}
		for _, v := range batchSpellings(q, "force") {
			if batchQueryTruthy(v) {
				t.Fatalf("force=%q was not denied: %q", v, rawQuery)
			}
		}
		for _, v := range batchSpellings(q, "lookupManifest") {
			if batchQueryTruthy(v) {
				t.Fatalf("lookupManifest=%q was not denied: %q", v, rawQuery)
			}
		}
		set := false
		for _, v := range batchSpellings(q, "noprune") {
			if v == "" {
				continue
			}
			set = true
			if !batchQueryTruthy(v) {
				t.Fatalf("noprune=%q was not denied: %q", v, rawQuery)
			}
		}
		if !set {
			t.Fatalf("removal without noprune was not denied: %q", rawQuery)
		}
	})
}

// FuzzNetworkMembershipReferences fuzzes the network connect and disconnect
// body scan. Every Container string in the body, at any key case, must come
// out as a container reference, and the body must still reach the daemon.
func FuzzNetworkMembershipReferences(f *testing.F) {
	f.Add([]byte(`{"Container":"web"}`))
	f.Add([]byte(`{"Container":"  web  ","EndpointConfig":{}}`))
	f.Add([]byte(`{"container":"web","Force":true}`))
	f.Add([]byte(`{"Container":"web","container":"db"}`))
	f.Add([]byte(`{"Container":""}`))
	f.Add([]byte(`{"Container":"   "}`))
	f.Add([]byte(`{"Container":null}`))
	f.Add([]byte(`{"Container":["web"]}`))
	f.Add([]byte(`{"Container":"web"}`))
	f.Add([]byte(`{"Container":"web"} {"Container":"db"}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{`))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 4096 {
			body = body[:4096]
		}
		newReq := func() *http.Request {
			r := &http.Request{
				Method:        http.MethodPost,
				URL:           &url.URL{Path: "/networks/n1/connect"},
				Body:          io.NopCloser(bytes.NewReader(body)),
				ContentLength: int64(len(body)),
			}
			return r
		}

		r := newReq()
		refs, err := extractNetworkMembershipOwnershipReferences(r)
		again, err2 := extractNetworkMembershipOwnershipReferences(newReq())
		if (err == nil) != (err2 == nil) {
			t.Fatalf("error not deterministic for %q: %v vs %v", body, err, err2)
		}
		if err != nil {
			if refs != nil {
				t.Fatalf("error %v returned refs %+v", err, refs)
			}
			return
		}

		restored, _ := io.ReadAll(r.Body)
		if !bytes.Equal(restored, body) {
			t.Fatalf("body not restored: got %q want %q", restored, body)
		}

		if refs == nil || again == nil {
			t.Fatalf("nil refs with nil error for %q", body)
		}
		if refs.denyReason != "" || refs.imageBatch != nil || len(refs.namespaceContainers) != 0 {
			t.Fatalf("membership scan set unrelated fields: %+v", refs)
		}

		got := make([]string, 0, len(refs.embeddedResources))
		for _, ref := range refs.embeddedResources {
			if ref.kind != dockerresource.KindContainer {
				t.Fatalf("reference kind = %q, want container", ref.kind)
			}
			if ref.identifier == "" || ref.identifier != strings.TrimSpace(ref.identifier) {
				t.Fatalf("identifier %q is empty or untrimmed", ref.identifier)
			}
			got = append(got, ref.identifier)
		}
		if len(got) != len(refs.embeddedResources) || len(slices.Compact(slices.Sorted(slices.Values(got)))) != len(got) {
			t.Fatalf("duplicate references for %q: %q", body, got)
		}

		// The daemon decodes the first JSON value and ignores what
		// follows, so the oracle reads the same single value.
		var raw map[string]json.RawMessage
		if err := json.NewDecoder(bytes.NewReader(body)).Decode(&raw); err != nil || raw == nil {
			t.Fatalf("accepted body %q is not a JSON object: %v", body, err)
		}
		var want []string
		for k, v := range raw {
			if !strings.EqualFold(k, "container") {
				continue
			}
			var s string
			if string(bytes.TrimSpace(v)) == "null" || json.Unmarshal(v, &s) != nil {
				continue
			}
			if s = strings.TrimSpace(s); s != "" && !slices.Contains(want, s) {
				want = append(want, s)
			}
		}
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("references = %q, want %q for body %q", got, want, body)
		}
	})
}
