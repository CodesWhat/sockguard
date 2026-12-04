package headercredential

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func generated(t *testing.T, id string) Credential {
	t.Helper()
	cred, err := Generate(id)
	if err != nil {
		t.Fatal(err)
	}
	return cred
}

func TestExtract(t *testing.T) {
	good := generated(t, "team-a")
	tests := []struct {
		name   string
		header http.Header
		state  State
		id     string
	}{
		{"absent", http.Header{"X-Other": {"x"}}, StateNone, ""},
		{"valid", http.Header{HeaderName: {good.Wire()}}, StatePresented, "team-a"},
		{"lowercase key", http.Header{"x-sockguard-credential": {good.Wire()}}, StatePresented, "team-a"},
		{"repeated header", http.Header{HeaderName: {good.Wire(), good.Wire()}}, StateMalformed, ""},
		{"two key spellings", http.Header{HeaderName: {good.Wire()}, "x-sockguard-credential": {good.Wire()}}, StateMalformed, ""},
		{"empty value", http.Header{HeaderName: {""}}, StateMalformed, ""},
		{"empty list", http.Header{HeaderName: {}}, StateMalformed, ""},
		{"wrong shape", http.Header{HeaderName: {"hunter2"}}, StateMalformed, ""},
		{"oversized", http.Header{HeaderName: {strings.Repeat("a", 4096)}}, StateMalformed, ""},
		{"trailing newline", http.Header{HeaderName: {good.Wire() + "\n"}}, StateMalformed, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Extract(tc.header)
			if got.State != tc.state || got.ID != tc.id {
				t.Fatalf("Extract = %+v, want state %d id %q", got, tc.state, tc.id)
			}
			if tc.state == StatePresented && got.Digest != Digest(good.Wire()) {
				t.Fatal("digest does not match the presented credential")
			}
			if tc.state != StatePresented && got.Digest != ([32]byte{}) {
				t.Fatal("digest set for a request without a valid credential")
			}
			for k := range tc.header {
				if strings.EqualFold(k, HeaderName) {
					t.Fatalf("carrier header %q left in place", k)
				}
			}
		})
	}
}

func TestMiddlewareStripsInPlaceAndRecordsOnlyPresented(t *testing.T) {
	good := generated(t, "ci")
	req := httptest.NewRequest(http.MethodGet, "/containers/json", nil)
	req.Header.Set(HeaderName, good.Wire())
	req.Header.Set("X-Other", "kept")
	req.Trailer = http.Header{HeaderName: nil, "X-Keep": nil}

	var seenHeader, seenTrailer http.Header
	var seen Presented
	Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHeader, seenTrailer, seen = r.Header.Clone(), r.Trailer.Clone(), FromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(httptest.NewRecorder(), req)

	if seenHeader.Get(HeaderName) != "" || req.Header.Get(HeaderName) != "" {
		t.Fatal("credential header survived the carrier layer")
	}
	if seenHeader.Get("X-Other") != "kept" {
		t.Fatal("carrier layer removed an unrelated header")
	}
	if _, ok := seenTrailer[HeaderName]; ok {
		t.Fatal("declared credential trailer survived the carrier layer")
	}
	if _, ok := seenTrailer["X-Keep"]; !ok {
		t.Fatal("carrier layer removed an unrelated trailer")
	}
	if seen.State != StatePresented || seen.ID != "ci" || seen.Digest != good.Digest() {
		t.Fatalf("context presented = %+v", seen)
	}
}

func TestFromContextZeroWithoutLayer(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if got := FromContext(req.Context()); got != (Presented{}) {
		t.Fatalf("FromContext without the layer = %+v, want zero", got)
	}
}
