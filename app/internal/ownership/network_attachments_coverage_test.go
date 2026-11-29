package ownership

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

func serveAttachWith(t *testing.T, fi *recordingInspector, target string, upstream http.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(upstream)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

// These tests run serially because the response buffer limit is process-wide.
func TestNetworkReadFailsClosedWhenBodyExceedsLimit(t *testing.T) {
	filter.SetResponseBodyLimit(512)
	t.Cleanup(func() { filter.SetResponseBodyLimit(0) })

	t.Run("plain overflow", func(t *testing.T) {
		rec := serveAttachWith(t, attachInspector(), "/networks/shared", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"Name":"shared","Containers":{"c-other":{"Name":"`+strings.Repeat("x", 2048)+`"}}}`)
		})
		if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "c-other") {
			t.Fatalf("status = %d body = %s, want a 502 without the upstream body", rec.Code, rec.Body.String())
		}
	})

	t.Run("compressed body inflating past the limit", func(t *testing.T) {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		_, _ = gz.Write([]byte(`{"Name":"shared","Containers":{"c-other":{"Name":"` + strings.Repeat("x", 8192) + `"}}}`))
		_ = gz.Close()
		if buf.Len() >= 512 {
			t.Fatalf("compressed fixture is %d bytes, want under the 512 byte limit", buf.Len())
		}
		rec := serveAttachWith(t, attachInspector(), "/networks/shared", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(buf.Bytes())
		})
		if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "c-other") {
			t.Fatalf("status = %d body = %s, want a 502 without the upstream body", rec.Code, rec.Body.String())
		}
	})
}

func TestNetworkReadRefusesNotModified(t *testing.T) {
	t.Parallel()
	rec := serveAttachWith(t, attachInspector(), "/networks/shared", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotModified)
	})
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 because a 304 cannot be narrowed", rec.Code)
	}
}

func TestNetworkReadPassesNoContent(t *testing.T) {
	t.Parallel()
	rec := serveAttachWith(t, attachInspector(), "/networks/shared", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("status = %d body = %q, want an empty 204", rec.Code, rec.Body.String())
	}
}

func TestNarrowNetworkAttachmentsErrorsAndMemo(t *testing.T) {
	t.Parallel()
	denyAll := func(string) (bool, error) { return false, nil }
	failing := func(string) (bool, error) { return false, errors.New("lookup failed") }

	for name, tc := range map[string]struct {
		body  string
		owned func(string) (bool, error)
	}{
		"list not decodable":      {`[1,2]`, denyAll},
		"list item attachments":   {`[{"Containers":"oops"}]`, denyAll},
		"list item lookup error":  {`[{"Containers":{"c1":{}}}]`, failing},
		"array entry lookup fail": {`{"containers":[{"id":"c1"}]}`, failing},
		"services lookup error":   {`{"Services":{"web":{}}}`, failing},
		"services not an object":  {`{"Services":"oops"}`, denyAll},
	} {
		if out, err := narrowNetworkAttachments([]byte(tc.body), tc.owned, tc.owned); err == nil {
			t.Errorf("%s: err = nil, out = %s, want a fail-closed error", name, out)
		}
	}

	// The same container named twice is looked up once.
	calls := 0
	fi := attachInspector()
	rec := serveAttachWith(t, fi, "/libpod/networks/shared/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"containers":[{"id":"c-mine"},{"ID":"c-mine"},{"Id":"c-other"}]}`)
	})
	for _, c := range fi.calls {
		if c.id == "c-mine" {
			calls++
		}
	}
	if rec.Code != http.StatusOK || calls != 1 || strings.Contains(rec.Body.String(), "c-other") {
		t.Fatalf("status = %d lookups(c-mine) = %d body = %s, want one lookup and no foreign entry", rec.Code, calls, rec.Body.String())
	}
}
