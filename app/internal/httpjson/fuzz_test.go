package httpjson

import (
	"bytes"
	"io"
	"net/http"
	"testing"
)

// FuzzReadResponseBody feeds the bounded response reader an arbitrary body, a
// declared Content-Length and a limit. A body within the limit is returned
// whole, one over it is refused, and nothing larger than the limit is ever
// handed back.
//
// Run with:
//
//	go test -run='^$' -fuzz='^FuzzReadResponseBody$' -fuzztime=20s ./internal/httpjson/
func FuzzReadResponseBody(f *testing.F) {
	f.Add([]byte(`{"ok":true}`), int64(11), int64(11))
	f.Add([]byte(`{"ok":true}`), int64(11), int64(10))
	f.Add([]byte(`{"ok":true}`), int64(-1), int64(11))
	f.Add([]byte(`{"ok":true}`), int64(-1), int64(10))
	f.Add([]byte(`{"ok":true}`), int64(0), int64(0))
	f.Add([]byte(``), int64(-1), int64(0))
	f.Add([]byte(`abc`), int64(100), int64(3))
	f.Add([]byte(`abc`), int64(2), int64(3))

	f.Fuzz(func(t *testing.T, body []byte, declared, limit int64) {
		if limit < 0 || limit > 1<<20 {
			t.Skip()
		}
		resp := &http.Response{ContentLength: declared, Body: io.NopCloser(bytes.NewReader(body))}
		got, err := ReadResponseBody(resp, limit)
		if err != nil {
			// A refusal is only legitimate for an oversized declared or actual body.
			if declared <= limit && int64(len(body)) <= limit {
				t.Fatalf("refused body of %d bytes (declared %d) under limit %d: %v", len(body), declared, limit, err)
			}
			if got != nil {
				t.Fatal("error returned with a body")
			}
			return
		}
		if int64(len(got)) > limit {
			t.Fatalf("returned %d bytes over limit %d", len(got), limit)
		}
		if declared > limit {
			t.Fatalf("accepted a declared length %d over limit %d", declared, limit)
		}
		if !bytes.Equal(got, body) {
			t.Fatal("body changed")
		}
		// Shrinking the limit below the body must flip to a refusal, never to a truncation.
		if len(body) > 0 {
			small := &http.Response{ContentLength: -1, Body: io.NopCloser(bytes.NewReader(body))}
			if _, err := ReadResponseBody(small, int64(len(body))-1); err == nil {
				t.Fatalf("body of %d bytes accepted under limit %d", len(body), len(body)-1)
			}
		}
	})
}
