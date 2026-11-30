package ownership

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPullStreamWriterSucceededStatusBoundaries(t *testing.T) {
	t.Parallel()
	tests := []struct {
		status int
		want   bool
	}{
		{0, false},
		{199, false},
		{http.StatusOK, true},
		{http.StatusCreated, true},
		{299, true},
		{http.StatusMultipleChoices, false},
		{http.StatusBadRequest, false},
		{http.StatusInternalServerError, false},
	}
	for _, tt := range tests {
		w := &pullStreamWriter{status: tt.status}
		if got := w.succeeded(); got != tt.want {
			t.Fatalf("succeeded() with status %d = %v, want %v", tt.status, got, tt.want)
		}
	}

	for _, flag := range []string{"failed", "unparsed"} {
		w := &pullStreamWriter{status: http.StatusOK}
		if flag == "failed" {
			w.failed = true
		} else {
			w.unparsed = true
		}
		if w.succeeded() {
			t.Fatalf("succeeded() with %s set and a 200 status = true, want false", flag)
		}
	}
}

func TestPullStreamWriterFinishPendingBoundary(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		pending      string
		oversize     bool
		wantUnparsed bool
		wantFailed   bool
	}{
		{name: "nothing pending", pending: ""},
		{name: "one blank byte pending", pending: " "},
		{name: "one unreadable byte pending", pending: "x", wantUnparsed: true},
		{name: "one readable line pending", pending: `{"error":"e"}`, wantFailed: true},
		{name: "oversize with nothing pending", pending: "", oversize: true, wantUnparsed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := &pullStreamWriter{ResponseWriter: httptest.NewRecorder(), oversize: tt.oversize}
			if tt.pending != "" {
				w.pending = []byte(tt.pending)
			}
			w.finish()
			if w.unparsed != tt.wantUnparsed || w.failed != tt.wantFailed {
				t.Fatalf("unparsed=%v failed=%v, want %v and %v", w.unparsed, w.failed, tt.wantUnparsed, tt.wantFailed)
			}
			if len(w.pending) != 0 || w.oversize {
				t.Fatalf("finish left pending=%q oversize=%v", w.pending, w.oversize)
			}
		})
	}
}

func TestPullStreamWriterScanNewlineBoundaries(t *testing.T) {
	t.Parallel()
	const errorLine = `{"error":"pull failed"}`
	tests := []struct {
		name         string
		input        string
		wantPending  string
		wantFailed   bool
		wantUnparsed bool
	}{
		{name: "ends exactly at a newline", input: errorLine + "\n", wantFailed: true},
		{name: "ends one byte before the newline", input: errorLine, wantPending: errorLine},
		{name: "ends one byte after the newline", input: errorLine + "\n{", wantPending: "{", wantFailed: true},
		{name: "lone newline", input: "\n"},
		{name: "blank lines", input: "\n\n\n"},
		{name: "malformed line ending at a newline", input: "{\n", wantUnparsed: true},
		{name: "line of exactly the limit ending at a newline", input: strings.Repeat(" ", pullStreamLineLimit) + "\n"},
		{name: "line one past the limit ending at a newline", input: strings.Repeat(" ", pullStreamLineLimit+1) + "\n", wantUnparsed: true},
		{name: "limit line without a newline stays pending", input: strings.Repeat(" ", pullStreamLineLimit), wantPending: strings.Repeat(" ", pullStreamLineLimit)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := &pullStreamWriter{ResponseWriter: httptest.NewRecorder()}
			w.scan([]byte(tt.input))
			if string(w.pending) != tt.wantPending {
				t.Fatalf("pending = %d bytes, want %d", len(w.pending), len(tt.wantPending))
			}
			if w.oversize {
				t.Fatal("oversize left set")
			}
			if w.failed != tt.wantFailed || w.unparsed != tt.wantUnparsed {
				t.Fatalf("failed=%v unparsed=%v, want %v and %v", w.failed, w.unparsed, tt.wantFailed, tt.wantUnparsed)
			}
		})
	}
}
