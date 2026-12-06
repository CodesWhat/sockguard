package visibility

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func exactCapCreateBody() string {
	const prefix = `{"Name":"x","pad":"`
	const suffix = `"}`
	return prefix + strings.Repeat("a", maxCreatePreflightBodyBytes-len(prefix)-len(suffix)) + suffix
}

// A body of exactly the cap is read, not refused. Only a body past the cap
// fails closed, whether its length is declared or the body is chunked.
func TestReadCreateNamesAcceptsBodyAtExactCap(t *testing.T) {
	t.Parallel()
	body := exactCapCreateBody()
	if len(body) != maxCreatePreflightBodyBytes {
		t.Fatalf("fixture length = %d, want %d", len(body), maxCreatePreflightBodyBytes)
	}
	shapes := []struct {
		name string
		req  func() *http.Request
	}{
		{"declared length", func() *http.Request {
			return httptest.NewRequest(http.MethodPost, "/volumes/create", strings.NewReader(body))
		}},
		{"chunked", func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "/volumes/create", io.NopCloser(strings.NewReader(body)))
			r.ContentLength = -1
			return r
		}},
	}
	for _, shape := range shapes {
		t.Run(shape.name, func(t *testing.T) {
			t.Parallel()
			r := shape.req()
			names, err := readCreateNames(r)
			if err != nil {
				t.Fatalf("readCreateNames at exact cap error = %v, want nil", err)
			}
			if len(names) != 1 || names[0] != "x" {
				t.Fatalf("names = %v, want [x]", names)
			}
			restored, err := io.ReadAll(r.Body)
			if err != nil || string(restored) != body {
				t.Fatalf("restored body length = %d err = %v, want %d bytes", len(restored), err, len(body))
			}
		})
	}
}

func TestReadCreateNamesRefusesBodyOneByteOverCap(t *testing.T) {
	t.Parallel()
	body := exactCapCreateBody() + " "
	for _, declared := range []bool{true, false} {
		r := httptest.NewRequest(http.MethodPost, "/volumes/create", io.NopCloser(strings.NewReader(body)))
		r.ContentLength = -1
		if declared {
			r.ContentLength = int64(len(body))
		}
		if _, err := readCreateNames(r); !errors.Is(err, errCreateBodyTooLarge) {
			t.Fatalf("declared=%v error = %v, want errCreateBodyTooLarge", declared, err)
		}
	}
}

// A zero or negative timeout falls back to the default deadline; a positive
// one is used as given.
func TestReadCreateNamesBoundedDeadlineSelection(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		timeout time.Duration
		want    time.Duration
	}{
		{"zero uses default", 0, defaultBodyReadTimeout},
		{"negative uses default", -time.Second, defaultBodyReadTimeout},
		{"positive honored", time.Hour, time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			r := httptest.NewRequest(http.MethodPost, "/volumes/create", strings.NewReader(`{"Name":"v"}`))
			start := time.Now()
			if _, err := readCreateNamesBounded(nil, w, r, tt.timeout); err != nil {
				t.Fatalf("readCreateNamesBounded error = %v", err)
			}
			deadlines := w.recorded()
			if len(deadlines) != 2 || deadlines[0].IsZero() || !deadlines[1].IsZero() {
				t.Fatalf("deadlines = %v, want one set then cleared", deadlines)
			}
			got := deadlines[0].Sub(start)
			if got < tt.want-5*time.Second || got > tt.want+5*time.Second {
				t.Fatalf("deadline offset = %v, want about %v", got, tt.want)
			}
		})
	}
}

type failingClearRecorder struct {
	*httptest.ResponseRecorder
	calls int
}

func (f *failingClearRecorder) SetReadDeadline(t time.Time) error {
	f.calls++
	if t.IsZero() {
		return errors.New("clear refused")
	}
	return nil
}

// A deadline that cannot be cleared is logged when a logger is present and
// tolerated when none is.
func TestReadCreateNamesBoundedLogsClearFailure(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	w := &failingClearRecorder{ResponseRecorder: httptest.NewRecorder()}
	r := httptest.NewRequest(http.MethodPost, "/volumes/create", strings.NewReader(`{"Name":"v"}`))
	if _, err := readCreateNamesBounded(logger, w, r, time.Second); err != nil {
		t.Fatalf("error = %v", err)
	}
	if !strings.Contains(buf.String(), "failed to clear body read deadline") {
		t.Fatalf("log = %q, want clear-failure entry", buf.String())
	}

	w2 := &failingClearRecorder{ResponseRecorder: httptest.NewRecorder()}
	r2 := httptest.NewRequest(http.MethodPost, "/volumes/create", strings.NewReader(`{"Name":"v"}`))
	if _, err := readCreateNamesBounded(nil, w2, r2, time.Second); err != nil {
		t.Fatalf("nil logger error = %v", err)
	}
	if w2.calls != 2 {
		t.Fatalf("SetReadDeadline calls = %d, want 2", w2.calls)
	}
}
