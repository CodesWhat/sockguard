package proxy

import (
	"errors"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// FuzzStopGraceFromQuery feeds stopGraceFromQuery arbitrary raw queries. The
// result decides how long the proxy waits on a stop or restart, so it has to
// stay inside [0, maxStopGrace], fall back to the default only when no
// parameter parsed, and never shrink when a larger value is added.
//
// Run with:
//
//	go test -run='^$' -fuzz='^FuzzStopGraceFromQuery$' -fuzztime=20s ./internal/proxy/
func FuzzStopGraceFromQuery(f *testing.F) {
	for _, seed := range []string{
		"", "t=5", "t=0", "t=-1", "t=3600", "t=3601", "timeout=30", "t=5&timeout=30", "T=7", "TIMEOUT=8",
		"t=abc", "t=99999999999999999999", "t=-99999999999999999999", "t=%205%20", "t=", "t=1&t=2",
		"t=1;t=2", "t=1.5", "t=+5", "other=1", "t=5&t=abc",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, rawQuery string) {
		if len(rawQuery) > 1<<12 {
			t.Skip()
		}
		grace := func(q string) time.Duration {
			req := httptest.NewRequest("POST", "http://docker/containers/x/stop", nil)
			req.URL.RawQuery = q
			return stopGraceFromQuery(req)
		}
		got := grace(rawQuery)

		if got < 0 || got > maxStopGrace {
			t.Fatalf("grace %v outside [0, %v] for %q", got, maxStopGrace, rawQuery)
		}
		if got != defaultStopGrace && got != maxStopGrace && got%time.Second != 0 {
			t.Fatalf("grace %v is not a whole number of seconds for %q", got, rawQuery)
		}

		// Independent reading of the same query: the last value of each t or
		// timeout key, clamped, and the largest across keys wins.
		values, _ := url.ParseQuery(rawQuery)
		want, found := time.Duration(0), false
		for key, vs := range values {
			if len(vs) == 0 || (!strings.EqualFold(key, "t") && !strings.EqualFold(key, "timeout")) {
				continue
			}
			n, err := strconv.ParseInt(strings.TrimSpace(vs[len(vs)-1]), 10, 64)
			if err != nil {
				if !errors.Is(err, strconv.ErrRange) {
					continue
				}
				n = -1
			}
			d := maxStopGrace
			if n >= 0 && n <= int64(maxStopGrace/time.Second) {
				d = time.Duration(n) * time.Second
			}
			if !found || d > want {
				want, found = d, true
			}
		}
		if !found {
			want = defaultStopGrace
		}
		if got != want {
			t.Fatalf("grace for %q = %v, want %v", rawQuery, got, want)
		}

		// A value that means "wait forever" always lands on the cap.
		if capped := grace(rawQuery + "&timeout=-1"); capped != maxStopGrace {
			t.Fatalf("appending timeout=-1 to %q gave %v, want %v", rawQuery, capped, maxStopGrace)
		}
		// The result is the largest of the keys, so a key that parses to one
		// second puts a floor under it.
		if floor := grace(rawQuery + "&t=1"); floor < time.Second {
			t.Fatalf("appending t=1 to %q gave %v, below one second", rawQuery, floor)
		}
	})
}
