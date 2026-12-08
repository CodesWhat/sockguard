package visibility

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
)

// Tests in this file pin security-decision survivors from the MUT-1 mutation
// triage (.planning/mut1-triage.md).

// A policy that sets only one pattern axis must judge by that axis alone: an
// axis with no patterns is not a filter that matches nothing.
func TestImageEventVisibleSingleAxisPolicies(t *testing.T) {
	t.Parallel()
	byName := mustCompile(t, nil, []string{"app*"}, nil, nil)
	byImage := mustCompile(t, nil, nil, []string{"ghcr.io/acme/*"}, nil)

	ev := func(ref string) *streamEvent {
		var e streamEvent
		if err := json.Unmarshal([]byte(dockerEvent("image", "pull", ref, map[string]string{"name": ref})), &e); err != nil {
			t.Fatal(err)
		}
		return &e
	}
	for _, tt := range []struct {
		name   string
		policy *compiledPolicy
		ref    string
		want   bool
	}{
		{"name axis only, match", byName, "ghcr.io/acme/app", true},
		{"name axis only, miss", byName, "ghcr.io/acme/db", false},
		{"image axis only, match", byImage, "ghcr.io/acme/db", true},
		{"image axis only, miss", byImage, "docker.io/other/db", false},
	} {
		if got := byImageEventVisible(tt.policy, ev(tt.ref)); got != tt.want {
			t.Errorf("%s: imageEventVisible(%q) = %v, want %v", tt.name, tt.ref, got, tt.want)
		}
	}
}

func byImageEventVisible(p *compiledPolicy, e *streamEvent) bool { return p.imageEventVisible(e) }

// Container list items are judged by only the axes the policy sets.
func TestContainerItemVisibleByPatternsSingleAxisPolicies(t *testing.T) {
	t.Parallel()
	item := json.RawMessage(`{"Names":["/web-1"],"Image":"ghcr.io/acme/web:1"}`)
	for _, tt := range []struct {
		name   string
		policy *compiledPolicy
		want   bool
	}{
		{"name only, match", mustCompile(t, nil, []string{"web-*"}, nil, nil), true},
		{"name only, miss", mustCompile(t, nil, []string{"db-*"}, nil, nil), false},
		{"image only, match", mustCompile(t, nil, nil, []string{"ghcr.io/acme/*"}, nil), true},
		{"image only, miss", mustCompile(t, nil, nil, []string{"docker.io/*"}, nil), false},
		{"network only, hidden without it", mustCompile(t, nil, nil, nil, []string{"frontend"}), false},
	} {
		got, err := containerItemVisibleByPatterns(item, tt.policy)
		if err != nil || got != tt.want {
			t.Errorf("%s: containerItemVisibleByPatterns = %v, %v, want %v", tt.name, got, err, tt.want)
		}
	}
	withNet := json.RawMessage(`{"Names":["/web-1"],"Image":"x","NetworkSettings":{"Networks":{"frontend":{}}}}`)
	got, err := containerItemVisibleByPatterns(withNet, mustCompile(t, nil, nil, nil, []string{"frontend"}))
	if err != nil || !got {
		t.Errorf("network only, attached: got %v, %v, want visible", got, err)
	}
}

// Only the four container and image list endpoints are buffered for pattern
// filtering.
func TestNeedsPatternResponseFilterPaths(t *testing.T) {
	t.Parallel()
	for path, want := range map[string]bool{
		"/containers/json":               true,
		"/images/json":                   true,
		libpodPrefix + "containers/json": true,
		libpodPrefix + "images/json":     true,
		"/networks":                      false,
		"/containers/abc/json":           false,
		libpodPrefix + "networks/json":   false,
		"/volumes":                       false,
	} {
		if got := needsPatternResponseFilter(path); got != want {
			t.Errorf("needsPatternResponseFilter(%q) = %v, want %v", path, got, want)
		}
	}
}

// Interim 1xx responses pass through without ending the header phase, so the
// final 200 is still filtered. 101 is a final status.
func TestEventFilterWriterInformationalStatusDoesNotEndHeaderPhase(t *testing.T) {
	t.Parallel()
	policy := mustCompile(t, nil, []string{"web-*"}, nil, nil)
	keep := dockerEvent("container", "start", "c1", map[string]string{"name": "web-1"})
	drop := dockerEvent("container", "start", "c2", map[string]string{"name": "db-1"})

	rec := &statusLogRecorder{flushRecorder: newFlushRecorder()}
	fw := newTestEventWriter(rec, policy, 4096)
	fw.WriteHeader(http.StatusContinue)
	fw.WriteHeader(http.StatusOK)
	if _, err := fw.Write([]byte(drop + "\n" + keep + "\n")); err != nil {
		t.Fatalf("Write = %v", err)
	}
	fw.finish()
	if got, want := rec.codes, []int{http.StatusContinue, http.StatusOK}; len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("status codes = %v, want %v", got, want)
	}
	if got := rec.bodyString(); got != keep+"\n" {
		t.Fatalf("body = %q, want only the visible event", got)
	}

	rec = &statusLogRecorder{flushRecorder: newFlushRecorder()}
	fw = newTestEventWriter(rec, policy, 4096)
	fw.WriteHeader(http.StatusSwitchingProtocols)
	fw.WriteHeader(http.StatusOK)
	if len(rec.codes) != 1 || rec.codes[0] != http.StatusSwitchingProtocols {
		t.Fatalf("status codes after 101 then 200 = %v, want only the 101 (a final status)", rec.codes)
	}
}

type statusLogRecorder struct {
	*flushRecorder
	codes []int
}

func (s *statusLogRecorder) WriteHeader(code int) {
	s.codes = append(s.codes, code)
	s.flushRecorder.WriteHeader(code)
}

// A record may be exactly maxLine bytes; one byte more ends the stream. The
// bound applies to a complete record, to a partial record held across writes,
// and a stream that ends reports how many bytes were consumed.
func TestEventFilterWriterRecordBoundIsInclusive(t *testing.T) {
	t.Parallel()
	policy := mustCompile(t, nil, []string{"web-*"}, nil, nil)
	keep := dockerEvent("container", "start", "c1", map[string]string{"name": "web-1"})
	n := len(keep)

	t.Run("complete record at the bound", func(t *testing.T) {
		t.Parallel()
		rec := newFlushRecorder()
		fw := newTestEventWriter(rec, policy, n)
		fw.WriteHeader(http.StatusOK)
		if _, err := fw.Write([]byte(keep + "\n")); err != nil {
			t.Fatalf("Write = %v, want the record accepted", err)
		}
		if rec.bodyString() != keep+"\n" {
			t.Fatalf("body = %q", rec.bodyString())
		}
	})
	t.Run("complete record one past the bound", func(t *testing.T) {
		t.Parallel()
		fw := newTestEventWriter(newFlushRecorder(), policy, n-1)
		fw.WriteHeader(http.StatusOK)
		if _, err := fw.Write([]byte(keep + "\n")); !errors.Is(err, errEventStreamEnded) {
			t.Fatalf("Write = %v, want errEventStreamEnded", err)
		}
	})
	t.Run("partial record at the bound", func(t *testing.T) {
		t.Parallel()
		rec := newFlushRecorder()
		fw := newTestEventWriter(rec, policy, n)
		fw.WriteHeader(http.StatusOK)
		if _, err := fw.Write([]byte(keep)); err != nil {
			t.Fatalf("Write of an unterminated record at the bound = %v, want it held", err)
		}
		if _, err := fw.Write([]byte("\n")); err != nil {
			t.Fatalf("Write of the terminator = %v", err)
		}
		if rec.bodyString() != keep+"\n" {
			t.Fatalf("body = %q", rec.bodyString())
		}
	})
	t.Run("partial record one past the bound", func(t *testing.T) {
		t.Parallel()
		fw := newTestEventWriter(newFlushRecorder(), policy, n-1)
		fw.WriteHeader(http.StatusOK)
		if _, err := fw.Write([]byte(keep)); !errors.Is(err, errEventStreamEnded) {
			t.Fatalf("Write = %v, want errEventStreamEnded", err)
		}
	})
	t.Run("record completed across writes at the bound", func(t *testing.T) {
		t.Parallel()
		rec := newFlushRecorder()
		fw := newTestEventWriter(rec, policy, n)
		fw.WriteHeader(http.StatusOK)
		if _, err := fw.Write([]byte(keep[:10])); err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write([]byte(keep[10:] + "\n")); err != nil {
			t.Fatalf("Write completing a record at the bound = %v", err)
		}
		if rec.bodyString() != keep+"\n" {
			t.Fatalf("body = %q", rec.bodyString())
		}
	})
	t.Run("record completed across writes one past the bound", func(t *testing.T) {
		t.Parallel()
		fw := newTestEventWriter(newFlushRecorder(), policy, n-1)
		fw.WriteHeader(http.StatusOK)
		if _, err := fw.Write([]byte(keep[:10])); err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write([]byte(keep[10:] + "\n")); !errors.Is(err, errEventStreamEnded) {
			t.Fatalf("Write = %v, want errEventStreamEnded", err)
		}
	})
	t.Run("consumed count stops at the bad record", func(t *testing.T) {
		t.Parallel()
		fw := newTestEventWriter(newFlushRecorder(), policy, 4096)
		fw.WriteHeader(http.StatusOK)
		in := keep + "\n" + strings.Repeat("a", 5000)
		got, err := fw.Write([]byte(in))
		if !errors.Is(err, errEventStreamEnded) || got != len(keep)+1 {
			t.Fatalf("Write = %d, %v, want %d consumed and errEventStreamEnded", got, err, len(keep)+1)
		}
	})
}
