package visibility

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

// dockerEvent builds one dockerd event record.
func dockerEvent(typ, action, id string, attrs map[string]string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `{"status":%q,"id":%q,"Type":%q,"Action":%q,"Actor":{"ID":%q,"Attributes":{`, action, id, typ, action, id)
	first := true
	for k, v := range attrs {
		if !first {
			b.WriteByte(',')
		}
		first = false
		fmt.Fprintf(&b, "%q:%q", k, v)
	}
	b.WriteString(`}},"scope":"local","time":1,"timeNano":1}`)
	return b.String()
}

func mustCompile(t *testing.T, labels, names, images, networks []string) *compiledPolicy {
	t.Helper()
	p, err := compilePolicy(labels, names, images, networks)
	if err != nil {
		t.Fatalf("compilePolicy: %v", err)
	}
	return &p
}

func TestEventVisible(t *testing.T) {
	t.Parallel()
	byName := mustCompile(t, nil, []string{"web-*"}, nil, nil)
	byImage := mustCompile(t, nil, nil, []string{"ghcr.io/acme/*"}, nil)
	byBoth := mustCompile(t, []string{"env=prod"}, []string{"web-*"}, []string{"ghcr.io/acme/*"}, nil)
	byNet := mustCompile(t, nil, nil, nil, []string{"proxy"})
	netAndName := mustCompile(t, nil, []string{"web-*"}, nil, []string{"proxy"})

	tests := []struct {
		name   string
		policy *compiledPolicy
		event  string
		want   bool
	}{
		{"container name match", byName, dockerEvent("container", "start", "c1", map[string]string{"name": "web-1", "image": "nginx"}), true},
		{"container name miss", byName, dockerEvent("container", "start", "c1", map[string]string{"name": "db-1", "image": "nginx"}), false},
		{"container name missing fails closed", byName, dockerEvent("container", "start", "c1", map[string]string{"image": "nginx"}), false},
		{"container name with leading slash", byName, dockerEvent("container", "start", "c1", map[string]string{"name": "/web-1"}), true},
		{"container image match", byImage, dockerEvent("container", "die", "c1", map[string]string{"name": "x", "image": "ghcr.io/acme/app:1"}), true},
		{"container image miss", byImage, dockerEvent("container", "die", "c1", map[string]string{"name": "x", "image": "nginx"}), false},
		{"container image missing fails closed", byImage, dockerEvent("container", "die", "c1", map[string]string{"name": "x"}), false},
		{"container both axes ANDed, name fails", byBoth, dockerEvent("container", "start", "c1", map[string]string{"name": "db", "image": "ghcr.io/acme/app"}), false},
		{"container both axes ANDed, image fails", byBoth, dockerEvent("container", "start", "c1", map[string]string{"name": "web-1", "image": "nginx"}), false},
		{"container both axes pass", byBoth, dockerEvent("container", "start", "c1", map[string]string{"name": "web-1", "image": "ghcr.io/acme/app"}), true},
		{"container type is case-insensitive", byName, strings.Replace(dockerEvent("container", "start", "c1", map[string]string{"name": "db"}), `"Type":"container"`, `"Type":"Container"`, 1), false},
		{"container events cannot satisfy a network axis", byNet, dockerEvent("container", "start", "c1", map[string]string{"name": "web-1"}), false},
		{"network axis withholds container events even when the name matches", netAndName, dockerEvent("container", "start", "c1", map[string]string{"name": "web-1"}), false},
		{"network create listed", byNet, dockerEvent("network", "create", "n1", map[string]string{"name": "proxy", "type": "bridge"}), true},
		{"network connect names a container and is withheld", byNet, dockerEvent("network", "connect", "n1", map[string]string{"name": "proxy", "container": "c1", "type": "bridge"}), false},
		{"network disconnect names a container and is withheld", byName, dockerEvent("network", "disconnect", "n1", map[string]string{"name": "proxy", "container": "c1"}), false},
		{"network connect is withheld on the action alone", byName, dockerEvent("network", "connect", "n1", map[string]string{"name": "proxy"}), false},
		{"legacy status-only network connect is withheld", byName, `{"Type":"network","status":"connect","Actor":{"Attributes":{"name":"proxy"}}}`, false},
		{"podman network create listed", byNet, dockerEvent("network", "create", "n1", map[string]string{"name": "", "network": "proxy", "driver": "bridge"}), true},
		{"podman network create unlisted", byNet, dockerEvent("network", "create", "n1", map[string]string{"name": "", "network": "backend", "driver": "bridge"}), false},
		{"podman network connect names a container", byNet, dockerEvent("network", "connect", "c1", map[string]string{"name": "web", "network": "proxy"}), false},
		{"podman network event with an unknown action still names a container by shape", byName, dockerEvent("network", "weird", "c1", map[string]string{"name": "web", "network": "proxy"}), false},
		{"volume mount names a container", byName, dockerEvent("volume", "mount", "v1", map[string]string{"container": "c1", "driver": "local"}), false},
		{"volume mount without attributes is withheld", byName, dockerEvent("volume", "mount", "v1", nil), false},
		{"volume unmount is withheld", byName, dockerEvent("volume", "unmount", "v1", nil), false},
		{"volume create passes", byName, dockerEvent("volume", "create", "v1", map[string]string{"driver": "local"}), true},
		{"network event not listed", byNet, dockerEvent("network", "create", "n1", map[string]string{"name": "backend"}), false},
		{"network event name is exact and case-sensitive", byNet, dockerEvent("network", "create", "n1", map[string]string{"name": "Proxy"}), false},
		{"network event without a name fails closed", byNet, dockerEvent("network", "create", "n1", nil), false},
		{"network event passes without a network axis", byName, dockerEvent("network", "create", "n1", map[string]string{"name": "anything"}), true},
		{"image event name glob on the short name", byName, dockerEvent("image", "pull", "web-img", map[string]string{"name": "ghcr.io/acme/web-app:1"}), true},
		{"image event name glob miss", byName, dockerEvent("image", "pull", "x", map[string]string{"name": "ghcr.io/acme/db:1"}), false},
		{"image event image glob on the full reference", byImage, dockerEvent("image", "pull", "x", map[string]string{"name": "ghcr.io/acme/app:1"}), true},
		{"image event image glob miss", byImage, dockerEvent("image", "pull", "x", map[string]string{"name": "docker.io/library/nginx"}), false},
		{"image event named only by ID matches no glob", byImage, dockerEvent("image", "delete", "sha256:abc", nil), false},
		{"image event falls back to the actor ID", byImage, dockerEvent("image", "delete", "ghcr.io/acme/app:2", nil), true},
		{"image event with nothing to judge fails closed", byImage, `{"Type":"image","Actor":{}}`, false},
		{"image event passes a network-only policy", byNet, dockerEvent("image", "pull", "x", map[string]string{"name": "nginx"}), true},
		{"volume events are untouched", byBoth, dockerEvent("volume", "create", "v1", map[string]string{"driver": "local"}), true},
		{"daemon events are untouched", byNet, dockerEvent("daemon", "reload", "d", nil), true},
		{"unknown type is untouched", byBoth, dockerEvent("plugin", "enable", "p", nil), true},
		{"missing type fails closed", byName, `{"status":"start","id":"c1","from":"nginx"}`, false},
		{"libpod container shape", byBoth, `{"Type":"container","Status":"start","Name":"web-1","Image":"ghcr.io/acme/app:1","ID":"c1"}`, true},
		{"libpod container shape misses", byBoth, `{"Type":"container","Status":"start","Name":"db","Image":"ghcr.io/acme/app:1","ID":"c1"}`, false},
		{"libpod label map cannot hide the real name", byName, `{"Type":"container","Name":"web-1","Attributes":{"name":"db"}}`, true},
		{"libpod label map cannot spoof the name", byName, `{"Type":"container","Name":"db","Attributes":{"name":"web-1"}}`, false},
		{"libpod label map cannot spoof the image", byImage, `{"Type":"container","Name":"web-1","Image":"docker.io/library/nginx","Attributes":{"image":"ghcr.io/acme/app:1"}}`, false},
		{"libpod label map alone supplies no name", byName, `{"Type":"container","Attributes":{"name":"web-1"}}`, false},
		{"libpod label map alone supplies no image", byImage, `{"Type":"container","Attributes":{"image":"ghcr.io/acme/app:1"}}`, false},
		{"libpod network label map cannot spoof the name", byNet, `{"Type":"network","Name":"backend","Attributes":{"name":"proxy"}}`, false},
		{"libpod image label map cannot spoof the name", byName, `{"Type":"image","Name":"ghcr.io/acme/db:1","Attributes":{"name":"ghcr.io/acme/web-app:1"}}`, false},
		{"libpod network shape", byNet, `{"Type":"network","Name":"proxy","Status":"create"}`, true},
		{"libpod network shape miss", byNet, `{"Type":"network","Name":"backend","Status":"create"}`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ev, err := decodeStreamEvent([]byte(tc.event))
			if err != nil {
				t.Fatalf("decodeStreamEvent(%s): %v", tc.event, err)
			}
			if got := tc.policy.eventVisible(ev); got != tc.want {
				t.Fatalf("eventVisible(%s) = %v, want %v", tc.event, got, tc.want)
			}
		})
	}
}

// A label named like an attribute the daemon stamps cannot change the verdict:
// the real value overwrites it before the event is emitted, so the record the
// filter sees carries the real name. This pins that the filter reads the
// attribute rather than anything else in the record.
func TestEventVisibleReadsActorAttributesNotTopLevelFields(t *testing.T) {
	t.Parallel()
	p := mustCompile(t, nil, []string{"web-*"}, nil, nil)
	ev, err := decodeStreamEvent([]byte(`{"Type":"container","from":"web-1","id":"web-1","status":"web-1","Actor":{"ID":"web-1","Attributes":{"name":"db"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if p.eventVisible(ev) {
		t.Fatal("event named db was admitted on the strength of other fields")
	}
}

func TestDecodeStreamEventErrors(t *testing.T) {
	t.Parallel()
	for _, record := range []string{
		``, `null`, `[]`, `"str"`, `42`, `{`, `{"Type":"container"} trailing`, `{"Type":1}`,
		`{"Type":"container","Actor":{"Attributes":{"name":1}}}`,
		`{"Type":"container","Actor":[]}`,
	} {
		if _, err := decodeStreamEvent([]byte(record)); err == nil {
			t.Errorf("decodeStreamEvent(%q) succeeded, want error", record)
		}
	}
}

// flushRecorder records every write and flush, in order, so a test can see
// that each event is flushed on its own.
type flushRecorder struct {
	header http.Header
	status int
	mu     sync.Mutex
	log    []string
	body   strings.Builder
	// failWrite, when set, is returned from every Write.
	failWrite error
	// failFlush, when set, is returned from every Flush.
	failFlush error
}

func newFlushRecorder() *flushRecorder { return &flushRecorder{header: http.Header{}} }

func (f *flushRecorder) Header() http.Header { return f.header }
func (f *flushRecorder) WriteHeader(code int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.status == 0 {
		f.status = code
	}
}
func (f *flushRecorder) Write(b []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failWrite != nil {
		return 0, f.failWrite
	}
	if f.status == 0 {
		f.status = http.StatusOK
	}
	f.log = append(f.log, "write")
	f.body.Write(b)
	return len(b), nil
}
func (f *flushRecorder) FlushError() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failFlush != nil {
		return f.failFlush
	}
	f.log = append(f.log, "flush")
	return nil
}

func (f *flushRecorder) bodyString() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.body.String()
}

func eventTestRequest() *http.Request {
	return httptest.NewRequest(http.MethodGet, "/events", nil)
}

func newTestEventWriter(w http.ResponseWriter, policy *compiledPolicy, maxLine int) *eventFilterWriter {
	return newEventFilterWriter(slog.New(slog.NewTextHandler(io.Discard, nil)), w, eventTestRequest(), policy, nil, maxLine)
}

func TestEventFilterWriterDropsAndFlushesPerEvent(t *testing.T) {
	t.Parallel()
	policy := mustCompile(t, nil, []string{"web-*"}, nil, nil)
	rec := newFlushRecorder()
	rec.header.Set("Content-Length", "999")
	rec.header.Set("ETag", `"x"`)
	fw := newTestEventWriter(rec, policy, 4096)

	keep1 := dockerEvent("container", "start", "c1", map[string]string{"name": "web-1"})
	drop := dockerEvent("container", "start", "c2", map[string]string{"name": "db-1"})
	keep2 := dockerEvent("container", "die", "c1", map[string]string{"name": "web-1"})

	fw.WriteHeader(http.StatusOK)
	// Two events and a half in one Write, the rest in another.
	chunk := keep1 + "\n" + drop + "\n" + keep2[:20]
	if n, err := fw.Write([]byte(chunk)); err != nil || n != len(chunk) {
		t.Fatalf("Write = %d, %v; want %d, nil", n, err, len(chunk))
	}
	rest := keep2[20:] + "\n"
	if n, err := fw.Write([]byte(rest)); err != nil || n != len(rest) {
		t.Fatalf("Write = %d, %v; want %d, nil", n, err, len(rest))
	}
	fw.finish()

	if got, want := rec.bodyString(), keep1+"\n"+keep2+"\n"; got != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
	if got, want := strings.Join(rec.log, ","), "write,flush,write,flush"; got != want {
		t.Fatalf("calls = %s, want one flush after each forwarded event (%s)", got, want)
	}
	if rec.header.Get("Content-Length") != "" || rec.header.Get("ETag") != "" {
		t.Fatalf("representation headers survived: %v", rec.header)
	}
}

func TestEventFilterWriterEndsStreamOnBadRecords(t *testing.T) {
	t.Parallel()
	policy := mustCompile(t, nil, []string{"web-*"}, nil, nil)
	keep := dockerEvent("container", "start", "c1", map[string]string{"name": "web-1"})

	tests := []struct {
		name     string
		maxLine  int
		input    string
		wantBody string
	}{
		{"malformed record after a good one", 4096, keep + "\n{not json}\n" + keep + "\n", keep + "\n"},
		{"non-object record", 4096, "[1,2]\n" + keep + "\n", ""},
		{"oversized complete record", 64, keep + "\n", ""},
		{"oversized partial record without a newline", 64, strings.Repeat("a", 200), ""},
		{"oversized across writes", 64, strings.Repeat("a", 40) + "|" + strings.Repeat("b", 40), ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec := newFlushRecorder()
			fw := newTestEventWriter(rec, policy, tc.maxLine)
			fw.WriteHeader(http.StatusOK)
			var err error
			for _, part := range strings.Split(tc.input, "|") {
				if _, err = fw.Write([]byte(part)); err != nil {
					break
				}
			}
			if !errors.Is(err, errEventStreamEnded) {
				t.Fatalf("Write error = %v, want errEventStreamEnded", err)
			}
			if got := rec.bodyString(); got != tc.wantBody {
				t.Fatalf("body = %q, want %q", got, tc.wantBody)
			}
			// The stream stays ended: nothing more is forwarded.
			if n, err := fw.Write([]byte(keep + "\n")); !errors.Is(err, errEventStreamEnded) || n != 0 {
				t.Fatalf("Write after end = %d, %v; want 0, errEventStreamEnded", n, err)
			}
			if err := fw.FlushError(); !errors.Is(err, errEventStreamEnded) {
				t.Fatalf("FlushError after end = %v, want errEventStreamEnded", err)
			}
			if got := rec.bodyString(); got != tc.wantBody {
				t.Fatalf("body after end = %q, want %q", got, tc.wantBody)
			}
		})
	}
}

func TestEventFilterWriterSkipsBlankLinesAndAcceptsCRLF(t *testing.T) {
	t.Parallel()
	policy := mustCompile(t, nil, []string{"web-*"}, nil, nil)
	rec := newFlushRecorder()
	fw := newTestEventWriter(rec, policy, 4096)
	keep := dockerEvent("container", "start", "c1", map[string]string{"name": "web-1"})
	if _, err := fw.Write([]byte("\n  \n" + keep + "\r\n\n")); err != nil {
		t.Fatal(err)
	}
	if got, want := rec.bodyString(), keep+"\n"; got != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
}

func TestEventFilterWriterFinishHandlesUnterminatedRecord(t *testing.T) {
	t.Parallel()
	policy := mustCompile(t, nil, []string{"web-*"}, nil, nil)
	keep := dockerEvent("container", "start", "c1", map[string]string{"name": "web-1"})

	t.Run("valid last record is judged like any other", func(t *testing.T) {
		t.Parallel()
		rec := newFlushRecorder()
		fw := newTestEventWriter(rec, policy, 4096)
		if _, err := fw.Write([]byte(keep)); err != nil {
			t.Fatal(err)
		}
		if rec.bodyString() != "" {
			t.Fatal("an unterminated record was forwarded before the stream ended")
		}
		fw.finish()
		if got, want := rec.bodyString(), keep+"\n"; got != want {
			t.Fatalf("body = %q, want %q", got, want)
		}
	})
	t.Run("truncated last record is not forwarded", func(t *testing.T) {
		t.Parallel()
		rec := newFlushRecorder()
		fw := newTestEventWriter(rec, policy, 4096)
		if _, err := fw.Write([]byte(keep[:30])); err != nil {
			t.Fatal(err)
		}
		fw.finish()
		if rec.bodyString() != "" {
			t.Fatalf("body = %q, want nothing", rec.bodyString())
		}
	})
	t.Run("nothing buffered", func(t *testing.T) {
		t.Parallel()
		rec := newFlushRecorder()
		fw := newTestEventWriter(rec, policy, 4096)
		fw.WriteHeader(http.StatusOK)
		fw.finish()
		if rec.bodyString() != "" {
			t.Fatalf("body = %q, want nothing", rec.bodyString())
		}
	})
	t.Run("not a filtered stream", func(t *testing.T) {
		t.Parallel()
		rec := newFlushRecorder()
		fw := newTestEventWriter(rec, policy, 4096)
		fw.WriteHeader(http.StatusBadRequest)
		fw.finish()
	})
}

func TestEventFilterWriterPassesErrorResponsesThrough(t *testing.T) {
	t.Parallel()
	policy := mustCompile(t, nil, []string{"web-*"}, nil, nil)
	rec := newFlushRecorder()
	fw := newTestEventWriter(rec, policy, 16)
	fw.WriteHeader(http.StatusBadRequest)
	// Longer than maxLine and not an event: an error body is not filtered.
	body := `{"message":"invalid filter, a very long explanation indeed"}` + "\n"
	if _, err := fw.Write([]byte(body)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if rec.status != http.StatusBadRequest || rec.bodyString() != body {
		t.Fatalf("status = %d body = %q, want the daemon's error untouched", rec.status, rec.bodyString())
	}
}

func TestEventFilterWriterSecondWriteHeaderIgnoredAndInformationalForwarded(t *testing.T) {
	t.Parallel()
	policy := mustCompile(t, nil, []string{"web-*"}, nil, nil)
	rec := newFlushRecorder()
	fw := newTestEventWriter(rec, policy, 4096)
	fw.WriteHeader(http.StatusEarlyHints)
	if rec.status != http.StatusEarlyHints {
		t.Fatalf("status = %d, want the 103 forwarded", rec.status)
	}
	rec.status = 0
	fw.WriteHeader(http.StatusOK)
	fw.WriteHeader(http.StatusTeapot)
	if rec.status != http.StatusOK {
		t.Fatalf("status = %d, want the first final status to stick", rec.status)
	}
}

func TestEventFilterWriterRefusesEncodedStream(t *testing.T) {
	t.Parallel()
	policy := mustCompile(t, nil, []string{"web-*"}, nil, nil)
	for _, enc := range []string{"gzip", "br"} {
		t.Run(enc, func(t *testing.T) {
			t.Parallel()
			rec := httptest.NewRecorder()
			fw := newTestEventWriter(rec, policy, 4096)
			fw.Header().Set("Content-Encoding", enc)
			fw.WriteHeader(http.StatusOK)
			if rec.Code != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502", rec.Code)
			}
			if rec.Header().Get("Content-Encoding") != "" {
				t.Fatal("Content-Encoding survived on the refusal")
			}
			if n, err := fw.Write([]byte("\x1f\x8b")); !errors.Is(err, errEventStreamEnded) || n != 0 {
				t.Fatalf("Write = %d, %v; want 0, errEventStreamEnded", n, err)
			}
		})
	}
	t.Run("identity is not an encoding", func(t *testing.T) {
		t.Parallel()
		rec := newFlushRecorder()
		fw := newTestEventWriter(rec, policy, 4096)
		fw.Header().Set("Content-Encoding", "Identity")
		fw.WriteHeader(http.StatusOK)
		if rec.status != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.status)
		}
	})
}

func TestEventFilterWriterImplicitHeaderAndFlush(t *testing.T) {
	t.Parallel()
	policy := mustCompile(t, nil, []string{"web-*"}, nil, nil)
	keep := dockerEvent("container", "start", "c1", map[string]string{"name": "web-1"})

	t.Run("Write without WriteHeader is a 200 stream", func(t *testing.T) {
		t.Parallel()
		rec := newFlushRecorder()
		rec.header.Set("Content-Length", "5")
		fw := newTestEventWriter(rec, policy, 4096)
		if _, err := fw.Write([]byte(keep + "\n")); err != nil {
			t.Fatal(err)
		}
		if rec.header.Get("Content-Length") != "" || rec.bodyString() != keep+"\n" {
			t.Fatalf("header = %v body = %q", rec.header, rec.bodyString())
		}
	})
	t.Run("Flush before the header commits through the same path", func(t *testing.T) {
		t.Parallel()
		rec := newFlushRecorder()
		rec.header.Set("Content-Length", "5")
		fw := newTestEventWriter(rec, policy, 4096)
		fw.Flush()
		if rec.status != http.StatusOK || rec.header.Get("Content-Length") != "" {
			t.Fatalf("status = %d header = %v", rec.status, rec.header)
		}
	})
	t.Run("a writer that cannot flush still streams", func(t *testing.T) {
		t.Parallel()
		rec := newFlushRecorder()
		rec.failFlush = http.ErrNotSupported
		fw := newTestEventWriter(rec, policy, 4096)
		if _, err := fw.Write([]byte(keep + "\n")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if rec.bodyString() != keep+"\n" {
			t.Fatalf("body = %q", rec.bodyString())
		}
	})
}

func TestEventFilterWriterClientGone(t *testing.T) {
	t.Parallel()
	policy := mustCompile(t, nil, []string{"web-*"}, nil, nil)
	keep := dockerEvent("container", "start", "c1", map[string]string{"name": "web-1"})
	gone := errors.New("broken pipe")

	t.Run("write error ends the stream", func(t *testing.T) {
		t.Parallel()
		rec := newFlushRecorder()
		rec.failWrite = gone
		fw := newTestEventWriter(rec, policy, 4096)
		if _, err := fw.Write([]byte(keep + "\n")); !errors.Is(err, gone) {
			t.Fatalf("Write error = %v, want %v", err, gone)
		}
		if _, err := fw.Write([]byte(keep + "\n")); !errors.Is(err, gone) {
			t.Fatalf("second Write error = %v, want the sticky %v", err, gone)
		}
	})
	t.Run("flush error ends the stream", func(t *testing.T) {
		t.Parallel()
		rec := newFlushRecorder()
		rec.failFlush = gone
		fw := newTestEventWriter(rec, policy, 4096)
		if _, err := fw.Write([]byte(keep + "\n")); !errors.Is(err, gone) {
			t.Fatalf("Write error = %v, want %v", err, gone)
		}
	})
	t.Run("canceled request ends the stream even when every event is dropped", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		req := eventTestRequest().WithContext(ctx)
		rec := newFlushRecorder()
		fw := newEventFilterWriter(nil, rec, req, policy, nil, 4096)
		fw.WriteHeader(http.StatusOK)
		cancel()
		if n, err := fw.Write([]byte(dockerEvent("container", "start", "c2", map[string]string{"name": "db"}) + "\n")); !errors.Is(err, context.Canceled) || n != 0 {
			t.Fatalf("Write = %d, %v; want 0, context.Canceled", n, err)
		}
	})
}

// A nil logger is allowed: the access-log stamp is still made.
func TestEventFilterWriterNilLogger(t *testing.T) {
	t.Parallel()
	policy := mustCompile(t, nil, []string{"web-*"}, nil, nil)
	fw := newEventFilterWriter(nil, newFlushRecorder(), eventTestRequest(), policy, nil, 4096)
	if _, err := fw.Write([]byte("garbage\n")); !errors.Is(err, errEventStreamEnded) {
		t.Fatalf("Write error = %v, want errEventStreamEnded", err)
	}
}

func TestServeFilteredEventsLeavesUnscopedRequestsAlone(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		method string
		policy *compiledPolicy
	}{
		{"no pattern axes", http.MethodGet, mustCompile(t, []string{"env=prod"}, nil, nil, nil)},
		{"HEAD", http.MethodHead, mustCompile(t, nil, []string{"web-*"}, nil, nil)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var sawWriter http.ResponseWriter
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sawWriter = w
				w.WriteHeader(http.StatusNoContent)
			})
			rec := httptest.NewRecorder()
			serveFilteredEvents(nil, next, rec, httptest.NewRequest(tc.method, "/events", nil), tc.policy, nil)
			if sawWriter != http.ResponseWriter(rec) {
				t.Fatalf("handler saw %T, want the original writer", sawWriter)
			}
		})
	}
}

// The filter has no Unwrap or Hijack, so nothing reaches the connection past it.
func TestEventFilterWriterExposesNoUnderlyingWriter(t *testing.T) {
	t.Parallel()
	fw := newTestEventWriter(httptest.NewRecorder(), mustCompile(t, nil, []string{"web-*"}, nil, nil), 4096)
	if _, ok := any(fw).(interface{ Unwrap() http.ResponseWriter }); ok {
		t.Fatal("eventFilterWriter exposes Unwrap")
	}
	if _, ok := any(fw).(http.Hijacker); ok {
		t.Fatal("eventFilterWriter exposes Hijack")
	}
	if _, _, err := http.NewResponseController(fw).Hijack(); !errors.Is(err, http.ErrNotSupported) {
		t.Fatalf("Hijack error = %v, want http.ErrNotSupported", err)
	}
}

// ---- end-to-end through the middleware ----

// streamingUpstream is the daemon: it writes every record it is given as an
// NDJSON event stream, flushing after each.
func streamingUpstream(records ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		for _, rec := range records {
			_, _ = io.WriteString(w, rec+"\n")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		}
	})
}

func readLines(t *testing.T, body io.Reader) []string {
	t.Helper()
	var lines []string
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	return lines
}

func TestEventStreamMiddlewareFiltersByAxes(t *testing.T) {
	t.Parallel()
	web := dockerEvent("container", "start", "c1", map[string]string{"name": "web-1", "image": "ghcr.io/acme/web"})
	db := dockerEvent("container", "start", "c2", map[string]string{"name": "db-1", "image": "ghcr.io/acme/web"})
	other := dockerEvent("container", "start", "c3", map[string]string{"name": "web-2", "image": "nginx"})
	netProxy := dockerEvent("network", "create", "n1", map[string]string{"name": "proxy"})
	netOther := dockerEvent("network", "create", "n2", map[string]string{"name": "backend"})
	netConnect := dockerEvent("network", "connect", "n1", map[string]string{"name": "proxy", "container": "c1"})
	vol := dockerEvent("volume", "create", "v1", map[string]string{"driver": "local"})
	all := []string{web, db, other, netProxy, netOther, netConnect, vol}

	tests := []struct {
		name   string
		opts   Options
		path   string
		want   []string
		header string
	}{
		{"name axis only", Options{NamePatterns: []string{"web-*"}}, "/v1.53/events", []string{web, other, netProxy, netOther, vol}, ""},
		{"selector and name and image axes (the mixed policy)", Options{
			VisibleResourceLabels: []string{"env=prod"}, NamePatterns: []string{"web-*"}, ImagePatterns: []string{"ghcr.io/acme/*"},
		}, "/events", []string{web, netProxy, netOther, vol}, ""},
		{"network axis keeps listed networks and withholds containers", Options{Networks: []string{"proxy"}}, "/events", []string{netProxy, vol}, ""},
		{"no pattern axes forwards everything", Options{VisibleResourceLabels: []string{"env=prod"}}, "/events", all, ""},
		{"profile adds an axis to the default", Options{
			VisibleResourceLabels: []string{"env=prod"},
			Profiles:              map[string]Policy{"p": {NamePatterns: []string{"web-*"}}},
			ResolveProfile:        func(*http.Request) (string, bool) { return "p", true },
		}, "/events", []string{web, other, netProxy, netOther, vol}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			handler := middlewareWithDeps(podmanEventsTestLogger(), tc.opts, visibilityDeps{})(streamingUpstream(all...))
			srv := httptest.NewServer(handler)
			defer srv.Close()
			resp, err := http.Get(srv.URL + tc.path)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d", resp.StatusCode)
			}
			got := readLines(t, resp.Body)
			if strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
				t.Fatalf("events =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
		})
	}
}

func TestEventStreamMiddlewareOnPodman(t *testing.T) {
	t.Parallel()
	web := dockerEvent("container", "start", "c1", map[string]string{"name": "web-1", "com.sockguard.visible": "true"})
	db := dockerEvent("container", "start", "c2", map[string]string{"name": "db-1", "com.sockguard.visible": "true"})
	libpodWeb := `{"Type":"container","Status":"start","Name":"web-1","ID":"c1","Actor":{"Attributes":{"com.sockguard.visible":"true"}}}`
	libpodDB := `{"Type":"container","Status":"start","Name":"db-1","ID":"c2","Actor":{"Attributes":{"com.sockguard.visible":"true"}}}`
	both := dockerEvent("container", "start", "c1", map[string]string{"name": "web-1", "a": "1", "b": "2"})
	onlyA := dockerEvent("container", "start", "c2", map[string]string{"name": "web-2", "a": "1"})
	onlyB := dockerEvent("container", "start", "c3", map[string]string{"name": "web-3", "b": "2"})
	netCreate := dockerEvent("network", "create", "n1", map[string]string{"name": "", "network": "proxy", "driver": "bridge", "a": "1", "b": "2"})
	bothAgain := dockerEvent("container", "die", "c1", map[string]string{"name": "web-1", "a": "1", "b": "2"})
	twoSelectors := []string{both, onlyA, onlyB, netCreate, bothAgain}
	appLabel := map[string]string{"container": "app"}
	podCreate := dockerEvent("pod", "create", "p1", appLabel)
	volumeCreate := dockerEvent("volume", "create", "v1", appLabel)
	resourceEvents := []string{
		podCreate, volumeCreate,
		dockerEvent("pod", "create", "p2", nil),
		dockerEvent("volume", "create", "v2", map[string]string{"container": "other"}),
		dockerEvent("volume", "mount", "v1", appLabel),
		dockerEvent("volume", "unmount", "v1", appLabel),
	}

	tests := []struct {
		name string
		opts Options
		path string
		feed []string
		want []string
		code int
	}{
		{"compat events, patterns only", Options{NamePatterns: []string{"web-*"}}, "/v1.53/events", []string{web, db}, []string{web}, http.StatusOK},
		{"compat events, one selector and a pattern", Options{
			VisibleResourceLabels: []string{"com.sockguard.visible=true"}, NamePatterns: []string{"web-*"},
		}, "/v1.53/events", []string{web, db}, []string{web}, http.StatusOK},
		{"libpod events, patterns only", Options{NamePatterns: []string{"web-*"}}, "/v5.0.0/libpod/events", []string{libpodWeb, libpodDB}, []string{libpodWeb}, http.StatusOK},
		{"libpod events, one selector and a pattern", Options{
			VisibleResourceLabels: []string{"com.sockguard.visible=true"}, NamePatterns: []string{"web-*"},
		}, "/v5.0.0/libpod/events", []string{libpodWeb, libpodDB}, []string{libpodWeb}, http.StatusOK},
		{"two selectors are enforced on compat events", Options{
			VisibleResourceLabels: []string{"a=1", "b=2"},
		}, "/v1.53/events", twoSelectors, []string{both, bothAgain}, http.StatusOK},
		{"two selectors are enforced on libpod events", Options{
			VisibleResourceLabels: []string{"a=1", "b=2"},
		}, "/v5.0.0/libpod/events", twoSelectors, []string{both, bothAgain}, http.StatusOK},
		{"selectors and a name glob together", Options{
			VisibleResourceLabels: []string{"a=1", "b=2"}, NamePatterns: []string{"web-2"},
		}, "/v1.53/events", twoSelectors, nil, http.StatusOK},
		{"a key-only selector", Options{
			VisibleResourceLabels: []string{"a", "b=2"},
		}, "/v1.53/events", twoSelectors, []string{both, bothAgain}, http.StatusOK},
		{"container label on pods and volumes", Options{
			VisibleResourceLabels: []string{"container=app"}, NamePatterns: []string{"web-*"},
		}, "/v5.0.0/libpod/events", resourceEvents, []string{podCreate, volumeCreate}, http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.opts.UpstreamFlavor = upstreamflavor.Podman
			handler := middlewareWithDeps(podmanEventsTestLogger(), tc.opts, visibilityDeps{})(streamingUpstream(tc.feed...))
			srv := httptest.NewServer(handler)
			defer srv.Close()
			resp, err := http.Get(srv.URL + tc.path)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.code {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.code)
			}
			if tc.code != http.StatusOK {
				return
			}
			got := readLines(t, resp.Body)
			if strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
				t.Fatalf("events =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
		})
	}
}

// The daemon's own error body is not an event and is delivered as it always was.
func TestEventStreamMiddlewarePassesDaemonErrors(t *testing.T) {
	t.Parallel()
	handler := middlewareWithDeps(podmanEventsTestLogger(), Options{NamePatterns: []string{"web-*"}}, visibilityDeps{})(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"message":"invalid filter"}`+"\n")
		}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/events", nil))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid filter") {
		t.Fatalf("status = %d body = %q, want the daemon's 400 untouched", rec.Code, rec.Body.String())
	}
}

// The stream stays live: an event the policy allows reaches the client while
// the upstream connection is still open and before the next event exists.
func TestEventStreamIsDeliveredPerEventWhileUpstreamIsOpen(t *testing.T) {
	t.Parallel()
	first := dockerEvent("container", "start", "c1", map[string]string{"name": "web-1"})
	hidden := dockerEvent("container", "start", "c2", map[string]string{"name": "db-1"})
	second := dockerEvent("container", "die", "c1", map[string]string{"name": "web-1"})
	release := make(chan struct{})
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, hidden+"\n"+first+"\n")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, second+"\n")
		w.(http.Flusher).Flush()
	})
	handler := middlewareWithDeps(podmanEventsTestLogger(), Options{NamePatterns: []string{"web-*"}}, visibilityDeps{})(upstream)
	srv := httptest.NewServer(handler)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	line, err := br.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != first {
		t.Fatalf("first line = %q, %v; want the allowed event before the upstream finishes", line, err)
	}
	close(release)
	line, err = br.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != second {
		t.Fatalf("second line = %q, %v", line, err)
	}
}

// A client that goes away stops the upstream copy even though every remaining
// event is dropped, so the daemon connection is not held open.
func TestEventStreamClientDisconnectStopsUpstream(t *testing.T) {
	t.Parallel()
	hidden := dockerEvent("container", "start", "c2", map[string]string{"name": "db-1"})
	visible := dockerEvent("container", "start", "c1", map[string]string{"name": "web-1"})
	upstreamDone := make(chan struct{})
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(upstreamDone)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, visible+"\n")
		w.(http.Flusher).Flush()
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-tick.C:
				if _, err := io.WriteString(w, hidden+"\n"); err != nil {
					return
				}
				w.(http.Flusher).Flush()
			}
		}
	})
	handler := middlewareWithDeps(podmanEventsTestLogger(), Options{NamePatterns: []string{"web-*"}}, visibilityDeps{})(upstream)
	srv := httptest.NewServer(handler)
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/events", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil || strings.TrimSpace(line) != visible {
		t.Fatalf("first line = %q, %v", line, err)
	}
	cancel()
	resp.Body.Close()
	select {
	case <-upstreamDone:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream was still being read after the client disconnected")
	}
}

// Back-pressure: a client that stops reading holds the writer in Write, so the
// upstream is not read ahead without bound. The writer never queues.
func TestEventStreamSlowClientBlocksUpstream(t *testing.T) {
	t.Parallel()
	visible := dockerEvent("container", "start", "c1", map[string]string{"name": "web-1", "pad": strings.Repeat("x", 16<<10)})
	var mu sync.Mutex
	sent := 0
	stop := make(chan struct{})
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		for {
			select {
			case <-r.Context().Done():
				return
			case <-stop:
				return
			default:
			}
			if _, err := io.WriteString(w, visible+"\n"); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			mu.Lock()
			sent++
			mu.Unlock()
		}
	})
	handler := middlewareWithDeps(podmanEventsTestLogger(), Options{NamePatterns: []string{"web-*"}}, visibilityDeps{})(
		httputil.NewSingleHostReverseProxy(mustParseURL(t, upstreamURL(t, upstream, stop))))
	srv := httptest.NewServer(handler)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	// Read nothing and let the pipeline fill. The socket buffers on the two
	// hops absorb a bounded amount, and how fast they fill depends on how
	// loaded the machine is, so no fixed sleep says "full". Wait for the count
	// to stop moving, then require it to stay stopped. A writer that queued
	// would never go quiet and the wait would time out.
	counter := func() int {
		mu.Lock()
		defer mu.Unlock()
		return sent
	}
	const settle = time.Second
	deadline := time.Now().Add(30 * time.Second)
	last, lastChange := counter(), time.Now()
	for time.Since(lastChange) < settle {
		if time.Now().After(deadline) {
			t.Fatalf("upstream never stopped producing against a client that is not reading: %d events", counter())
		}
		time.Sleep(25 * time.Millisecond)
		if n := counter(); n != last {
			last, lastChange = n, time.Now()
		}
	}
	time.Sleep(settle / 2)
	if now := counter(); now != last {
		t.Fatalf("upstream kept producing against a client that is not reading: %d then %d events", last, now)
	}
	// Draining unblocks it. Keep reading until upstream makes progress rather
	// than reading a fixed number of records: the client's receive buffer can
	// be several MiB on Linux, and TCP does not reopen a closed window until a
	// sizeable fraction of that buffer is free, so a few records leave the
	// whole pipeline exactly as stalled as before. The loop ends as soon as the
	// count moves. If it never does, the buffered data runs out, the read blocks
	// and the timer closes the body so the test fails instead of hanging.
	br := bufio.NewReader(resp.Body)
	timer := time.AfterFunc(15*time.Second, func() { resp.Body.Close() })
	defer timer.Stop()
	drained := 0
	for counter() <= last {
		if _, err := br.ReadString('\n'); err != nil {
			t.Fatalf("upstream did not resume once the client read: stuck at %d events after draining %d records: %v", last, drained, err)
		}
		drained++
	}
}

func upstreamURL(t *testing.T, h http.Handler, stop chan struct{}) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(func() {
		close(stop)
		srv.CloseClientConnections()
		srv.Close()
	})
	return srv.URL
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// Through a real ReverseProxy, a malformed record ends the stream: the client
// sees the events before it and then a truncated body, never a clean EOF, and
// nothing after the bad record is delivered.
func TestEventStreamMalformedRecordEndsProxiedStream(t *testing.T) {
	t.Parallel()
	good := dockerEvent("container", "start", "c1", map[string]string{"name": "web-1"})
	after := dockerEvent("container", "start", "c3", map[string]string{"name": "web-3"})
	stop := make(chan struct{})
	up := upstreamURL(t, streamingUpstream(good, "{definitely not json}", after), stop)
	proxy := httputil.NewSingleHostReverseProxy(mustParseURL(t, up))
	proxy.FlushInterval = -1
	handler := middlewareWithDeps(podmanEventsTestLogger(), Options{NamePatterns: []string{"web-*"}}, visibilityDeps{})(proxy)
	srv := httptest.NewUnstartedServer(handler)
	srv.Config.ErrorLog = slog.NewLogLogger(slog.NewTextHandler(io.Discard, nil), slog.LevelError)
	srv.Start()
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(resp.Body)
	if readErr == nil {
		t.Fatal("stream ended cleanly, want an aborted body")
	}
	if got := string(body); !strings.Contains(got, good) || strings.Contains(got, "web-3") {
		t.Fatalf("body = %q, want the events before the bad record and none after", got)
	}
}

func TestEventStreamEncodedUpstreamIsRefused(t *testing.T) {
	t.Parallel()
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("\x1f\x8b\x08"))
	})
	handler := middlewareWithDeps(podmanEventsTestLogger(), Options{NamePatterns: []string{"web-*"}}, visibilityDeps{})(upstream)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/events", nil))
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "content-encoded") {
		t.Fatalf("status = %d body = %q, want the 502 refusal", rec.Code, rec.Body.String())
	}
}

// Concurrent streams share one compiled policy and each own a writer. Run under
// -race this also covers the writer's mutex against a concurrent Flush.
func TestEventStreamConcurrentStreamsRace(t *testing.T) {
	t.Parallel()
	var feed []string
	for i := range 50 {
		name := "db"
		if i%2 == 0 {
			name = "web"
		}
		feed = append(feed, dockerEvent("container", "start", fmt.Sprintf("c%d", i), map[string]string{"name": fmt.Sprintf("%s-%d", name, i)}))
	}
	handler := middlewareWithDeps(podmanEventsTestLogger(), Options{NamePatterns: []string{"web-*"}}, visibilityDeps{})(streamingUpstream(feed...))
	srv := httptest.NewServer(handler)
	defer srv.Close()

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := http.Get(srv.URL + "/events")
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			lines := readLines(t, resp.Body)
			if len(lines) != 25 {
				t.Errorf("got %d events, want 25", len(lines))
			}
			for _, l := range lines {
				if strings.Contains(l, `"name":"db-`) {
					t.Errorf("hidden event delivered: %s", l)
				}
			}
		}()
	}
	wg.Wait()
}

func TestEventFilterWriterConcurrentFlushAndWrite(t *testing.T) {
	t.Parallel()
	policy := mustCompile(t, nil, []string{"web-*"}, nil, nil)
	rec := newFlushRecorder()
	fw := newTestEventWriter(rec, policy, 4096)
	fw.WriteHeader(http.StatusOK)
	keep := dockerEvent("container", "start", "c1", map[string]string{"name": "web-1"}) + "\n"
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 100 {
				if _, err := fw.Write([]byte(keep)); err != nil {
					t.Error(err)
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			for range 100 {
				fw.Flush()
			}
		}()
	}
	wg.Wait()
	if got := strings.Count(rec.bodyString(), "\n"); got != 400 {
		t.Fatalf("forwarded %d events, want 400", got)
	}
}

func TestEventLabelsVisible(t *testing.T) {
	t.Parallel()
	sel := func(labels ...string) []compiledSelector {
		p := mustCompile(t, labels, nil, nil, nil)
		return p.selectors
	}
	event := func(kind string, attrs map[string]string) *streamEvent {
		ev, err := decodeStreamEvent([]byte(dockerEvent(kind, "create", "r1", attrs)))
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	network, err := decodeStreamEvent([]byte(dockerEvent("network", "create", "n1", map[string]string{"driver": "bridge", "a": "1"})))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name      string
		ev        *streamEvent
		selectors []compiledSelector
		want      bool
	}{
		{"no selectors passes a container", event("container", nil), nil, true},
		{"no selectors passes any type", network, nil, true},
		{"all selectors present", event("container", map[string]string{"a": "1", "b": "2"}), sel("a=1", "b=2"), true},
		{"one selector missing", event("container", map[string]string{"a": "1"}), sel("a=1", "b=2"), false},
		{"wrong value", event("container", map[string]string{"a": "1", "b": "3"}), sel("a=1", "b=2"), false},
		{"key-only selector present", event("container", map[string]string{"a": "anything"}), sel("a"), true},
		{"key-only selector absent", event("container", map[string]string{"b": "2"}), sel("a"), false},
		{"labeled pod", event("pod", map[string]string{"a": "1"}), sel("a=1"), true},
		{"labeled volume", event("volume", map[string]string{"a": "1"}), sel("a=1"), true},
		{"pod missing a label", event("pod", nil), sel("a"), false},
		{"volume with another value", event("volume", map[string]string{"a": "2"}), sel("a=1"), false},
		{"a network event never satisfies a selector it carries an attribute for", network, sel("driver=bridge"), false},
		{"a network event never satisfies a label selector", network, sel("a=1"), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := eventLabelsVisible(tc.ev, tc.selectors); got != tc.want {
				t.Fatalf("eventLabelsVisible = %v, want %v", got, tc.want)
			}
		})
	}
}

// podmanSelectorFeed is the upstream sequence the in-stream selector tests share.
func podmanSelectorFeed() (feed []string, a, ab, b string) {
	a = dockerEvent("container", "start", "c1", map[string]string{"name": "web-1", "team": "a"})
	ab = dockerEvent("container", "start", "c2", map[string]string{"name": "web-2", "team": "a", "env": "prod"})
	b = dockerEvent("container", "start", "c3", map[string]string{"name": "db-1", "team": "b", "env": "prod"})
	net := dockerEvent("network", "create", "n1", map[string]string{"name": "", "network": "proxy", "driver": "bridge", "team": "a"})
	return []string{a, net, ab, b, a}, a, ab, b
}

// Two profiles over one upstream sequence each get only their own events, in
// order, and the upstream stays open between records so reading record N
// before record N+1 exists is the proof of per-event flushing.
func TestPodmanEventStreamPerProfile(t *testing.T) {
	t.Parallel()
	feed, a, ab, _ := podmanSelectorFeed()
	opts := Options{
		UpstreamFlavor:        upstreamflavor.Podman,
		VisibleResourceLabels: []string{"team=a"},
		Profiles: map[string]Policy{
			"prod-only": {VisibleResourceLabels: []string{"env=prod"}, NamePatterns: []string{"web-*"}},
		},
		ResolveProfile: func(r *http.Request) (string, bool) {
			p := r.Header.Get("X-Profile")
			return p, p != ""
		},
	}
	tests := []struct {
		name    string
		profile string
		want    []string
	}{
		{"default selector", "", []string{a, ab, a}},
		{"profile adds a selector and a name glob", "prod-only", []string{ab}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gates := make([]chan struct{}, len(feed))
			for i := range gates {
				gates[i] = make(chan struct{})
			}
			upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				for i, rec := range feed {
					_, _ = io.WriteString(w, rec+"\n")
					w.(http.Flusher).Flush()
					select {
					case <-gates[i]:
					case <-r.Context().Done():
						return
					}
				}
			})
			srv := httptest.NewServer(middlewareWithDeps(podmanEventsTestLogger(), opts, visibilityDeps{})(upstream))
			defer srv.Close()
			req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v5.0.0/libpod/events", nil)
			if tc.profile != "" {
				req.Header.Set("X-Profile", tc.profile)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			br := bufio.NewReader(resp.Body)
			// Release each upstream record only after the previous kept one was
			// read, so a client that was handed a batch at the end would hang
			// here instead of passing.
			var got []string
			for i := range feed {
				kept := len(got) < len(tc.want) && feed[i] == tc.want[len(got)]
				if kept {
					line, err := br.ReadString('\n')
					if err != nil {
						t.Fatalf("read after record %d: %v (got %v)", i, err, got)
					}
					got = append(got, strings.TrimSpace(line))
				}
				close(gates[i])
			}
			if rest, _ := io.ReadAll(br); len(rest) != 0 {
				t.Fatalf("unexpected trailing events: %q", rest)
			}
			if strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
				t.Fatalf("events =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
		})
	}
}

// A label-only Podman policy runs through the stream parser, so the record
// bound and the malformed-record rule apply to it too.
func TestEventFilterWriterEndsStreamUnderInStreamSelectors(t *testing.T) {
	t.Parallel()
	policy := mustCompile(t, []string{"a=1"}, nil, nil, nil)
	keep := dockerEvent("container", "start", "c1", map[string]string{"a": "1"})
	for _, tc := range []struct {
		name    string
		maxLine int
		input   string
	}{
		{"oversized record", 64, strings.Repeat("a", 200) + "\n"},
		{"oversized partial record", 64, strings.Repeat("a", 200)},
		{"malformed record", 4096, "{nope}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec := newFlushRecorder()
			fw := newEventFilterWriter(nil, rec, eventTestRequest(), policy, policy.selectors, tc.maxLine)
			fw.WriteHeader(http.StatusOK)
			if _, err := fw.Write([]byte(tc.input)); !errors.Is(err, errEventStreamEnded) {
				t.Fatalf("Write error = %v, want errEventStreamEnded", err)
			}
			if n, err := fw.Write([]byte(keep + "\n")); !errors.Is(err, errEventStreamEnded) || n != 0 {
				t.Fatalf("Write after end = %d, %v", n, err)
			}
			if rec.bodyString() != "" {
				t.Fatalf("body = %q, want nothing forwarded", rec.bodyString())
			}
		})
	}
}

// The oversize rule end to end on a label-only Podman policy.
func TestPodmanLabelOnlyStreamEndsOnOversizedRecord(t *testing.T) {
	t.Parallel()
	policy := mustCompile(t, []string{"a=1"}, nil, nil, nil)
	keep := dockerEvent("container", "start", "c1", map[string]string{"a": "1"})
	huge := dockerEvent("container", "start", "c2", map[string]string{"a": "1", "pad": strings.Repeat("x", 300)})
	next := streamingUpstream(keep, huge, keep)
	rec := newFlushRecorder()
	req := httptest.NewRequest(http.MethodGet, "/events", nil)
	fw := newEventFilterWriter(nil, rec, req, policy, policy.selectors, 256)
	next.ServeHTTP(fw, req)
	fw.finish()
	if got := rec.bodyString(); got != keep+"\n" {
		t.Fatalf("body = %q, want only the record before the oversized one", got)
	}
}

// A client that goes away stops the upstream copy under in-stream selectors
// as well, even though every remaining event is dropped.
//
// The fake upstream deliberately ignores its own request context: it ends only
// when a Write to the filter writer fails, so the test proves the writer
// reports the disconnect (it checks the request context on every Write even
// when the event is dropped). The deadline turns a regression into a failure
// instead of a hang.
func TestPodmanEventStreamClientDisconnectStopsUpstream(t *testing.T) {
	t.Parallel()
	visible := dockerEvent("container", "start", "c1", map[string]string{"a": "1"})
	hidden := dockerEvent("container", "start", "c2", map[string]string{"a": "2"})
	upstreamDone := make(chan struct{})
	var endedByWriteError atomic.Bool
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(upstreamDone)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, visible+"\n")
		w.(http.Flusher).Flush()
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case <-deadline:
				return
			case <-tick.C:
				if _, err := io.WriteString(w, hidden+"\n"); err != nil {
					endedByWriteError.Store(true)
					return
				}
				w.(http.Flusher).Flush()
			}
		}
	})
	handler := middlewareWithDeps(podmanEventsTestLogger(), Options{
		VisibleResourceLabels: []string{"a=1"},
		UpstreamFlavor:        upstreamflavor.Podman,
	}, visibilityDeps{})(upstream)
	srv := httptest.NewServer(handler)
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/events", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil || strings.TrimSpace(line) != visible {
		t.Fatalf("first line = %q, %v", line, err)
	}
	cancel()
	resp.Body.Close()
	select {
	case <-upstreamDone:
	case <-time.After(10 * time.Second):
		t.Fatal("upstream was still being read after the client disconnected")
	}
	if !endedByWriteError.Load() {
		t.Fatal("upstream ended on its deadline, not on a failed Write: the filter writer did not report the disconnect")
	}
}
