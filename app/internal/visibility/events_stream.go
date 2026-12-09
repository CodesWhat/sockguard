package visibility

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// events_stream.go enforces the name, image and network visibility axes on the
// event streams, GET /events and Podman's GET /libpod/events.
//
// The label selectors reach the daemon as `label` event filters, and the daemon
// matches them against each event's attributes, so they were always enforced.
// The other axes cannot be expressed as an event filter: the daemon's event
// filter has no glob on a container name or an image reference and no network
// membership test. Before this, an event for a container that matched the
// selectors but failed the name, image or network axis was delivered with its
// attributes (name, image, labels) intact.
//
// The stream is a long-lived NDJSON response, so the buffering the list filters
// use is not available. Instead the response writer is wrapped and the body is
// parsed one record at a time as it arrives. Each record is judged from the data
// in the event alone: the daemon stamps `name` and `image` into Actor.Attributes
// of every container event (labels are copied first, so a label named `name`
// cannot displace the real one), and a network event names the network the same
// way. No per-event inspect is sent upstream, so a burst of events cannot be
// turned into a burst of lookups.
//
// What the axes mean on an event, mirroring the list endpoints:
//
//   - container events: the name globs match the container name, the image globs
//     match the image reference. A container event does not say which networks
//     the container is attached to, so a policy with a network axis cannot
//     prove membership from it and every container event is withheld, the same
//     way a container whose body carries no network information stays hidden
//     on the list endpoints.
//   - network events: the network axis is an exact, case-sensitive match on the
//     network name, as it is for GET /networks.
//   - image events: the name globs match the short name of the reference and the
//     image globs match the whole reference, as they do for GET /images/json.
//     A reference the event carries only as an ID matches no glob.
//   - every other type (volume, plugin, daemon, service, node, secret, config,
//     Podman pod and so on) is not covered by these axes on the list endpoints
//     either, so it is delivered unchanged.
//
// An event that cannot be judged is never delivered. A missing or unrecognized
// type, or a missing name or image where a glob needs one, drops that event. A
// record that is not a JSON object, or exceeds the size cap, ends the stream.

const (
	reasonCodeVisibilityEventsMalformed    = "visibility_events_malformed"
	reasonCodeVisibilityEventsTooLarge     = "visibility_events_too_large"
	reasonCodeVisibilityEventsUnfilterable = "visibility_events_unfilterable"
)

// maxEventRecordBytes bounds one event record, newline excluded. A dockerd
// event is a few hundred bytes plus the container's labels; 1 MiB leaves room
// for very label-heavy workloads while keeping the writer's memory per stream
// fixed.
const maxEventRecordBytes = 1 << 20

// errEventStreamEnded is returned from Write once the stream has been ended
// fail-closed. It makes httputil.ReverseProxy stop copying and close the
// upstream body, so the daemon connection does not outlive the client stream.
var errEventStreamEnded = errors.New("visibility event stream ended")

// streamEvent is the part of an event record the axes read. Docker and both
// Podman spellings (/events and /libpod/events are one handler there) emit the
// Docker shape, with the attributes under Actor. The top-level Name and Image
// are kept as a fallback for older or non-HTTP encodings. A top-level
// Attributes map is deliberately not decoded: it would be the container's
// labels, which its creator controls, so a label named `name` or `image` must
// never stand in for the real value. encoding/json matches keys without regard
// to case, which is what makes `Type` cover both `Type` and `type`.
type streamEvent struct {
	Type   string `json:"Type"`
	Action string `json:"Action"`
	Status string `json:"status"`
	Actor  struct {
		ID         string            `json:"ID"`
		Attributes map[string]string `json:"Attributes"`
	} `json:"Actor"`
	Name  string `json:"Name"`
	Image string `json:"Image"`
}

// attr reads one daemon-stamped attribute from Actor.Attributes.
func (e *streamEvent) attr(key string) string {
	return e.Actor.Attributes[key]
}

// action is the lower-cased event action, read from Action or the legacy
// status spelling.
func (e *streamEvent) action() string {
	return strings.ToLower(cmp.Or(e.Action, e.Status))
}

// eventNamesContainer reports whether a non-container event identifies a
// container. Docker's network connect/disconnect and volume mount/unmount
// events carry the container ID, and Podman's network connect/disconnect
// events carry the container name in `name`. Neither says anything about the
// container's name, image or networks, so no configured axis can be decided
// for it.
func eventNamesContainer(typ string, ev *streamEvent) bool {
	switch typ {
	case "pod":
		// Podman copies pod labels, including a label named "container".
		return false
	case "volume":
		// On volume lifecycle events "container" can also be a resource label.
		action := ev.action()
		return action == "mount" || action == "unmount"
	case "network":
		switch ev.action() {
		case "connect", "disconnect":
			return true
		}
		if _, ok := ev.Actor.Attributes["network"]; ok && ev.attr("name") != "" {
			return true
		}
	}
	return ev.attr("container") != ""
}

// eventVisible reports whether the policy's name, image and network axes let
// the event through. The label selectors are not consulted here: on Docker
// they were already handed to the daemon as event filters, and the Podman
// handlers check them with eventLabelsVisible.
//
// An event of another type that identifies a container is dropped, because the
// container behind it cannot be judged from the event.
func (p *compiledPolicy) eventVisible(ev *streamEvent) bool {
	typ := strings.ToLower(ev.Type)
	if typ == "" {
		return false
	}
	if typ != "container" && eventNamesContainer(typ, ev) {
		return false
	}
	switch typ {
	case "container":
		return p.containerEventVisible(ev)
	case "image":
		return p.imageEventVisible(ev)
	case "network":
		return p.networkNameVisible(cmp.Or(ev.attr("network"), ev.attr("name"), ev.Name))
	default:
		return true
	}
}

func (p *compiledPolicy) containerEventVisible(ev *streamEvent) bool {
	// A container event carries no network membership, so the axis cannot be
	// satisfied from it.
	if len(p.networks) > 0 {
		return false
	}
	if len(p.namePatterns) > 0 {
		name := strings.TrimPrefix(cmp.Or(ev.attr("name"), ev.Name), "/")
		if name == "" || !matchesAnyPattern(name, p.namePatterns) {
			return false
		}
	}
	if len(p.imagePatterns) > 0 {
		image := cmp.Or(ev.attr("image"), ev.Image)
		if image == "" || !matchesAnyPattern(image, p.imagePatterns) {
			return false
		}
	}
	return true
}

func (p *compiledPolicy) imageEventVisible(ev *streamEvent) bool {
	if !p.hasNameOrImagePatterns() {
		return true
	}
	ref := cmp.Or(ev.attr("name"), ev.Name, ev.Actor.ID)
	if ref == "" {
		return false
	}
	if len(p.namePatterns) > 0 && !matchesAnyPattern(imageShortName(ref), p.namePatterns) {
		return false
	}
	if len(p.imagePatterns) > 0 && !matchesAnyPattern(ref, p.imagePatterns) {
		return false
	}
	return true
}

// eventLabelsVisible reports whether a resource event carries every label
// selector. It is only used for the selectors a handler has chosen to verify
// in the stream (Podman's disjunctive event filter cannot hold more than one),
// and a nil set means the daemon already enforced them. Container, pod and
// volume events carry resource labels in Actor.Attributes. Other types can carry
// daemon-set attributes such as a network's `driver`, which a selector on that
// key would otherwise match, so they never satisfy a label selector.
func eventLabelsVisible(ev *streamEvent, selectors []compiledSelector) bool {
	if len(selectors) == 0 {
		return true
	}
	switch strings.ToLower(ev.Type) {
	case "container", "pod", "volume":
		return matchesSelectors(ev.Actor.Attributes, selectors)
	default:
		return false
	}
}

// decodeStreamEvent parses one record. Anything that is not a single JSON
// object, or whose fields have the wrong types, is an error.
func decodeStreamEvent(record []byte) (*streamEvent, error) {
	if len(record) == 0 || record[0] != '{' {
		return nil, errors.New("event record is not a JSON object")
	}
	var ev streamEvent
	if err := json.Unmarshal(record, &ev); err != nil {
		return nil, fmt.Errorf("decode event record: %w", err)
	}
	return &ev, nil
}

// serveFilteredEvents runs next for an event stream, narrowing the response by
// the policy's name, image and network axes when it has any, and by selectors
// when the caller passes some. selectors is the set verified in the stream: nil
// means the daemon enforces them. A policy with nothing to check, and any
// method but GET, is forwarded untouched.
func serveFilteredEvents(logger *slog.Logger, next http.Handler, w http.ResponseWriter, r *http.Request, policy *compiledPolicy, selectors []compiledSelector) {
	if r.Method != http.MethodGet || (!policy.hasPatternAxes() && len(selectors) == 0) {
		next.ServeHTTP(w, r)
		return
	}
	fw := newEventFilterWriter(logger, w, r, policy, selectors, maxEventRecordBytes)
	next.ServeHTTP(fw, r)
	fw.finish()
}

// eventFilterWriter is the streaming counterpart of patternFilterWriter. It
// parses the daemon's newline-delimited body as it is written, forwards the
// records the policy allows and flushes after each so the stream stays live.
// Writes block on the client, so a slow client slows the upstream read rather
// than growing a queue.
//
// It deliberately has no Unwrap and no Hijack: exposing the underlying writer
// would let a caller reach the connection past the filter.
type eventFilterWriter struct {
	w      http.ResponseWriter
	r      *http.Request
	logger *slog.Logger
	policy *compiledPolicy
	// selectors are verified against each record's labels; see eventLabelsVisible.
	selectors []compiledSelector
	maxLine   int

	// mu serializes Write, Flush and WriteHeader. httputil.ReverseProxy already
	// does so, but a timer-driven flusher would not, and the buffers below are
	// not safe to share.
	mu          sync.Mutex
	wroteHeader bool
	filtering   bool
	err         error
	buf         []byte
	out         []byte
}

func newEventFilterWriter(logger *slog.Logger, w http.ResponseWriter, r *http.Request, policy *compiledPolicy, selectors []compiledSelector, maxLine int) *eventFilterWriter {
	return &eventFilterWriter{w: w, r: r, logger: logger, policy: policy, selectors: selectors, maxLine: maxLine}
}

func (e *eventFilterWriter) Header() http.Header { return e.w.Header() }

// RequestMeta keeps the access-log metadata reachable without exposing Unwrap.
func (e *eventFilterWriter) RequestMeta() *logging.RequestMeta {
	return logging.MetaFromResponseWriter(e.w)
}

func (e *eventFilterWriter) WriteHeader(code int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.writeHeaderLocked(code)
}

func (e *eventFilterWriter) writeHeaderLocked(code int) {
	// Informational responses are not the final status; they go straight out.
	if code >= http.StatusContinue && code < http.StatusOK && code != http.StatusSwitchingProtocols {
		e.w.WriteHeader(code)
		return
	}
	if e.wroteHeader {
		return
	}
	e.wroteHeader = true
	// Only a 200 is an event stream. Anything else is the daemon's own error
	// body, which is not an event record and was never filtered before.
	if code != http.StatusOK {
		e.w.WriteHeader(code)
		return
	}
	// The body is parsed as plain NDJSON. The proxy pins identity on the
	// upstream request, so a coded stream means something between this proxy and
	// the daemon ignored it, and bytes that cannot be read cannot be judged.
	if enc := e.Header().Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		e.err = errEventStreamEnded
		e.end(http.StatusBadGateway, reasonCodeVisibilityEventsUnfilterable, "visibility event stream is content-encoded and cannot be filtered")
		return
	}
	e.filtering = true
	// Records are dropped, so the daemon's length and validators no longer
	// describe the body.
	clearUpstreamRepresentationHeaders(e.Header())
	e.w.WriteHeader(code)
}

// end records why the stream stopped. When nothing has been sent yet it answers
// with a 502; once the 200 is out the status cannot change, so the verdict goes
// on the access log and the returned error aborts the copy.
func (e *eventFilterWriter) end(status int, reasonCode, message string) {
	if e.logger != nil {
		e.logger.WarnContext(e.r.Context(), message,
			"reason_code", reasonCode,
			"method", logging.SafeString(e.r.Method), "path", logging.SafeString(e.r.URL.Path))
	}
	logging.SetDeniedWithCode(e.w, e.r, reasonCode, message, nil)
	if status != 0 {
		clearUpstreamRepresentationHeaders(e.Header())
		_ = httpjson.Write(e.w, status, httpjson.ErrorResponse{Message: message, ReasonCode: logging.ReasonCodeForRequest(e.w, e.r)})
		_ = e.flushLocked()
	}
}

// Write consumes upstream bytes, which may hold part of an event, one event or
// many. It returns an error, and writes nothing more, once the stream has been
// ended or the client is gone.
func (e *eventFilterWriter) Write(b []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.wroteHeader {
		e.writeHeaderLocked(http.StatusOK)
	}
	if e.err != nil {
		return 0, e.err
	}
	if !e.filtering {
		return e.w.Write(b)
	}
	if err := e.r.Context().Err(); err != nil {
		e.err = err
		return 0, err
	}
	consumed := 0
	for rest := b; len(rest) > 0; {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			if len(e.buf)+len(rest) > e.maxLine {
				return consumed, e.tooLarge()
			}
			e.buf = append(e.buf, rest...)
			break
		}
		record := rest[:i]
		if len(e.buf)+len(record) > e.maxLine {
			return consumed, e.tooLarge()
		}
		if len(e.buf) > 0 {
			e.buf = append(e.buf, record...)
			record = e.buf
		}
		err := e.emit(record)
		e.buf = e.buf[:0]
		if err != nil {
			return consumed, err
		}
		consumed += i + 1
		rest = rest[i+1:]
	}
	return len(b), nil
}

func (e *eventFilterWriter) tooLarge() error {
	e.err = errEventStreamEnded
	e.end(0, reasonCodeVisibilityEventsTooLarge, "visibility event stream ended: an event record exceeds the size limit")
	return e.err
}

// emit judges one record and forwards it when allowed.
func (e *eventFilterWriter) emit(record []byte) error {
	record = bytes.TrimSpace(record)
	if len(record) == 0 {
		return nil
	}
	ev, err := decodeStreamEvent(record)
	if err != nil {
		e.err = errEventStreamEnded
		e.end(0, reasonCodeVisibilityEventsMalformed, "visibility event stream ended: malformed event record")
		return e.err
	}
	if !eventLabelsVisible(ev, e.selectors) || !e.policy.eventVisible(ev) {
		return nil
	}
	e.out = append(append(e.out[:0], record...), '\n')
	// The record is a daemon-produced JSON event the policy has just parsed and
	// allowed, relayed verbatim as application/json; nothing is rendered.
	if _, err := e.w.Write(e.out); err != nil { // #nosec G705 -- NDJSON relay of a vetted event record, not HTML
		e.err = err
		return err
	}
	if err := e.flushLocked(); err != nil {
		e.err = err
		return err
	}
	return nil
}

// finish handles what is left once the upstream body is done: a last record the
// daemon did not terminate with a newline. A copy that ended in an error leaves
// nothing to do.
func (e *eventFilterWriter) finish() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.filtering || e.err != nil || len(e.buf) == 0 {
		return
	}
	_ = e.emit(e.buf)
	e.buf = e.buf[:0]
}

// Flush forwards a flush to the client. A flush before the status line goes
// through the same header handling a first Write would, so it cannot commit a
// response the filter has not seen.
func (e *eventFilterWriter) Flush() { _ = e.FlushError() }

// FlushError is the error-reporting form http.ResponseController prefers.
func (e *eventFilterWriter) FlushError() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.wroteHeader {
		e.writeHeaderLocked(http.StatusOK)
	}
	if e.err != nil {
		return e.err
	}
	return e.flushLocked()
}

// flushLocked flushes the client connection. A writer that cannot flush is not
// an error: the bytes still go out, just not per event.
func (e *eventFilterWriter) flushLocked() error {
	err := http.NewResponseController(e.w).Flush()
	if err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}
