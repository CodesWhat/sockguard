package visibility

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerfilters"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// compatEventsPath is the normalized path of the Docker-compat event stream.
// It is the spelling every Docker client sends, and — because Podman
// registers /events and /libpod/events on one handler
// (pkg/api/server/register_events.go at v5.8.1 puts compat.GetEvents behind
// both) — the spelling that carries Podman's filter semantics on a Podman
// upstream while carrying dockerd's on a Docker one.
const compatEventsPath = "/events"

// eventLabelFilterKey is the filter key both event spellings are scoped with.
//
// It is a literal rather than a visibilityLabelFilterKey(normPath) call
// because the key is not path-derived here: it is the name of the filter
// Podman's event handler itself accepts. libpod/events/filters.go's
// generateEventFilter takes container, event/status, image, pod, volume, type
// and label and errors on anything else, and it is reached identically from
// /events and /libpod/events, so no caller of setPodmanEventLabelFilter has a
// path whose key could differ. The "node.label" spelling visibilityLabelFilterKey
// exists for belongs to the Swarm node list, which no event stream reaches.
//
// This was previously derived from compatEventsPath, which produced the right
// key but named the wrong path for the /libpod/events caller.
//
// internal/ownership's ownerFilterKey resolves the same literal for both
// paths.
const eventLabelFilterKey = "label"

// podmanStampedEventAttributes are the keys Podman writes into
// Actor.Attributes over a container label of the same name (read from v5.8.1
// and v6.1.3: ConvertToEntitiesEvent stamps image, name and podId on every
// event, containerExitCode, oomKilled, network and error when set, and
// exitCode on die). In-stream
// label matching reads Actor.Attributes, so a selector on one of these keys
// would be judged against the stamped value rather than the label.
var podmanStampedEventAttributes = map[string]struct{}{
	"image": {}, "name": {}, "podId": {}, "containerExitCode": {}, "oomKilled": {}, "exitCode": {}, "network": {}, "error": {},
}

// podmanEventsDenyReason is the operator-facing reason the middleware reports
// when it refuses GET /events against a Podman upstream.
//
// Podman's event filter evaluates every value under the `label` key
// disjunctively (libpod/events/filters.go's applyFilters: "Filters under the
// same key are disjunctive while each key must match"), and
// generateEventFilter accepts no second key to hold another selector.
// Visibility selectors are ANDed, so the daemon carries exactly one value and
// every selector is checked per event by events_stream.go instead.
//
// The one refusal left is a selector whose key Podman overwrites in the event's
// attributes: the stream can only read the stamped value there, so the
// selector would be judged against the container's real name or image and
// could both hide and admit the wrong containers. A stream cannot be
// retroactively corrected and a client cannot tell a quiet host from a filter
// that stopped applying, so it is refused rather than approximated.
const podmanEventsDenyReason = "events denied: this upstream is Podman, which writes its own image, name, podId, " +
	"containerExitCode, oomKilled, exitCode, network and error attributes over a container label of the same name in each " +
	"event, so a visible_resource_labels selector on one of those keys cannot be verified on the event stream"

// handlePodmanCompatEventsRequest applies the visibility policy to
// GET /events when the upstream is Podman.
//
// See servePodmanEvents for what is enforced where. The refusal does not
// consult RequestMeta.AllowsPassThrough, unlike the hidden-resource 404 in
// handleVisibilityInspectRequest. Warn mode exists to let an operator measure
// the impact of a deny before enforcing it, and that trade works for a single
// request: one response goes out, one would_deny record goes in the log. It
// does not work here. Forwarding means an unverified stream runs for as long as
// the client holds the connection, and there is no after-the-fact measurement
// of a stream the operator can weigh against it.
func handlePodmanCompatEventsRequest(logger *slog.Logger, next http.Handler, w http.ResponseWriter, r *http.Request, policy *compiledPolicy) {
	servePodmanEvents(logger, next, w, r, policy, denyPodmanCompatEvents)
}

// servePodmanEvents serves either Podman event spelling.
//
//   - No selectors (a patterns-only policy): nothing to inject. The name, image
//     and network axes are enforced on the stream, see events_stream.go.
//   - Any selector on a key Podman stamps over labels: refused through deny,
//     before the upstream is contacted.
//   - Otherwise the first selector that carries a value is written as the sole
//     `label` filter value, a sound narrowing under either the OR or the AND
//     rule that also keeps the whole host's events from reaching the proxy, and
//     every selector is verified on each event in the stream. A key-only
//     selector is never the daemon's value: Podman only learned to match a
//     key-only event label filter in v5.7.0, and before that a value without
//     "=" never matches, which would leave a permanently empty stream. When
//     every selector is key-only the `label` key is dropped from the forwarded
//     filters and the in-stream check alone enforces them, the same as a
//     patterns-only policy reads the unfiltered stream. Owner isolation
//     composes with this: it replaces the daemon's label value with the owner
//     label, and the stream check still holds the visibility selectors.
func servePodmanEvents(logger *slog.Logger, next http.Handler, w http.ResponseWriter, r *http.Request, policy *compiledPolicy, deny func(http.ResponseWriter, *http.Request)) {
	if len(policy.selectors) == 0 {
		serveFilteredEvents(logger, next, w, r, policy, nil)
		return
	}
	for _, sel := range policy.selectors {
		if _, stamped := podmanStampedEventAttributes[sel.key]; stamped {
			deny(w, r)
			return
		}
	}
	forwarded, err := setPodmanEventLabelFilter(r, policy.selectors)
	if err != nil {
		logging.SetDeniedWithCode(w, r, filterErrorReasonCode(err), err.Error(), nil)
		_ = httpjson.Write(w, http.StatusBadRequest, httpjson.ErrorResponse{Message: err.Error()})
		return
	}
	serveFilteredEvents(logger, next, w, forwarded, policy, policy.selectors)
}

// denyPodmanCompatEvents refuses the request with a 403.
//
// The status is 403 rather than the 404 handleVisibilityInspectRequest
// returns for a hidden resource: 404 exists there to deny an existence oracle
// for a caller-named resource, and /events is a fixed endpoint of the API
// whose existence is public.
func denyPodmanCompatEvents(w http.ResponseWriter, r *http.Request) {
	logging.SetDeniedWithCode(w, r, reasonCodeVisibilityPodmanEvents, podmanEventsDenyReason, nil)
	_ = httpjson.Write(w, http.StatusForbidden, httpjson.ErrorResponse{Message: podmanEventsDenyReason})
}

// setPodmanEventLabelFilter REPLACES the `label` filter key with the first of
// the policy's selectors that carries a value (or drops the key when none does,
// see servePodmanEvents) on both Podman event spellings, rather than appending to it
// the way addVisibilityLabelFilters does on every other list endpoint and on
// Docker's /events endpoint.
//
// Appending is safe on a conjunctive filter: dockerd ANDs event label pairs
// through filters.Args.MatchKVList, and so do Podman's own LIST endpoints,
// which run label filters through filters.MatchLabelFilters (containers,
// volumes, networks) or libimage's applyFilters for images, both of which
// require every value to match. Podman's EVENT filter is the one that does
// not. A client-supplied `label` value would sit beside the injected selector
// under the same disjunctive key, so a caller could name any label a hidden
// container carries and be handed its events. Unconditional replacement is
// the same defense internal/ownership's addOwnerLabelFilter already applies,
// for the same reason — and it is why owner isolation was never exposed here.
//
// The query is re-encoded on every request rather than short-circuited when
// the selector already appears. That matters beyond tidiness:
// dockerfilters.Decode also accepts Docker's legacy map[string]map[string]bool
// spelling, so leaving the raw query untouched would forward a client-authored
// encoding of it carrying extra label values the decode had already seen.
func setPodmanEventLabelFilter(r *http.Request, selectors []compiledSelector) (*http.Request, error) {
	query := r.URL.Query()
	filters, err := dockerfilters.Decode(query.Get("filters"))
	if err != nil {
		return r, err
	}
	if err := dockerfilters.CheckKeys(filters); err != nil {
		return r, err
	}
	delete(filters, eventLabelFilterKey)
	for _, sel := range selectors {
		if sel.hasValue {
			filters[eventLabelFilterKey] = []string{sel.key + "=" + sel.value}
			break
		}
	}
	encoded, err := json.Marshal(filters)
	if err != nil {
		return r, fmt.Errorf("encode filters: %w", err)
	}
	query.Set("filters", string(encoded))
	r.URL.RawQuery = query.Encode()
	return r, nil
}
