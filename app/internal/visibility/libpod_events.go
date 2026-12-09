package visibility

import (
	"log/slog"
	"net/http"

	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// LibpodEventsPath is the normalized path of Podman's native
// GET /libpod/events endpoint.
//
// It is not a spelling of "/events": NormalizePath strips the API version
// prefix but not the "/libpod" segment, so /v5.8.1/libpod/events — what a
// Podman binding actually sends — normalizes here and never onto the
// Docker-compat path. Podman serves BOTH from one handler
// (pkg/api/server/register_events.go at v5.8.1 registers /events and
// /libpod/events on compat.GetEvents), so the two accept the identical
// `filters` query shape: a JSON-encoded map[string][]string, read by
// util.FiltersFromRequest — which also accepts Docker's legacy
// map[string]map[string]bool spelling, and prefers a lowercase `filters`
// parameter over a capitalized `Filters` one.
const LibpodEventsPath = libpodPrefix + "events"

// libpodEventsDenyReason is the operator-facing reason this middleware reports
// when it refuses GET /libpod/events.
//
// The endpoint is scopeable. Podman stamps a container's labels onto its
// container events (libpod/events.go builds every container event with
// Details.Attributes = c.Labels()), and the `label` event filter matches
// against that map, but it evaluates several values under the one key
// disjunctively. The daemon therefore carries exactly one selector and
// events_stream.go checks every selector on each event.
//
// The one refusal left is a selector on a key Podman overwrites in the event's
// attributes (see podmanStampedEventAttributes): the stream can only read the
// stamped value there. Reporting a subset would be the dishonest alternative,
// as a client watching a stream cannot tell a quiet host from a filter that
// stopped applying.
const libpodEventsDenyReason = "libpod events denied: " +
	"GET /libpod/events writes its own image, name, podId, containerExitCode, oomKilled, exitCode, execID, network and error " +
	"attributes over resource labels in the event, so a visible_resource_labels selector " +
	"on one of those keys cannot be verified on the event stream"

// handleLibpodVisibilityEventsRequest applies the visibility policy to
// GET /libpod/events. See servePodmanEvents for the behavior.
//
// Like denyLibpodSystemDataUsage, the refusal does not honor
// RequestMeta.AllowsPassThrough. A warn-mode deployment forwarding an unverified
// stream is the exact disclosure this closes, and a stream is not a verdict an
// operator can measure the impact of after the fact.
func handleLibpodVisibilityEventsRequest(logger *slog.Logger, next http.Handler, w http.ResponseWriter, r *http.Request, policy *compiledPolicy) {
	servePodmanEvents(logger, next, w, r, policy, denyLibpodEvents)
}

// denyLibpodEvents refuses GET /libpod/events with a 403 without contacting
// the upstream, so no event belonging to another tenant is ever read.
//
// The status is 403 rather than the 404 handleVisibilityInspectRequest returns
// for a hidden resource, for the same reason denyLibpodSystemDataUsage uses
// 403: 404 exists there to deny an existence oracle for a caller-named
// resource, and /libpod/events is a fixed endpoint of the Podman API whose
// existence is public.
func denyLibpodEvents(w http.ResponseWriter, r *http.Request) {
	logging.SetDeniedWithCode(w, r, reasonCodeVisibilityLibpodEvents, libpodEventsDenyReason, nil)
	_ = httpjson.Write(w, http.StatusForbidden, httpjson.ErrorResponse{Message: libpodEventsDenyReason, ReasonCode: logging.ReasonCodeForRequest(w, r)})
}
