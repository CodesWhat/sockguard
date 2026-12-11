package proxy

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/upstream"
)

// WithRequestTimeoutForFlavor wraps next so that ordinary finite upstream
// requests are bounded by a total per-request deadline. When the deadline fires, the proxy
// transport aborts the upstream connection. This is the body-phase backstop
// that ResponseHeaderTimeout cannot provide: a daemon that sends headers
// promptly and then hangs the body would otherwise pin the request until the
// client gives up.
//
// What the client sees depends on whether response headers were already
// committed, and only the first case is a 504:
//
//   - Deadline fires BEFORE response headers arrive: the error surfaces from
//     RoundTrip, the ReverseProxy ErrorHandler runs, and the client gets a 504
//     (reasonCodeUpstreamRequestTimeout).
//   - Deadline fires AFTER response headers are committed: Go's ReverseProxy
//     does not route a copyResponse read error to ErrorHandler, and HTTP does
//     not allow replacing a sent status anyway. The client keeps the committed
//     status and sees a truncated body. The request is still aborted, which is
//     the point, but there is no 504 and cannot be one.
//
// The second case is the one this wrapper exists for, which makes it easy to
// describe backwards; both this comment and the docs did until 2026-08-29.
// TestWithRequestTimeout_BodyPhaseTruncatesRatherThanReturning504 pins it.
//
// A non-positive timeout disables the wrapper entirely — next is returned
// unchanged. Long-lived endpoints (event streams, follow/stream reads
// including service and task logs, streaming native Podman container/pod top,
// image pull/create/export/build/push, plugin create/pull/push/upgrade,
// container export/get, container archive i.e. docker cp, websocket attach,
// the BuildKit tunnel endpoints POST /session and POST /grpc, and the blocking
// container wait and the prune endpoints) are exempt, because a deadline
// would sever a legitimately long response. Container and pod stop/restart
// skip the response-header deadline but get a request deadline of
// max(timeout, grace+30s), grace being the clamped (at most 1h) ?t= value
// (default 10s). GET /system/df skips only the response-header deadline.
// Hijacked endpoints
// (attach, exec start) never reach this handler: HijackHandlerWithDialer
// short-circuits them earlier in the chain.
//
// podmanUpstream must be true only when the upstream has been resolved as
// Podman; Docker-compatible top can stream on Podman but is always finite on
// Docker.
func WithRequestTimeoutForFlavor(next http.Handler, timeout time.Duration, podmanUpstream bool) http.Handler {
	return withRequestTimeoutForSet(next, timeout, podmanUpstream, false)
}

func withRequestTimeoutForSet(next http.Handler, timeout time.Duration, podmanUpstream, mixed bool) http.Handler {
	if timeout <= 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mode, grace := upstreamExemptionForSet(w, r, podmanUpstream, mixed)
		if mode == exemptFull {
			next.ServeHTTP(w, r)
			return
		}
		deadline := timeout
		if mode == exemptGraceBound {
			deadline = graceBoundDeadline(timeout, grace)
		}
		ctx, cancel := context.WithTimeout(r.Context(), deadline)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// WithUpstreamDeadlines applies both upstream time bounds to next: the total
// per-request deadline (WithRequestTimeoutForFlavor) and the response-header
// deadline. Requests with any exemption skip the header deadline; the header
// deadline lives on the transport, so those requests are marked with
// upstream.MarkLongLived for the resolver to route over its
// header-deadline-free transport. The mark is set even when the request
// timeout is disabled, because the header deadline is a separate setting.
// The total deadline is skipped only for fully exempt requests; stop/restart
// get a deadline derived from their grace period and /system/df keeps the
// configured request timeout.
func WithUpstreamDeadlines(next http.Handler, requestTimeout time.Duration, podmanUpstream bool) http.Handler {
	return WithUpstreamDeadlinesForSet(next, requestTimeout, podmanUpstream, false)
}

// WithUpstreamDeadlinesForSet is WithUpstreamDeadlines for an upstream set that
// may mix engines. mixed is true when upstream.flavor forces Podman but not
// every endpoint was positively identified as Podman, so a Docker daemon may
// serve the request. follow and stream then exempt a request only when Docker's
// parsing and Podman's agree that it streams.
func WithUpstreamDeadlinesForSet(next http.Handler, requestTimeout time.Duration, podmanUpstream, mixed bool) http.Handler {
	bounded := withRequestTimeoutForSet(next, requestTimeout, podmanUpstream, mixed)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode, _ := upstreamExemptionForSet(w, r, podmanUpstream, mixed); mode != exemptNone {
			r = r.WithContext(upstream.MarkLongLived(r.Context()))
		}
		bounded.ServeHTTP(w, r)
	})
}

func isLongLivedUpstreamRequestForFlavor(w http.ResponseWriter, r *http.Request, podmanUpstream bool) bool {
	mode, _ := upstreamExemptionForFlavor(w, r, podmanUpstream)
	return mode == exemptFull
}

// upstreamExemption says which upstream deadlines a request skips.
type upstreamExemption int

const (
	// exemptNone: both the response-header and request deadlines apply.
	exemptNone upstreamExemption = iota
	// exemptHeaderOnly: skips the response-header deadline; the configured
	// request timeout still applies (GET /system/df).
	exemptHeaderOnly
	// exemptGraceBound: skips the response-header deadline; the request
	// deadline is derived from the stop grace period (stop/restart).
	exemptGraceBound
	// exemptFull: skips both deadlines.
	exemptFull
)

const (
	// defaultStopGrace is Docker's and Podman's default stop timeout.
	defaultStopGrace = 10 * time.Second
	// maxStopGrace caps a client-supplied grace period.
	maxStopGrace = time.Hour
	// stopGraceSlack covers the kill and teardown after the grace expires.
	stopGraceSlack = 30 * time.Second
)

// graceBoundDeadline returns max(configured, grace+slack).
func graceBoundDeadline(configured, grace time.Duration) time.Duration {
	if d := grace + stopGraceSlack; d > configured {
		return d
	}
	return configured
}

// stopGraceFromQuery parses the stop grace period from the request's t (Docker
// and libpod pod) and timeout (libpod container) query params. Absent or
// unparseable values use the 10s default; negative (wait forever in Docker) and
// oversized values clamp to maxStopGrace. When both keys parse, the larger wins.
func stopGraceFromQuery(r *http.Request) time.Duration {
	var best time.Duration
	found := false
	for queryKey, values := range logging.RequestQuery(r) {
		if len(values) == 0 || (!strings.EqualFold(queryKey, "t") && !strings.EqualFold(queryKey, "timeout")) {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(values[len(values)-1]), 10, 64)
		if err != nil {
			if !errors.Is(err, strconv.ErrRange) {
				continue
			}
			// Out of int64 range: treat like any oversized value.
			n = -1
		}
		var d time.Duration
		switch {
		case n < 0 || n > int64(maxStopGrace/time.Second):
			d = maxStopGrace
		default:
			d = time.Duration(n) * time.Second
		}
		if !found || d > best {
			best, found = d, true
		}
	}
	if !found {
		return defaultStopGrace
	}
	return best
}

// upstreamExemptionForFlavor classifies r. For exemptGraceBound it also
// returns the clamped stop grace period.
func upstreamExemptionForFlavor(w http.ResponseWriter, r *http.Request, podmanUpstream bool) (upstreamExemption, time.Duration) {
	return upstreamExemptionForSet(w, r, podmanUpstream, false)
}

func upstreamExemptionForSet(w http.ResponseWriter, r *http.Request, podmanUpstream, mixed bool) (upstreamExemption, time.Duration) {
	if r != nil && r.Method == http.MethodPost {
		path := requestNormalizedPath(w, r)
		path = strings.TrimPrefix(path, "/libpod")
		if matchContainerAction(path, "stop") || matchContainerAction(path, "restart") ||
			matchPodAction(path, "stop") || matchPodAction(path, "restart") {
			return exemptGraceBound, stopGraceFromQuery(r)
		}
	}
	if r != nil && r.Method == http.MethodGet {
		path := requestNormalizedPath(w, r)
		path = strings.TrimPrefix(path, "/libpod")
		if path == "/system/df" {
			return exemptHeaderOnly, 0
		}
	}
	if longLivedClassificationSet(w, r, podmanUpstream, mixed) {
		return exemptFull, 0
	}
	return exemptNone, 0
}

func longLivedClassification(w http.ResponseWriter, r *http.Request, podmanUpstream bool) bool {
	return longLivedClassificationSet(w, r, podmanUpstream, false)
}

// longLivedClassificationSet is longLivedClassification for an upstream set
// that may mix engines (mixed): follow and stream exempt a request only when
// every decoder that could serve it reads a stream.
func longLivedClassificationSet(w http.ResponseWriter, r *http.Request, podmanUpstream, mixed bool) bool {
	if r == nil {
		return false
	}
	path := requestNormalizedPath(w, r)
	nativeLibpod := false
	if nativePath, ok := strings.CutPrefix(path, "/libpod"); ok {
		path = nativePath
		nativeLibpod = true
	}
	switch r.Method {
	case http.MethodGet:
		switch {
		case path == "/events":
			return true
		case nativeLibpod && (matchContainerAction(path, "top") || matchPodAction(path, "top")):
			return decodersFor(r, true, podmanUpstream, mixed).streams(r, "stream", false)
		case podmanUpstream && matchContainerAction(path, "top"):
			// Docker's top never streams, so an endpoint of unknown engine in
			// the set keeps the deadline.
			return !mixed && decodersFor(r, false, podmanUpstream, mixed).streams(r, "stream", false)
		case matchContainerAction(path, "logs"):
			return decodersFor(r, nativeLibpod, podmanUpstream, mixed).streams(r, "follow", false)
		case matchResourceAction(path, "services", "logs"):
			// GET /services/{id}/logs?follow=1 tails a swarm service's
			// aggregated log stream the same way container logs do.
			return dockerBoolValue(r, "follow")
		case matchResourceAction(path, "tasks", "logs"):
			// GET /tasks/{id}/logs?follow=1 tails a single swarm task's log
			// stream.
			return dockerBoolValue(r, "follow")
		case nativeLibpod && path == "/containers/stats":
			// Podman's collection stats (GET /libpod/containers/stats) streams
			// by default, like the per-container route below.
			return decodersFor(r, true, podmanUpstream, mixed).streams(r, "stream", true)
		case matchContainerAction(path, "stats"):
			// Stats streams by default; only an explicitly false stream makes it
			// one-shot, mirroring the daemon's BoolValueOrDefault(stream, true).
			return decodersFor(r, nativeLibpod, podmanUpstream, mixed).streams(r, "stream", true)
		case matchContainerAction(path, "export"):
			return true
		case matchContainerAction(path, "archive"):
			// GET /containers/{id}/archive is docker cp FROM the container; a
			// large filesystem tarball can legitimately take longer than the
			// deadline to stream.
			return true
		case strings.HasPrefix(path, "/images/") && strings.HasSuffix(path, "/get"):
			return true
		case path == "/images/export":
			// GET /images/export streams a tarball of multiple images (Podman's
			// libpod multi-image export) like the single-image /images/{name}/get
			// case above.
			return true
		case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/attach/ws"):
			return true
		}
	case http.MethodPut:
		// PUT /containers/{id}/archive is docker cp INTO the container;
		// exempt for the same large-transfer reason as the GET form.
		return matchContainerAction(path, "archive")
	case http.MethodPost:
		switch {
		case path == "/build" || path == "/images/create" || path == "/images/pull" || path == "/images/load" || path == "/plugins/create":
			return true
		case strings.HasPrefix(path, "/images/") && strings.HasSuffix(path, "/push"):
			return true
		case path == "/commit" || path == "/play/kube" || (nativeLibpod && path == "/kube/play"):
			// POST /commit (Docker and libpod) snapshots a container and sends
			// no headers until it finishes; POST /libpod/play/kube and its
			// /libpod/kube/play alias pull images inline before they reply.
			return true
		case nativeLibpod && strings.HasPrefix(path, "/manifests/") &&
			((isLegacyManifestPushPath(path) && legacyManifestAPIVersion(r)) || strings.Contains(path, "/registry/")):
			// Podman manifest list pushes (legacy /push form and the v4+
			// /registry/{destination} form) stream a registry transfer like
			// image push. Manifest create and the other writes stay bounded.
			return true
		case path == "/plugins/pull":
			// Plugin pull streams registry download progress like image create.
			return true
		case strings.HasPrefix(path, "/plugins/") &&
			(strings.HasSuffix(path, "/push") || strings.HasSuffix(path, "/upgrade")):
			// Plugin push/upgrade stream a registry transfer like image push/pull.
			return true
		case matchContainerAction(path, "wait"):
			// /containers/{id}/wait blocks until the container exits.
			return true
		case isPrunePath(path):
			// Prune walks and deletes arbitrarily many objects before it
			// replies.
			return true
		case filter.IsBuildkitTunnelPath(path):
			// POST /session and POST /grpc are BuildKit's long-lived tunnel.
			// When request_body.buildkit is configured the mediator claims
			// them upstream of this handler and they never arrive here, but
			// with it unset withBuildkitMediator falls through to next — and
			// next is this deadline. The Tecnativa compat layer reaches that
			// state with no YAML at all: GRPC=1 or SESSION=1 auto-sets
			// insecure_accept_opaque_buildkit_tunnels, so a plain drop-in
			// migration would lose every build at the 60s default.
			// Sharing filter's predicate keeps the two definitions from
			// drifting the way the container-only log match already did.
			return true
		}
	}
	return false
}

// isPrunePath reports whether path is one of the Docker or libpod prune
// endpoints (libpod prefix already stripped).
func isPrunePath(path string) bool {
	switch path {
	case "/containers/prune", "/images/prune", "/volumes/prune", "/networks/prune",
		"/build/prune", "/pods/prune", "/system/prune":
		return true
	}
	return false
}

// matchContainerAction reports whether path is /containers/{name}/{action}.
// dockerd registers the container routes as /containers/{name:.*}/{action}, so
// a legacy link alias such as "a/b" is addressable and the name is everything
// before the final action, not the first segment. Splitting on the first slash
// classified GET /containers/a/b/logs?follow=1 as a finite request that kept an
// ordinary concurrency slot and its deadline. Podman's native libpod routes
// use a single-segment name; a nested name there never routes upstream, so
// matching it too only classifies a request the daemon rejects.
func matchContainerAction(path, action string) bool {
	name, ok := apipath.DockerContainerAction(path, action)
	return ok && name != ""
}

// matchResourceAction reports whether path is exactly /{resource}/{id}/{action},
// e.g. matchResourceAction(path, "services", "logs") for
// /services/{id}/logs.
func matchResourceAction(path, resource, action string) bool {
	rest, ok := strings.CutPrefix(path, "/"+resource+"/")
	if !ok {
		return false
	}
	id, act, ok := strings.Cut(rest, "/")
	if !ok || id == "" {
		return false
	}
	return act == action
}

// matchPodAction reports whether path is exactly /pods/{id}/{action}.
func matchPodAction(path, action string) bool {
	rest, ok := strings.CutPrefix(path, "/pods/")
	if !ok {
		return false
	}
	id, act, ok := strings.Cut(rest, "/")
	if !ok || id == "" {
		return false
	}
	return act == action
}

// queryDecoders is the set of query decoders that could read a follow or
// stream parameter for one request. A request is exempt from the deadline only
// when every decoder in the set reads a stream, so any disagreement or
// ambiguity keeps the deadline.
type queryDecoders struct {
	docker bool
	native bool
	compat bool
}

// rawPathSelectsNativeDecoder mirrors how Podman picks its decoder: the
// request counts as libpod when the third "/"-separated element of the URL's
// escaped form is exactly "libpod" (apiutil.IsLibpodRequest splits
// URL.String()). That is true for /v5.0.0/libpod/... and for an unversioned
// /containers/libpod/..., and false for /containers/%6cibpod/....
func rawPathSelectsNativeDecoder(r *http.Request) bool {
	parts := strings.SplitN(r.URL.EscapedPath(), "/", 4)
	return len(parts) >= 3 && parts[2] == "libpod"
}

// decodersFor lists the decoders that may serve r. nativeRoute is true for a
// /libpod route, which uses the native decoder. A compat route whose escaped
// path selects Podman's native decoder (a container named libpod) is decoded
// by it alone. Otherwise a Podman upstream decodes compat routes with the
// compat decoder, and a Docker upstream only ever uses Docker's rules. mixed
// adds Docker's rules for compat routes when a Docker daemon may sit in a set
// that was forced to Podman.
func decodersFor(r *http.Request, nativeRoute, podmanUpstream, mixed bool) queryDecoders {
	if nativeRoute {
		return queryDecoders{native: true}
	}
	if !podmanUpstream {
		return queryDecoders{docker: true}
	}
	if rawPathSelectsNativeDecoder(r) {
		return queryDecoders{docker: mixed, native: true}
	}
	return queryDecoders{docker: mixed, compat: true}
}

// streams reports whether every decoder in d reads key as a stream, with def
// applying when the key is absent.
func (d queryDecoders) streams(r *http.Request, key string, def bool) bool {
	if d.docker && !dockerBoolValueOrDefault(r, key, def) {
		return false
	}
	if d.native && !podmanNativeAllStreams(r, key, def) {
		return false
	}
	if d.compat && !podmanCompatAllStreams(r, key, def) {
		return false
	}
	return true
}

// podmanNativeAllStreams reads key the way Podman's libpod decoder does.
// gorilla/schema assigns differently-cased spellings of one field in map
// order, so the result depends on that order. Each exact-case spelling counts
// by its last value, empty values are skipped (the default stays), and every
// remaining spelling must parse true. The default applies only when no
// spelling carries a value.
func podmanNativeAllStreams(r *http.Request, key string, def bool) bool {
	seen := false
	for queryKey, values := range logging.RequestQuery(r) {
		if !strings.EqualFold(queryKey, key) || len(values) == 0 {
			continue
		}
		value := values[len(values)-1]
		if value == "" {
			continue
		}
		seen = true
		if value == "on" {
			continue
		}
		if parsed, err := strconv.ParseBool(value); err != nil || !parsed {
			return false
		}
	}
	if !seen {
		return def
	}
	return true
}

// podmanCompatAllStreams reads key the way Podman's compatibility decoder
// does: Docker's falsy set (empty, 0, no, false, none), case-insensitive keys,
// last value per exact-case spelling. Every present spelling must be truthy,
// and the default applies only when none is present.
func podmanCompatAllStreams(r *http.Request, key string, def bool) bool {
	present := false
	for queryKey, values := range logging.RequestQuery(r) {
		if !strings.EqualFold(queryKey, key) || len(values) == 0 {
			continue
		}
		present = true
		switch strings.ToLower(strings.TrimSpace(values[len(values)-1])) {
		case "", "0", "no", "false", "none":
			return false
		}
	}
	if !present {
		return def
	}
	return true
}

// podmanBoolValue mirrors the gorilla/schema bool conversion used by Podman's
// libpod handlers. Query keys are case-insensitive and the last repeated value
// within each identically-cased key group wins. gorilla/schema visits distinct
// case-folded groups in map order, so any truthy group is treated as streaming
// to avoid applying a deadline to a response Podman may stream. strconv.ParseBool
// spellings and the exact lowercase value "on" are accepted; omitted, invalid,
// and false-only groups remain finite.
func podmanBoolValue(r *http.Request, key string) bool {
	for queryKey, values := range logging.RequestQuery(r) {
		if !strings.EqualFold(queryKey, key) || len(values) == 0 {
			continue
		}
		value := values[len(values)-1]
		if value == "on" {
			return true
		}
		parsed, err := strconv.ParseBool(value)
		if err == nil && parsed {
			return true
		}
	}
	return false
}

// podmanBoolValueOrDefault is podmanBoolValue for a parameter Podman
// pre-populates with def before decoding. A key that is absent, or present only
// with an empty value (which gorilla/schema skips), leaves def in force; an
// explicit false, or an invalid value, makes the request finite.
func podmanBoolValueOrDefault(r *http.Request, key string, def bool) bool {
	present := false
	for queryKey, values := range logging.RequestQuery(r) {
		if !strings.EqualFold(queryKey, key) || len(values) == 0 {
			continue
		}
		value := values[len(values)-1]
		if value == "" {
			continue
		}
		present = true
		if value == "on" {
			return true
		}
		if parsed, err := strconv.ParseBool(value); err == nil && parsed {
			return true
		}
	}
	if !present {
		return def
	}
	return false
}

func podmanCompatBoolValue(r *http.Request, key string) bool {
	possible, _ := podmanCompatBoolResults(r, key, false)
	return possible
}

// podmanCompatBoolResults reports whether any and whether every matching
// spelling decodes true. An absent key retains def and an empty value is false.
func podmanCompatBoolResults(r *http.Request, key string, def bool) (possible, definite bool) {
	present := false
	definite = true
	// Podman's compatibility decoder uses the Docker falsy set, but retains
	// gorilla/schema's case-insensitive field lookup and per-key last value.
	for queryKey, values := range logging.RequestQuery(r) {
		if !strings.EqualFold(queryKey, key) || len(values) == 0 {
			continue
		}
		present = true
		switch strings.ToLower(strings.TrimSpace(values[len(values)-1])) {
		case "", "0", "no", "false", "none":
			definite = false
		default:
			possible = true
		}
	}
	if !present {
		return def, def
	}
	return possible, definite
}

// dockerBoolValue mirrors the daemon's api/server/httputils.BoolValue: a query
// value is false only when empty or one of "0"/"no"/"false"/"none"
// (case-insensitive), and true otherwise. Matching dockerd's own parsing keeps
// the long-lived-request classification consistent with how the daemon will
// actually treat ?follow=/?stream= — e.g. follow=yes streams at the daemon, so
// it must be exempt from the request deadline here too, not just follow=1.
func dockerBoolValue(r *http.Request, key string) bool {
	switch strings.ToLower(strings.TrimSpace(logging.RequestQuery(r).Get(key))) {
	case "", "0", "no", "false", "none":
		return false
	default:
		return true
	}
}

// dockerBoolValueOrDefault mirrors httputils.BoolValueOrDefault: an absent key
// returns def; a present key (including an empty value) is parsed by
// dockerBoolValue. Used for ?stream=, which the daemon defaults to true.
func dockerBoolValueOrDefault(r *http.Request, key string, def bool) bool {
	if _, ok := logging.RequestQuery(r)[key]; !ok {
		return def
	}
	return dockerBoolValue(r, key)
}

func requestNormalizedPath(w http.ResponseWriter, r *http.Request) string {
	if meta := logging.MetaForRequest(w, r); meta != nil && meta.NormPath != "" {
		return meta.NormPath
	}
	return filter.NormalizePath(r.URL.Path)
}

// legacyManifestAPIVersion reports whether the request's API version prefix
// can reach Podman's legacy /manifests/{name}/push route, which is registered
// only for versions 0 through 3. From v4 on the same shape is a manifest
// create for a name ending in "push". An unversioned request keeps the legacy
// reading; a version that can't be parsed doesn't get it.
func legacyManifestAPIVersion(r *http.Request) bool {
	major, _, present, ok := apipath.VersionPrefixMajorMinor(r.URL.Path)
	if !present {
		return true
	}
	return ok && major < 4
}

// isLegacyManifestPushPath reports whether path, with the /libpod prefix
// already cut, is Podman's legacy manifest push route,
// /manifests/{name}/push. Podman registers {name} there as a single segment
// (gorilla/mux's default pattern, unlike the {name:.*} of its v4 routes), so
// only that exact three-segment shape counts. A suffix match would also catch
// a v4 manifest create for a repository whose name ends in "push", such as
// POST /libpod/manifests/example.com/foo/push.
func isLegacyManifestPushPath(path string) bool {
	rest, ok := strings.CutPrefix(path, "/manifests/")
	if !ok {
		return false
	}
	name, last, ok := strings.Cut(rest, "/")
	return ok && name != "" && last == "push"
}
