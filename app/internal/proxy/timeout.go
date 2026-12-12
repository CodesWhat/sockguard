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
	"github.com/codeswhat/sockguard/v3/app/internal/route"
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
	if r == nil {
		return exemptNone, 0
	}
	rc := routeForRequest(w, r)
	switch rc.stream {
	case route.StreamGraceBound:
		if rc.ok {
			return exemptGraceBound, stopGraceFromQuery(r)
		}
	case route.StreamHeaderOnly:
		if rc.ok {
			return exemptHeaderOnly, 0
		}
	}
	if longLivedForRoute(r, rc, podmanUpstream, mixed) {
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
	return longLivedForRoute(r, routeForRequest(w, r), podmanUpstream, mixed)
}

// longLivedForRoute reads the route's stream class. Classes that depend on the
// query (follow, stream) are decoded here, because Docker and Podman read the
// same parameter differently.
func longLivedForRoute(r *http.Request, rc routeClass, podmanUpstream, mixed bool) bool {
	if !rc.ok {
		return false
	}
	switch rc.stream {
	case route.StreamAlways:
		return true
	case route.StreamLongFinite:
		// The legacy manifest push route exists only below API v4; from v4 the
		// same path is a manifest create and keeps the deadline.
		if route.Legacy(route.ConsumerProxy, rc.id) == route.OverrideLegacyAPIVersion {
			return legacyManifestAPIVersion(r)
		}
		return true
	case route.StreamQueryFollow:
		if rc.kind == route.KindService || rc.kind == route.KindTask {
			// GET /services/{id}/logs and /tasks/{id}/logs tail a swarm
			// service's or task's log stream the way container logs do.
			return dockerBoolValue(r, "follow")
		}
		return decodersFor(r, rc.native, podmanUpstream, mixed).streams(r, "follow", false)
	case route.StreamQueryStreamDefTrue:
		// Stats streams by default; only an explicitly false stream makes it
		// one-shot, mirroring the daemon's BoolValueOrDefault(stream, true).
		return decodersFor(r, rc.native, podmanUpstream, mixed).streams(r, "stream", true)
	case route.StreamQueryStream:
		switch {
		case rc.native:
			return decodersFor(r, true, podmanUpstream, mixed).streams(r, "stream", false)
		case podmanUpstream && rc.kind == route.KindContainer:
			// Docker's top never streams, so an endpoint of unknown engine in
			// the set keeps the deadline.
			return !mixed && decodersFor(r, false, podmanUpstream, mixed).streams(r, "stream", false)
		}
	}
	return false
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
