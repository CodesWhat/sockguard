package cmd

import (
	"net/http"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// The three endpoint lists config validation probes rules against are derived
// from the route table, so a route added there with the right Effect, Hook or
// BodySensitive flag is probed with no second edit. This file holds the
// derivation and the few places the table and the probes deliberately differ.
//
//   - bodySensitiveWriteEndpoints: every row with BodySensitive set. Refused at
//     startup unless request_body covers the route or
//     insecure_allow_body_blind_writes is set.
//   - sensitiveExfilEndpoints: every row whose Effect is exfil, less the rows in
//     exfilNotProbed. Refused unless insecure_allow_read_exfiltration is set.
//   - buildkitTunnelEndpoints: every row with the BuildKit tunnel hook, less the
//     rows in tunnelNotProbed. Refused unless the tunnel is acknowledged or
//     request_body.buildkit is configured.
//
// All three are startup refusals, so a route probed here that was not before
// can turn a config that starts today into one that does not. That is why the
// *NotProbed sets exist: each row in them is a gap, recorded as drift in
// route_parity_test.go, that stays open until a release is willing to refuse
// the configs it would reach.

// catalogSample spells a table pattern the way the endpoint lists do: every
// parameter is "sockguard-test", and a trailing slash is dropped, since the
// path is normalized before any rule sees it.
func catalogSample(pattern string) string {
	return strings.TrimSuffix(knownRouteParameter.ReplaceAllString(pattern, "sockguard-test"), "/")
}

// catalogShape is the language a row's identifier placeholder stands for. A
// greedy name is a path. An escaped greedy catch-all that ends the template,
// which today is only the image SCP route, is read as Podman's router reads it,
// so it may be empty or end on the empty segment a trailing slash leaves.
func catalogShape(e route.Entry) catalogIdentifierShape {
	if e.Name != route.NameGreedy {
		return catalogIdentifierSegment
	}
	if e.Escaped && strings.HasSuffix(e.Pattern, "}") {
		return catalogIdentifierRoutePath
	}
	return catalogIdentifierPath
}

// legacySegmentShape holds the rows whose placeholder the lists still spell as
// one segment although the route is greedy. Spelling it as a path would make a
// rule that reaches the route only through a slash-bearing name count as
// reaching it, which can turn a config that starts today into a refusal.
var legacySegmentShape = map[string]string{
	"POST /exec/{name:.*}/start": "moby registers exec routes as {name:.*}, but the body-sensitive probe spells one segment; a rule admitting only a slash-bearing exec id is not probed",
}

// pathExclusions are the routes a catch-all row shares its prefix with and
// that an earlier handler owns, so the probe must not count them as reaching
// the catch-all.
var pathExclusions = map[string][]catalogPathExclusion{
	"POST /libpod/images/scp/{name:.*}": {
		{path: "/libpod/images/scp/push"},
		{path: "/libpod/images/scp/tag"},
		{path: "/libpod/images/scp/untag"},
		{path: "/libpod/images/scp/sockguard-test/push", identifierShape: catalogIdentifierPath},
		{path: "/libpod/images/scp/sockguard-test/tag", identifierShape: catalogIdentifierPath},
		{path: "/libpod/images/scp/sockguard-test/untag", identifierShape: catalogIdentifierPath},
	},
	"POST /libpod/manifests/{name:.*}": {
		{path: "/libpod/manifests/sockguard-test/registry/sockguard-test", identifierShape: catalogIdentifierPath},
	},
}

// exfilNotProbed holds the rows whose Effect is exfil but that are not on the
// exfil list. Probing them would refuse a config that allows only that route
// and starts today, so they are warned about instead (derivedRouteWarnings).
var exfilNotProbed = map[string]string{
	"GET /debug/pprof/cmdline": "the list probes /debug/pprof/{name} with one name, so a rule that admits only this literal route is not matched against it",
	"GET /debug/pprof/profile": "the list probes /debug/pprof/{name} with one name, so a rule that admits only this literal route is not matched against it",
	"GET /debug/pprof/symbol":  "the list probes /debug/pprof/{name} with one name, so a rule that admits only this literal route is not matched against it",
	"GET /debug/pprof/trace":   "the list probes /debug/pprof/{name} with one name, so a rule that admits only this literal route is not matched against it",
	"POST /debug/pprof/symbol": "the list probes /debug/pprof/{name} with one name, so a rule that admits only this literal route is not matched against it",
}

// tunnelNotProbed holds the BuildKit Control methods the tunnel list does not
// probe. The list probes Control/Solve as the representative of the native
// gRPC service. A rule that admits one of the others is warned about instead
// (derivedRouteWarnings), since refusing it would break a config that starts
// today.
var tunnelNotProbed = map[string]string{
	"POST /moby.buildkit.v1.Control/DiskUsage":          "Control/Solve stands for the native gRPC service",
	"POST /moby.buildkit.v1.Control/Info":               "Control/Solve stands for the native gRPC service",
	"POST /moby.buildkit.v1.Control/ListWorkers":        "Control/Solve stands for the native gRPC service",
	"POST /moby.buildkit.v1.Control/ListenBuildHistory": "Control/Solve stands for the native gRPC service",
	"POST /moby.buildkit.v1.Control/Prune":              "Control/Solve stands for the native gRPC service",
	"POST /moby.buildkit.v1.Control/Session":            "Control/Solve stands for the native gRPC service",
	"POST /moby.buildkit.v1.Control/Status":             "Control/Solve stands for the native gRPC service",
	"POST /moby.buildkit.v1.Control/UpdateBuildHistory": "Control/Solve stands for the native gRPC service",
}

// routeWarning is one table row a rule can admit without the startup refusals
// seeing it. The warning wording is the only thing here that is not table data.
type routeWarning struct {
	method  string
	path    string
	exposes string
}

const (
	pprofExposes           = "exposes daemon profiling and runtime data"
	buildkitControlExposes = "is a BuildKit Control gRPC method that rides the opaque BuildKit tunnel, which sockguard cannot inspect once opened"
)

// derivedRouteWarnings returns the rows the refusal lists leave out on purpose:
// every table row in exfilNotProbed or tunnelNotProbed. The rows come from the
// table, so a row added to either set is warned about with no second list.
func derivedRouteWarnings() []routeWarning {
	var out []routeWarning
	for _, e := range route.Entries() {
		key := rowKey(e)
		exposes := ""
		if _, ok := exfilNotProbed[key]; ok {
			exposes = pprofExposes
		} else if _, ok := tunnelNotProbed[key]; ok {
			exposes = buildkitControlExposes
		} else {
			continue
		}
		out = append(out, routeWarning{method: e.Method, path: catalogSample(e.Pattern), exposes: exposes})
	}
	return out
}

func rowKey(e route.Entry) string { return e.Method + " " + e.Pattern }

// derivedBodySensitiveWriteEndpoints returns the body-sensitive write list: the
// flagged table rows, then the routes the table cannot hold.
func derivedBodySensitiveWriteEndpoints() []bodySensitiveWriteEndpoint {
	var out []bodySensitiveWriteEndpoint
	for _, e := range route.Entries() {
		if !e.BodySensitive {
			continue
		}
		shape := catalogShape(e)
		if _, legacy := legacySegmentShape[rowKey(e)]; legacy {
			shape = catalogIdentifierSegment
		}
		out = append(out, bodySensitiveWriteEndpoint{
			method:          e.Method,
			path:            catalogSample(e.Pattern),
			identifierShape: shape,
			exclusions:      pathExclusions[rowKey(e)],
		})
	}
	// Moby's experimental checkpoint routes. The catalog and the table are
	// built from the stable API, so neither has them, but a daemon started
	// with --experimental serves them and they write checkpoint state.
	return append(out,
		bodySensitiveWriteEndpoint{method: http.MethodPost, path: "/containers/sockguard-test/checkpoints", identifierShape: catalogIdentifierPath},
		bodySensitiveWriteEndpoint{method: http.MethodDelete, path: "/containers/sockguard-test/checkpoints/sockguard-test"},
	)
}

// derivedSensitiveExfilEndpoints returns the exfil list: the table rows whose
// Effect is exfil, then the routes the table cannot hold.
func derivedSensitiveExfilEndpoints() []sensitiveExfilEndpoint {
	var out []sensitiveExfilEndpoint
	for _, e := range route.Entries() {
		if e.Effect != route.EffectExfil {
			continue
		}
		if _, skipped := exfilNotProbed[rowKey(e)]; skipped {
			continue
		}
		out = append(out, sensitiveExfilEndpoint{
			method:          e.Method,
			path:            catalogSample(e.Pattern),
			identifierShape: catalogShape(e),
			exclusions:      pathExclusions[rowKey(e)],
		})
	}
	// GET /containers/{name}/checkpoints?dir=<host path> lists the entries of a
	// caller-selected directory on the daemon host (experimental only), so it is
	// a host-directory enumeration primitive. Not in the stable catalog.
	return append(out, sensitiveExfilEndpoint{method: http.MethodGet, path: "/containers/sockguard-test/checkpoints", identifierShape: catalogIdentifierPath})
}

// derivedBuildkitTunnelEndpoints returns the tunnel list: the table rows that
// carry the BuildKit tunnel hook. POST /session (the frontend/session bridge)
// and POST /grpc (the moby.buildkit.v1.Control service tunneled over an HTTP/1.1
// hijack) are still used by current Buildx despite Engine API 1.53 deprecating
// both. Neither carries a request body sockguard can bound or inspect once
// opened, so admitting either needs insecure_accept_opaque_buildkit_tunnels
// rather than the bounded-exec insecure_allow_body_blind_writes hatch.
// Control/Solve is the representative native gRPC method: sockguard's net/http
// server has no h2c support today, so a native-gRPC path cannot reach an
// operator-authored rule yet, but a rule that would admit one is a live gap for
// the day it does.
func derivedBuildkitTunnelEndpoints() []buildkitTunnelEndpoint {
	var out []buildkitTunnelEndpoint
	for _, e := range route.Entries() {
		if e.Hook != route.HookBuildkitTunnel {
			continue
		}
		if _, skipped := tunnelNotProbed[rowKey(e)]; skipped {
			continue
		}
		out = append(out, buildkitTunnelEndpoint{method: e.Method, path: catalogSample(e.Pattern)})
	}
	return out
}
