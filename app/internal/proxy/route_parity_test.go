package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
	"github.com/codeswhat/sockguard/v3/app/internal/route/routetest"
)

// parityQueries are the query strings each sample is classified under. They
// cover the three ways a route's stream class can depend on the query.
var parityQueries = []string{"", "follow=1", "stream=1", "stream=0"}

// wantStreaming is what the route table says IsStreamingRequestForFlavor
// returns for one request: whether the concurrency caps hand the request the
// stream cap instead.
func wantStreaming(e route.Entry, query string, podmanUpstream bool) bool {
	switch e.Stream {
	case route.StreamAlways, route.StreamUpgrade:
		return true
	case route.StreamQueryFollow:
		return strings.Contains(query, "follow=1")
	case route.StreamQueryStreamDefTrue:
		return !strings.Contains(query, "stream=0")
	case route.StreamQueryStream:
		// Podman's native top honors ?stream; the compat top does only on a
		// Podman upstream, and Docker never streams it.
		return strings.Contains(query, "stream=1") && (e.Flavor == route.FlavorLibpod || podmanUpstream)
	}
	return false
}

// wantExemption is what the table says upstreamExemptionForFlavor returns. ok
// is false where the table leaves the answer to another layer (an upgraded
// connection is hijacked, not timed out).
func wantExemption(e route.Entry, query string, podmanUpstream bool) (mode upstreamExemption, ok bool) {
	switch e.Stream {
	case route.StreamUpgrade:
		return exemptNone, false
	case route.StreamAlways, route.StreamLongFinite:
		return exemptFull, true
	case route.StreamGraceBound:
		return exemptGraceBound, true
	case route.StreamHeaderOnly:
		return exemptHeaderOnly, true
	case route.StreamQueryFollow, route.StreamQueryStreamDefTrue, route.StreamQueryStream:
		if wantStreaming(e, query, podmanUpstream) {
			return exemptFull, true
		}
	}
	return exemptNone, true
}

func exemptionName(m upstreamExemption) string {
	switch m {
	case exemptNone:
		return "none"
	case exemptHeaderOnly:
		return "header-only"
	case exemptGraceBound:
		return "grace-bound"
	case exemptFull:
		return "full"
	}
	return "?"
}

// TestRouteParity runs proxy's stream and timeout classifiers over every
// route.Sample, under each query and both upstream flavors, and holds them to
// the route table's Stream class.
func TestRouteParity(t *testing.T) {
	found := routetest.Found{}
	for _, s := range route.Samples() {
		var e route.Entry
		matched := false
		if m, ok := route.Lookup(s.Method, normalizedForParity(s.Path)); ok {
			e, matched = m.Entry(), true
		}

		if got, want := IsAlwaysStreamingPath(s.Method, normalizedForParity(s.Path)), matched && (e.Stream == route.StreamAlways || e.Stream == route.StreamUpgrade); got != want {
			found.Add(s, "always-streaming", normalizedForParity(s.Path)+": got "+boolText(got)+", want "+boolText(want))
		}

		for _, query := range parityQueries {
			for _, podman := range []bool{false, true} {
				r := &http.Request{Method: s.Method, URL: &url.URL{Path: s.Path, RawQuery: query}, Header: http.Header{}}
				w := httptest.NewRecorder()
				label := " (query " + query + ", podman upstream " + boolText(podman) + ")"

				wantStream := matched && wantStreaming(e, query, podman)
				if got := IsStreamingRequestForFlavor(w, r, podman); got != wantStream {
					found.Add(s, "streaming", "got "+boolText(got)+", want "+boolText(wantStream)+label)
				}

				got, _ := upstreamExemptionForFlavor(w, r, podman)
				want, specified := exemptNone, true
				if matched {
					want, specified = wantExemption(e, query, podman)
				}
				if specified && got != want {
					found.Add(s, "exemption", "got "+exemptionName(got)+", want "+exemptionName(want)+label)
				}
			}
		}
	}
	routetest.Compare(t, found, knownDrift)
}

// normalizedForParity is the path the classifiers see: requestNormalizedPath
// falls back to filter.NormalizePath when no request metadata is attached.
func normalizedForParity(p string) string { return filter.NormalizePath(p) }

func boolText(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// knownDrift is every current disagreement between proxy's stream and timeout
// classifiers and the route table, each with why it exists.
//
// Two kinds of drift. The libpod container routes take one segment in Podman,
// but proxy applies the Docker greedy grammar (route.OverrideLibpodGrammar) to
// libpod paths after cutting the prefix, so GET /libpod/containers/a/b/logs?follow=1
// streams here and is a 404 upstream. That is harmless but it is drift. The
// other two are one-offs noted on their entries.
const libpodGreedyReason = "route.Legacy applies Docker's greedy {name:.*} grammar to libpod paths; Podman's name is one segment, so a nested name classifies here and 404s upstream"

var knownDrift = routetest.Drift{
	"GET /libpod/containers/{name}/archive | exemption":      libpodGreedyReason,
	"GET /libpod/containers/{name}/export | exemption":       libpodGreedyReason,
	"GET /libpod/containers/{name}/logs | exemption":         libpodGreedyReason,
	"GET /libpod/containers/{name}/logs | streaming":         libpodGreedyReason,
	"GET /libpod/containers/{name}/stats | exemption":        libpodGreedyReason,
	"GET /libpod/containers/{name}/stats | streaming":        libpodGreedyReason,
	"GET /libpod/containers/{name}/top | exemption":          libpodGreedyReason,
	"GET /libpod/containers/{name}/top | streaming":          libpodGreedyReason,
	"POST /libpod/containers/{name}/restart | exemption":     libpodGreedyReason,
	"POST /libpod/containers/{name}/stop | exemption":        libpodGreedyReason,
	"POST /libpod/containers/{name}/wait | always-streaming": libpodGreedyReason,
	"POST /libpod/containers/{name}/wait | exemption":        libpodGreedyReason,
	"POST /libpod/containers/{name}/wait | streaming":        libpodGreedyReason,
	"PUT /libpod/containers/{name}/archive | exemption":      libpodGreedyReason,

	"POST /exec/{name:.*}/start | always-streaming": "route.OverrideSingleSegment keeps the one-segment reading apipath.IsExecStartPath has; moby registers {name:.*}, so a hijack on /exec/a/b/start is not recognized",
	"POST /exec/{name:.*}/start | streaming":        "same single-segment exec start reading as always-streaming",

	"POST /libpod/manifests/{name}/push | exemption": "the legacy manifest push route exists only for API versions below 4 (legacyManifestAPIVersion), so under /v5.8.1-dev the same path is a manifest create and keeps the deadline; the table's Stream cannot depend on the version prefix",
}
