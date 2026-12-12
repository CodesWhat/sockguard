package proxy

import (
	"net/http"
	"strings"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

// This file holds the classifiers as they stood before they read the route
// table (matchContainerAction and its siblings, the libpod prefix cut, the
// per-path switch). TestClassifiersMatchPreRouteTable runs them against the
// table-driven versions over a generated corpus, so the move onto the table
// can be shown to change no answer the old code gave.

func oldUpstreamExemptionForSet(w http.ResponseWriter, r *http.Request, podmanUpstream, mixed bool) (upstreamExemption, time.Duration) {
	if r != nil && r.Method == http.MethodPost {
		path := requestNormalizedPath(w, r)
		path = strings.TrimPrefix(path, "/libpod")
		if oldMatchContainerAction(path, "stop") || oldMatchContainerAction(path, "restart") ||
			oldMatchPodAction(path, "stop") || oldMatchPodAction(path, "restart") {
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
	if oldLongLivedClassificationSet(w, r, podmanUpstream, mixed) {
		return exemptFull, 0
	}
	return exemptNone, 0
}

func oldLongLivedClassificationSet(w http.ResponseWriter, r *http.Request, podmanUpstream, mixed bool) bool {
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
		case nativeLibpod && (oldMatchContainerAction(path, "top") || oldMatchPodAction(path, "top")):
			return decodersFor(r, true, podmanUpstream, mixed).streams(r, "stream", false)
		case podmanUpstream && oldMatchContainerAction(path, "top"):
			// Docker's top never streams, so an endpoint of unknown engine in
			// the set keeps the deadline.
			return !mixed && decodersFor(r, false, podmanUpstream, mixed).streams(r, "stream", false)
		case oldMatchContainerAction(path, "logs"):
			return decodersFor(r, nativeLibpod, podmanUpstream, mixed).streams(r, "follow", false)
		case oldMatchResourceAction(path, "services", "logs"):
			// GET /services/{id}/logs?follow=1 tails a swarm service's
			// aggregated log stream the same way container logs do.
			return dockerBoolValue(r, "follow")
		case oldMatchResourceAction(path, "tasks", "logs"):
			// GET /tasks/{id}/logs?follow=1 tails a single swarm task's log
			// stream.
			return dockerBoolValue(r, "follow")
		case nativeLibpod && path == "/containers/stats":
			// Podman's collection stats (GET /libpod/containers/stats) streams
			// by default, like the per-container route below.
			return decodersFor(r, true, podmanUpstream, mixed).streams(r, "stream", true)
		case oldMatchContainerAction(path, "stats"):
			// Stats streams by default; only an explicitly false stream makes it
			// one-shot, mirroring the daemon's BoolValueOrDefault(stream, true).
			return decodersFor(r, nativeLibpod, podmanUpstream, mixed).streams(r, "stream", true)
		case oldMatchContainerAction(path, "export"):
			return true
		case oldMatchContainerAction(path, "archive"):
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
		return oldMatchContainerAction(path, "archive")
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
		case oldMatchContainerAction(path, "wait"):
			// /containers/{id}/wait blocks until the container exits.
			return true
		case oldIsPrunePath(path):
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

func oldIsPrunePath(path string) bool {
	switch path {
	case "/containers/prune", "/images/prune", "/volumes/prune", "/networks/prune",
		"/build/prune", "/pods/prune", "/system/prune":
		return true
	}
	return false
}

func oldMatchContainerAction(path, action string) bool {
	name, ok := apipath.DockerContainerAction(path, action)
	return ok && name != ""
}

func oldMatchResourceAction(path, resource, action string) bool {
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

func oldMatchPodAction(path, action string) bool {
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

func oldIsAlwaysStreamingPath(method, path string) bool {
	if filter.IsHijackCandidatePath(method, path) {
		return true
	}
	path = strings.TrimPrefix(path, "/libpod")
	switch method {
	case http.MethodGet:
		return path == "/events" || strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/attach/ws")
	case http.MethodPost:
		return oldMatchContainerAction(path, "wait")
	default:
		return false
	}
}

func oldIsStreamingRequest(w http.ResponseWriter, r *http.Request, podmanUpstream, forApproval bool) bool {
	if r == nil {
		return false
	}
	path := requestNormalizedPath(w, r)
	if oldIsAlwaysStreamingPath(r.Method, path) {
		return true
	}
	if r.Method != http.MethodGet {
		return false
	}
	path, nativeLibpod := strings.CutPrefix(path, "/libpod")
	switch {
	case nativeLibpod && (oldMatchContainerAction(path, "top") || oldMatchPodAction(path, "top")):
		return podmanBoolValue(r, "stream")
	case podmanUpstream && oldMatchContainerAction(path, "top"):
		return podmanCompatBoolValue(r, "stream")
	case oldMatchContainerAction(path, "logs"):
		docker := dockerBoolValue(r, "follow")
		if podmanUpstream {
			return podmanCompatStream(r, "follow", false, docker, forApproval)
		}
		return docker
	case oldMatchResourceAction(path, "services", "logs"), oldMatchResourceAction(path, "tasks", "logs"):
		return dockerBoolValue(r, "follow")
	case nativeLibpod && (path == "/containers/stats" || (forApproval && oldMatchContainerAction(path, "stats"))):
		return podmanBoolValueOrDefault(r, "stream", true)
	case oldMatchContainerAction(path, "stats"):
		docker := dockerBoolValueOrDefault(r, "stream", true)
		if podmanUpstream {
			return podmanCompatStream(r, "stream", true, docker, forApproval)
		}
		return docker
	}
	return false
}
