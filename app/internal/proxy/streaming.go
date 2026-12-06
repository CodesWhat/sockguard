package proxy

import (
	"net/http"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

// IsStreamingRequest reports whether r is an open-ended stream that holds a
// connection for as long as a client cares to keep it: events, followed
// container, service and task logs, streaming stats (including Podman's
// collection GET /libpod/containers/stats), Podman top?stream, wait,
// attach, and exec start (which hijacks). The
// rate-limit middleware exempts these from the concurrency caps and bounds
// them with the separate stream cap instead.
//
// It is deliberately narrower than the upstream-timeout classifier. Build,
// prune, image pull/push/load, export and archive are long but finite, heavy
// operations, and max_inflight is exactly what should bound how many of them
// run at once, so they keep counting. Libpod paths are normalized to their
// Docker form before matching.
func IsStreamingRequest(w http.ResponseWriter, r *http.Request) bool {
	return IsStreamingRequestForFlavor(w, r, false)
}

// IsStreamingRequestForFlavor is IsStreamingRequest with the upstream flavor
// known. A Podman upstream also streams the compat GET /containers/{id}/top
// when stream is true, which a Docker daemon ignores.
func IsStreamingRequestForFlavor(w http.ResponseWriter, r *http.Request, podmanUpstream bool) bool {
	return isStreamingRequest(w, r, podmanUpstream, false)
}

// MayStreamForApproval excludes a hold if either supported query interpretation
// can produce a stream. This wider check never changes concurrency accounting.
func MayStreamForApproval(w http.ResponseWriter, r *http.Request, podmanUpstream bool) bool {
	return isStreamingRequest(w, r, podmanUpstream, true)
}

// IsAlwaysStreamingPath reports whether the method and normalized path alone
// require the streaming or upgrade path, regardless of query or engine flavor.
func IsAlwaysStreamingPath(method, path string) bool {
	if filter.IsHijackCandidatePath(method, path) {
		return true
	}
	path = strings.TrimPrefix(path, "/libpod")
	switch method {
	case http.MethodGet:
		return path == "/events" || strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/attach/ws")
	case http.MethodPost:
		return matchContainerAction(path, "wait")
	default:
		return false
	}
}

func isStreamingRequest(w http.ResponseWriter, r *http.Request, podmanUpstream, forApproval bool) bool {
	if r == nil {
		return false
	}
	path := requestNormalizedPath(w, r)
	if IsAlwaysStreamingPath(r.Method, path) {
		return true
	}
	if r.Method != http.MethodGet {
		return false
	}
	path, nativeLibpod := strings.CutPrefix(path, "/libpod")
	switch {
	case nativeLibpod && (matchContainerAction(path, "top") || matchPodAction(path, "top")):
		return podmanBoolValue(r, "stream")
	case podmanUpstream && matchContainerAction(path, "top"):
		return podmanCompatBoolValue(r, "stream")
	case matchContainerAction(path, "logs"):
		docker := dockerBoolValue(r, "follow")
		if podmanUpstream {
			return podmanCompatStream(r, "follow", false, docker, forApproval)
		}
		return docker
	case matchResourceAction(path, "services", "logs"), matchResourceAction(path, "tasks", "logs"):
		return dockerBoolValue(r, "follow")
	case nativeLibpod && (path == "/containers/stats" || (forApproval && matchContainerAction(path, "stats"))):
		return podmanBoolValueOrDefault(r, "stream", true)
	case matchContainerAction(path, "stats"):
		docker := dockerBoolValueOrDefault(r, "stream", true)
		if podmanUpstream {
			return podmanCompatStream(r, "stream", true, docker, forApproval)
		}
		return docker
	}
	return false
}

// podmanCompatStream uses both Docker's first-value reading and Podman's
// last-value reading across case variants. A possible stream cannot be held.
// An ambiguous request keeps its ordinary concurrency slot for its whole life.
func podmanCompatStream(r *http.Request, key string, def, docker, forApproval bool) bool {
	possible, definite := podmanCompatBoolResults(r, key, def)
	if forApproval {
		return docker || possible
	}
	return docker && definite
}
