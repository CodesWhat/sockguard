package ownership

import (
	"net/http"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// unroutedResource resolves a Docker-compat request the route table has no row
// for: a method or an action suffix the daemon does not register under a
// resource family. dockerd answers those with its own 404 or 405, but the owner
// check still names the resource the path points at and checks it, so a client
// cannot slip past the owner check by sending an odd method or suffix. This is
// the fail-closed reading ownership has always had; it names the family by its
// prefix because there is no row to name it.
func unroutedResource(method, normPath string) (route.Kind, string, bool) {
	var (
		kind route.Kind
		id   string
		ok   bool
	)
	switch {
	case strings.HasPrefix(normPath, "/containers/"):
		kind = route.KindContainer
		id, _, ok = apipath.DockerContainerRoute(method, normPath)
	case strings.HasPrefix(normPath, "/exec/"):
		kind = route.KindExec
		id, ok = resourceIdentifier("", normPath, "/exec/", nil, nil)
	case strings.HasPrefix(normPath, "/networks/"):
		kind = route.KindNetwork
		id, ok = unroutedNetworkIdentifier(method, normPath)
	case strings.HasPrefix(normPath, "/volumes/"):
		kind = route.KindVolume
		id, ok = resourceIdentifier(method, normPath, "/volumes/", createPruneExcluded, nil)
	case strings.HasPrefix(normPath, "/images/"):
		kind = route.KindImage
		id, ok = unroutedImageIdentifier(method, normPath)
	case strings.HasPrefix(normPath, "/services/"):
		kind = route.KindService
		id, ok = resourceIdentifier(method, normPath, "/services/", createExcluded, nil)
	case strings.HasPrefix(normPath, "/tasks/"):
		kind = route.KindTask
		id, ok = resourceIdentifier("", normPath, "/tasks/", nil, nil)
	case strings.HasPrefix(normPath, "/secrets/"):
		kind = route.KindSecret
		id, ok = resourceIdentifier(method, normPath, "/secrets/", createExcluded, nil)
	case strings.HasPrefix(normPath, "/configs/"):
		kind = route.KindConfig
		id, ok = resourceIdentifier(method, normPath, "/configs/", createExcluded, nil)
	case strings.HasPrefix(normPath, "/nodes/"):
		kind = route.KindNode
		id, ok = resourceIdentifier("", normPath, "/nodes/", nil, nil)
	default:
		if _, swarm := swarmRow(normPath); swarm {
			return route.KindSwarm, "", true
		}
		return route.KindNone, "", false
	}
	if !ok {
		return route.KindNone, "", false
	}
	return kind, id, true
}

// resourceIdentifier extracts the identifier segment right after prefix from
// normPath (e.g. "/networks/{id}" -> "{id}"), the pattern shared by every
// per-resource identifier extractor in this file. A bare collection route
// (no identifier), or a single-segment path whose identifier is actually a
// collection-level action name for the given method, is not a resource and
// returns ("", false) — postExcluded lists the action names excluded on
// POST (e.g. "create", "prune"), getExcluded lists the ones excluded on
// GET/HEAD (e.g. "json"). Either may be nil when a family has no such
// collision (exec, tasks, and nodes never register such actions).
func resourceIdentifier(method, normPath, prefix string, postExcluded, getExcluded []string) (string, bool) {
	if !strings.HasPrefix(normPath, prefix) {
		return "", false
	}
	identifier, _, hasTail := strings.Cut(strings.TrimPrefix(normPath, prefix), "/")
	if identifier == "" {
		return "", false
	}
	if !hasTail {
		if method == http.MethodPost && identifierExcluded(postExcluded, identifier) {
			return "", false
		}
		if (method == http.MethodGet || method == http.MethodHead) && identifierExcluded(getExcluded, identifier) {
			return "", false
		}
	}
	return identifier, true
}

func identifierExcluded(excluded []string, identifier string) bool {
	for _, candidate := range excluded {
		if candidate == identifier {
			return true
		}
	}
	return false
}

var (
	createPruneExcluded = []string{"create", "prune"}
	createExcluded      = []string{"create"}
)

// unroutedNetworkIdentifier is the network name on a path with no table row.
// DELETE and GET take the complete remainder; connect and disconnect on a POST
// strip only the final action.
func unroutedNetworkIdentifier(method, normPath string) (string, bool) {
	rest, ok := strings.CutPrefix(normPath, "/networks/")
	if !ok || rest == "" {
		return "", false
	}
	if !strings.Contains(rest, "/") {
		return resourceIdentifier(method, normPath, "/networks/", createPruneExcluded, nil)
	}
	if method == http.MethodPost {
		if name, ok := dockerNetworkActionName(rest); ok {
			return name, true
		}
	}
	return rest, true
}

// dockerNetworkActionName returns the network name in "{name}/connect" or
// "{name}/disconnect", where name may itself contain slashes.
func dockerNetworkActionName(rest string) (string, bool) {
	for _, action := range []string{"/connect", "/disconnect"} {
		if name, ok := strings.CutSuffix(rest, action); ok && name != "" {
			return name, true
		}
	}
	return "", false
}

// unroutedImageIdentifier is the image name on a path with no table row. It
// trims a registered action suffix whatever the method, see imageActionSuffixes.
func unroutedImageIdentifier(method, normPath string) (string, bool) {
	if !strings.HasPrefix(normPath, "/images/") {
		return "", false
	}
	rest := strings.TrimPrefix(normPath, "/images/")
	if rest == "" {
		return "", false
	}
	if !strings.Contains(rest, "/") {
		if (method == http.MethodGet || method == http.MethodHead) && (rest == "json" || rest == "search" || rest == "get") {
			return "", false
		}
		if method == http.MethodPost && (rest == "create" || rest == "load" || rest == "prune") {
			return "", false
		}
	}

	return trimImageSuffix(rest), true
}
