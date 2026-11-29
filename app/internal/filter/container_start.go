package filter

import (
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// maxContainerStartBodyBytes bounds the read that decides whether a start
// request carries a body at all. A real start has none, so the limit is only
// there to keep a hostile body from being buffered.
const maxContainerStartBodyBytes = 4 << 10

// maxContainerStartAllowedBodyBytes is Moby's own cutoff for a start body
// (ContentLength > 7 is rejected). A body this short cannot carry a HostConfig.
const maxContainerStartAllowedBodyBytes = 7

// containerStartPolicy refuses a body on POST /containers/{name}/start.
//
// A start request has no body. Docker 24.x, and 25.x with DOCKER_MIN_API_VERSION
// set to 1.23 or lower, still decode one below API 1.24 and treat it as the
// container's HostConfig: ContainerStart replaces the stored HostConfig and
// registers its bind mounts on the stopped container. A client could create a
// harmless container through the create inspector and start it with a
// privileged HostConfig that nothing inspects. Docker 26 and newer only reject
// a body whose Content-Length exceeds 7 bytes or that has no fixed length
// (chunked), so Portainer's UI posts `{}` on every start and that has to work.
// The proxy therefore allows an empty body and a fixed-length, non-chunked body
// of at most 7 bytes by both its declared length and its actual bytes. No HostConfig
// fits in 7 bytes, whatever API version prefix the path carries. Larger and
// chunked bodies stay refused. It has no opt-out.
type containerStartPolicy struct{}

func newContainerStartPolicy() containerStartPolicy { return containerStartPolicy{} }

// isContainerStartPath matches the Docker-compat start route. Docker registers
// it as /containers/{name:.*}/start, so a name may itself contain slashes
// (legacy link aliases such as a/b), and the name is everything between
// /containers/ and the final /start. normalizedPath must already have gone
// through NormalizePath.
func isContainerStartPath(normalizedPath string) bool {
	name, ok := strings.CutPrefix(normalizedPath, "/containers/")
	if !ok {
		return false
	}
	name, ok = strings.CutSuffix(name, "/start")
	return ok && name != ""
}

func matchesContainerStartInspection(normalizedPath string) bool {
	return isContainerStartPath(normalizedPath)
}

const containerStartBodyDeniedReason = "container start denied: a request body longer than 7 bytes or of unknown length is not allowed (Docker applies a HostConfig sent with start on older API versions)"

const containerStartCheckpointDeniedReason = "container start denied: restoring from a checkpoint (checkpoint, checkpoint-dir) is not allowed"

// containerStartCheckpointQuery reports whether a start request selects a
// checkpoint to restore from.
//
// An experimental daemon reads `checkpoint` and `checkpoint-dir` off the start
// query, joins them into a path on the daemon host and looks there, so a caller
// picks which host path is probed and reads what the daemon says about it back
// out of the error. Nothing else in the request names that path and no policy
// here governs it, which is why the selectors are refused outright instead of
// narrowed: a start that restores state is a different operation from the
// plain start this route is admitted as. It has to run before the empty-body
// early return in inspect, because a start that restores carries no body.
//
// The daemon reads the query with net/http's case-sensitive Form, but the key
// is matched case-insensitively here and every value is checked, so no
// spelling the daemon or a later parser might fold together gets past. An empty
// value selects nothing and is let through.
func containerStartCheckpointQuery(r *http.Request) bool {
	for key, values := range logging.RequestQuery(r) {
		if !strings.EqualFold(key, "checkpoint") && !strings.EqualFold(key, "checkpoint-dir") {
			continue
		}
		for _, value := range values {
			if value != "" {
				return true
			}
		}
	}
	return false
}

func (p containerStartPolicy) inspect(_ *slog.Logger, r *http.Request, normalizedPath string) (string, error) {
	if r == nil || r.Method != http.MethodPost || !isContainerStartPath(normalizedPath) {
		return "", nil
	}
	if containerStartCheckpointQuery(r) {
		return containerStartCheckpointDeniedReason, nil
	}
	if r.Body == nil || r.Body == http.NoBody {
		return "", nil
	}
	// Capture the framing before the bounded read rewrites ContentLength.
	fixedShort := r.ContentLength >= 0 && r.ContentLength <= maxContainerStartAllowedBodyBytes &&
		len(r.TransferEncoding) == 0
	body, err := readBoundedBodyUnchecked(r, maxContainerStartBodyBytes)
	if err != nil {
		if isBodyTooLargeError(err) {
			return containerStartBodyDeniedReason, nil
		}
		return "", fmt.Errorf("read body: %w", err)
	}
	if len(body) > 0 && (!fixedShort || len(body) > maxContainerStartAllowedBodyBytes) {
		return containerStartBodyDeniedReason, nil
	}
	return "", nil
}
