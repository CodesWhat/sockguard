package filter

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerfileinspect"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

const (
	reasonCodeImageStoreReference = "image_store_reference"
	imageStoreReferenceReason     = "image names must not select an image store by its path on the daemon host"

	storageTransportPrefix = "containers-storage:"
	// maxNameDecodes bounds how often a path is percent-decoded again. Podman
	// decodes a path name once more than net/http does (podman 5.8.6
	// pkg/api/handlers/utils.GetVar).
	maxNameDecodes = 3
	// maxSelectorWork bounds the characters read again for store selectors in
	// one path.
	maxSelectorWork = 256 << 10
)

// namesImageStore reports whether Podman would read name as an image in a store
// given by path, "[driver@/graphroot+/runroot]image", with or without the
// containers-storage transport in front. Podman opens that store on the daemon
// host and creates it when it's missing, even for a lookup that finds nothing
// (go.podman.io/image/v5 storage.ParseReference). Docker accepts no such name.
// A bracketed IPv6 registry, "[::1]:5000/image", isn't one.
func namesImageStore(name string) bool {
	return strings.Contains(name, storageTransportPrefix+"[") || dockerfileinspect.SelectsImageStore(name)
}

// requestNamesImageStore looks for a store reference in the path and query of r.
func requestNamesImageStore(r *http.Request, normPath string) bool {
	if r.URL == nil {
		return false
	}
	path := r.URL.Path
	for range maxNameDecodes {
		if pathNamesImageStore(path) {
			return true
		}
		decoded, err := url.PathUnescape(path)
		if err != nil || decoded == path {
			break
		}
		path = decoded
	}
	if r.URL.RawQuery == "" {
		return false
	}
	build := hookOf(http.MethodPost, normPath) == route.HookBuild
	for key, values := range r.URL.Query() {
		// The build policy decides on t itself, since a build may write to
		// another store under insecure_allow_body_blind_writes.
		if build && key == "t" {
			continue
		}
		// A commit comment is free text.
		if strings.EqualFold(key, "comment") {
			continue
		}
		for _, value := range values {
			if queryValueNamesImageStore(value) {
				return true
			}
		}
	}
	return false
}

// pathNamesImageStore checks what follows each slash, since an image name can
// start after any of them and holds slashes of its own.
func pathNamesImageStore(path string) bool {
	if strings.Contains(path, storageTransportPrefix+"[") {
		return true
	}
	// A selector ends at the first "]" after it starts. The limit keeps a path
	// full of brackets from being read over and over, and no real path nears it.
	budget := maxSelectorWork
	for rest := path; ; {
		i := strings.Index(rest, "/[")
		if i < 0 {
			return false
		}
		rest = rest[i+1:]
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			return false
		}
		if budget -= end; budget < 0 || dockerfileinspect.SelectsImageStore(rest[:end+1]) {
			return true
		}
	}
}

// queryValueNamesImageStore checks a plain value, or every string in a JSON one
// such as filters, whose strings can hide the name behind \u escapes.
func queryValueNamesImageStore(value string) bool {
	if trimmed := strings.TrimSpace(value); strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, `"`) {
		var decoded any
		if json.Unmarshal([]byte(trimmed), &decoded) == nil {
			return jsonNamesImageStore(decoded)
		}
	}
	return namesImageStore(value)
}

func jsonNamesImageStore(value any) bool {
	switch v := value.(type) {
	case string:
		return namesImageStore(v)
	case []any:
		for _, item := range v {
			if jsonNamesImageStore(item) {
				return true
			}
		}
	case map[string]any:
		for key, item := range v {
			if namesImageStore(key) || jsonNamesImageStore(item) {
				return true
			}
		}
	}
	return false
}

// passThroughStoreRejection checks the body of a denied request that a warn or
// audit rollout is about to forward. The inspectors may not have read it: a
// deny rule skips them, and some denials come before the image names. A body
// over the inspection limit is forwarded unchecked, as those modes do for any
// inspector.
func passThroughStoreRejection(logger *slog.Logger, w http.ResponseWriter, r *http.Request, normPath string) *requestRejectionError {
	hook := requestHook(logging.MetaForRequest(w, r), r.Method, normPath)
	if m, ok := route.Lookup(r.Method, normPath); ok && m.Entry().Hook == route.HookLibpodManifest {
		// A POST to a nested name ending in /push has the push hook.
		hook = route.HookLibpodManifest
	}
	switch hook {
	case route.HookContainerCreate, route.HookLibpodContainerCreate, route.HookLibpodPodCreate, route.HookLibpodManifest:
	default:
		return nil
	}
	if r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	rc := http.NewResponseController(w)
	if err := rc.SetReadDeadline(time.Now().Add(bodyReadTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		logger.Debug("filter: slowloris read deadline not applied", "error", err)
	}
	named, err := bodyNamesImageStore(r, hook)
	if clearErr := rc.SetReadDeadline(time.Time{}); clearErr != nil && !errors.Is(clearErr, http.ErrNotSupported) {
		logger.Error("filter: failed to clear slowloris read deadline", "error", clearErr)
	}
	if err != nil {
		logRequestError(logger, r, slog.LevelError, "failed to read a request body for image store names", err)
		return &requestRejectionError{status: http.StatusForbidden, reasonCode: reasonCodeRequestBodyInspectionFailed, reason: "request denied: the body could not be checked for image store paths"}
	}
	if !named {
		return nil
	}
	return &requestRejectionError{status: http.StatusForbidden, reasonCode: reasonCodeImageStoreReference, reason: "request denied: " + imageStoreReferenceReason}
}

func bodyNamesImageStore(r *http.Request, hook route.Hook) (bool, error) {
	var body []byte
	var err error
	if hook == route.HookLibpodManifest && r.Method == http.MethodPut {
		// The body comes back with an error about its keys.
		var uploads bool
		if body, uploads, err = readLibpodManifestBody(r); len(body) > 0 {
			err = nil
		}
		if uploads && string(body) == unreadManifestBody {
			// Podman can act on a first part that doesn't end.
			return false, errUnreadManifestBody
		}
	} else {
		body, err = readBoundedBodyUnchecked(r, maxContainerCreateBodyBytes)
	}
	if isBodyTooLargeError(err) {
		return false, nil
	}
	if err != nil || len(body) == 0 {
		return false, err
	}
	if rejectAmbiguousBodyKeys(body) != nil {
		return anywhereNamesImageStore(body), nil
	}
	var names []string
	switch hook {
	case route.HookContainerCreate:
		req := acquireContainerCreateRequest()
		defer releaseContainerCreateRequest(req)
		err = decodePolicySubsetJSON(body, req)
		names = compatImageNames(req)
	case route.HookLibpodContainerCreate:
		var req libpodContainerCreateRequest
		err = decodePolicySubsetJSON(body, &req)
		names = append(imageVolumeSources(req.ImageVolumes), req.Image)
	case route.HookLibpodPodCreate:
		var req libpodPodCreateRequest
		err = decodePolicySubsetJSON(body, &req)
		names = append(imageVolumeSources(req.ImageVolumes), req.InfraImage)
	default:
		var req libpodManifestRequest
		err = json.Unmarshal(body, &req)
		names = append(req.Images, req.Subject, req.ArtifactSubject)
	}
	if err != nil {
		// Podman may still read what doesn't decode here, so look anywhere.
		return anywhereNamesImageStore(body), nil
	}
	return slices.ContainsFunc(names, namesImageStore), nil
}

var errUnreadManifestBody = errors.New("the first part of the multipart body can't be read")

// anywhereNamesImageStore looks at every string in a body's first JSON value.
// Podman and dockerd stop reading there too, so what follows it is ignored.
func anywhereNamesImageStore(body []byte) bool {
	var decoded any
	return json.NewDecoder(bytes.NewReader(body)).Decode(&decoded) == nil && jsonNamesImageStore(decoded)
}
