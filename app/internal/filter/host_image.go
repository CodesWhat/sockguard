package filter

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerfileinspect"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// Podman takes an image name with a transport in front, "oci-archive:/path" or
// "dir:/path", and reads that image from its own host. A build or a manifest
// can then copy the content into something the caller can read, so it needs the
// same acknowledgment as a host path. A name that selects an image store by
// path is refused everywhere, see namesImageStore.

const (
	hostImageAck                = "requires insecure_allow_body_blind_writes"
	hostImageUninspectableBuild = "build denied: Podman can read images from the daemon host, and a build whose Dockerfile can't be inspected " + hostImageAck

	maxLibpodManifestBodyBytes = 1 << 20
)

func namesHostImage(name string) bool {
	return namesImageStore(name) || dockerfileinspect.NamesHostImage(name)
}

// buildHostImages collects the Dockerfiles of a build to check them together,
// since Podman joins them and a variable set in one can be used in another.
type buildHostImages struct {
	dockerfileinspect.HostImageBuild
}

// hostImageChecks prepares the host image check for a build Podman serves. It
// is nil when the check doesn't apply.
func (p buildPolicy) hostImageChecks(normalizedPath string, query url.Values) (*buildHostImages, string) {
	if p.allowBlindWrites || !p.podmanUpstream && !isLibpodBuildPath(normalizedPath) {
		return nil, ""
	}
	args, denyReason := baseImageBuildArgs(query, true)
	if denyReason != "" {
		return nil, denyReason
	}
	checks := &buildHostImages{dockerfileinspect.HostImageBuild{BuildArgs: args}}
	for key, values := range query {
		// Podman folds a key the way EqualFold does, so "\u017fetenv" counts too.
		switch {
		case strings.EqualFold(key, "from"), strings.EqualFold(key, "sbom-scanner-image"):
			checks.From = append(checks.From, values...)
		case strings.EqualFold(key, "additionalbuildcontexts"):
			checks.From = append(checks.From, contextImages(values)...)
		case strings.EqualFold(key, "setenv"):
			checks.Env = append(checks.Env, values...)
		case strings.EqualFold(key, "platform"):
			checks.BuiltIns = append(checks.BuiltIns, platformParts(values)...)
		case strings.EqualFold(key, "osversion"), strings.EqualFold(key, "target"):
			checks.BuiltIns = append(checks.BuiltIns, values...)
		}
	}
	// The parameters are checked on their own first, in case the build is let
	// through or refused before its Dockerfile is read.
	return checks, checks.denyReason()
}

func (h *buildHostImages) denyReason() string {
	if refusal := h.Refusal(); refusal != "" {
		return "build denied: " + refusal + ". An image on the daemon host " + hostImageAck
	}
	return ""
}

// platformParts returns what platform values can put in the builder's
// variables. Podman splits a platform into parts and lowercases them.
func platformParts(values []string) []string {
	var parts []string
	for _, value := range values {
		for _, v := range []string{value, strings.ToLower(value)} {
			parts = append(parts, v)
			parts = append(parts, strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune("/,()+", r) })...)
			parts = append(parts, strings.Split(v, "/")...)
		}
	}
	slices.Sort(parts)
	return slices.Compact(parts)
}

// dockerfileRepeats is how often a dockerfile parameter names the same file.
// Podman joins a file each time it's named.
func dockerfileRepeats(value string) int {
	var files []string
	if json.Unmarshal([]byte(value), &files) != nil {
		return 1
	}
	counts := make(map[string]int)
	most := 1
	for _, file := range files {
		name, _ := podmanBuildContextFile(file)
		counts[name]++
		most = max(most, counts[name])
	}
	return most
}

// contextImages returns the images among additional build contexts. One with
// the name in a FROM takes its place before variables are expanded.
func contextImages(values []string) []string {
	var images []string
	for _, value := range values {
		var contexts map[string]legacyPodmanAdditionalBuildContext
		if json.Unmarshal([]byte(value), &contexts) == nil {
			for _, context := range contexts {
				images = append(images, context.Value)
			}
			continue
		}
		_, source, _ := strings.Cut(value, "=")
		if image, ok := strings.CutPrefix(strings.TrimSpace(source), "image:"); ok {
			images = append(images, image)
		}
	}
	return images
}

// rejectImageStoreNames checks the image names of a create body: the image
// itself and the sources of its image mounts and volumes. Like the check of the
// path and query, it holds in every rollout mode.
func rejectImageStoreNames(subject string, names ...string) error {
	if slices.ContainsFunc(names, namesImageStore) {
		return asHardRequestRejection(newRequestRejectionErrorWithCode(http.StatusForbidden, reasonCodeImageStoreReference, subject+" denied: "+imageStoreReferenceReason))
	}
	return nil
}

// denyUnreadBody returns reason, which a rollout mode may let through, unless
// the body it is about could name an image store.
func denyUnreadBody(subject, reason string, body []byte) (string, error) {
	if anywhereNamesImageStore(body) {
		return "", rejectImageStoreNames(subject, storageTransportPrefix+"[")
	}
	return reason, nil
}

func compatImageNames(req *containerCreateRequest) []string {
	names := []string{req.Image}
	for _, mount := range req.HostConfig.Mounts {
		if strings.EqualFold(mount.Type, "image") {
			names = append(names, mount.Source)
		}
	}
	return names
}

func imageVolumeSources(volumes []json.RawMessage) []string {
	var sources []string
	for _, raw := range volumes {
		var volume struct {
			Source lenientString `json:"Source"`
		}
		if json.Unmarshal(raw, &volume) == nil {
			sources = append(sources, string(volume.Source))
		}
	}
	return sources
}

// libpodManifestPolicy holds the images a manifest write names to images that
// aren't on the daemon host. Podman resolves them with alltransports.
type libpodManifestPolicy struct {
	allowBlindWrites bool
}

func newLibpodManifestPolicy(allowBlindWrites bool) libpodManifestPolicy {
	return libpodManifestPolicy{allowBlindWrites: allowBlindWrites}
}

type libpodManifestRequest struct {
	Images          []string `json:"images"`
	Subject         string   `json:"subject"`
	ArtifactSubject string   `json:"artifact_subject"`
	ArtifactFiles   []string `json:"artifact_files"`
}

func (p libpodManifestPolicy) inspect(_ *slog.Logger, r *http.Request, normalizedPath string) (string, error) {
	if r == nil {
		return "", nil
	}
	if m, ok := route.Lookup(r.Method, normalizedPath); !ok || m.Entry().Hook != route.HookLibpodManifest {
		return "", nil
	}
	const subject = "libpod manifest write"
	if r.URL != nil {
		for key, values := range r.URL.Query() {
			if strings.EqualFold(key, "images") || strings.EqualFold(key, "image") {
				if reason, err := p.denyReason(subject, values); reason != "" || err != nil {
					return reason, err
				}
			}
		}
	}
	body, uploads, err := readLibpodManifestBody(r)
	if err != nil {
		if isBodyTooLargeError(err) {
			return "", newRequestRejectionError(http.StatusRequestEntityTooLarge, fmt.Sprintf("%s denied: request body exceeds %d byte limit", subject, maxLibpodManifestBodyBytes))
		}
		return "", err
	}
	var req libpodManifestRequest
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&req); errors.Is(err, io.EOF) {
		return "", nil
	} else if err != nil {
		return denyUnreadBody(subject, subject+" denied: request body could not be inspected", body)
	}
	if reason, err := p.denyReason(subject, append(req.Images, req.Subject, req.ArtifactSubject)); reason != "" || err != nil {
		return reason, err
	}
	// Podman reads these from its own host, except that uploaded parts replace
	// them.
	if len(req.ArtifactFiles) > 0 && !uploads && !p.allowBlindWrites {
		return subject + " denied: adding a file by its path on the daemon host " + hostImageAck, nil
	}
	return "", nil
}

// afterPush runs the manifest check after push, for the paths that are both to
// sockguard.
func (p libpodManifestPolicy) afterPush(push inspectorFunc) inspectorFunc {
	return func(logger *slog.Logger, r *http.Request, normalizedPath string) (string, error) {
		reason, err := push(logger, r, normalizedPath)
		if err != nil {
			return reason, err
		}
		// A rollout mode may let a push denial through, but not a store path.
		manifestReason, err := p.inspect(logger, r, normalizedPath)
		if err != nil || reason == "" {
			return manifestReason, err
		}
		return reason, nil
	}
}

func (p libpodManifestPolicy) denyReason(subject string, names []string) (string, error) {
	if err := rejectImageStoreNames(subject, names...); err != nil || p.allowBlindWrites {
		return "", err
	}
	for _, name := range names {
		if dockerfileinspect.NamesHostImage(name) {
			return fmt.Sprintf("%s denied: image %q is on the daemon host, which %s", subject, echoRefusedKey(name), hostImageAck), nil
		}
	}
	return "", nil
}

// unreadManifestBody stands in for a multipart body whose first part can't be
// read. It isn't JSON, so the body is refused.
const unreadManifestBody = "?"

// readLibpodManifestBody returns the JSON of a manifest write and leaves the
// body as it was. On a PUT, Podman reads a multipart body's first part as the
// JSON and the rest as artifact files, which can be of any size, so only the
// front of such a body is read here. The POST routes take a body as JSON
// whatever its content type says.
func readLibpodManifestBody(r *http.Request) (body []byte, uploads bool, err error) {
	mediaType, params, parseErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPut || parseErr != nil || mediaType != "multipart/form-data" && mediaType != "multipart/mixed" || params["boundary"] == "" {
		body, err = readBoundedBodyUnchecked(r, maxLibpodManifestBodyBytes)
		if err == nil {
			err = rejectAmbiguousBodyKeys(body)
		}
		return body, false, err
	}
	if r.Body == nil {
		return nil, true, nil
	}
	front, err := io.ReadAll(io.LimitReader(r.Body, maxLibpodManifestBodyBytes))
	r.Body = prefixedBody{Reader: io.MultiReader(bytes.NewReader(front), r.Body), Closer: r.Body}
	if err != nil {
		return nil, true, fmt.Errorf("read body: %w", err)
	}
	part, err := multipart.NewReader(bytes.NewReader(front), params["boundary"]).NextPart()
	if err != nil {
		return []byte(unreadManifestBody), true, nil //nolint:nilerr // refused as a body that can't be inspected
	}
	body, err = io.ReadAll(part)
	if err != nil {
		return []byte(unreadManifestBody), true, nil //nolint:nilerr // same
	}
	return body, true, rejectAmbiguousBodyKeys(body)
}
