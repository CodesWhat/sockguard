package filter

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerfileinspect"
	"github.com/codeswhat/sockguard/v3/app/internal/queryparam"
)

// request_body.build.restrict_base_images_to_image_pull holds every image the
// Dockerfile and the request name to the same registry allowlist request_body.image_pull applies
// to a pull. It reuses that policy instead of carrying a second list, for the
// reason the BuildKit solve policy reuses allow_remote_context: two lists are
// two places to widen one and forget the other.
//
// A build reaches an image through FROM, COPY --from, RUN --mount from=, a
// `# syntax=` frontend, a BUILDKIT_SYNTAX build argument, a Podman additional
// build context and the cachefrom query parameter. Each is either checked
// here or refused. A frontend is checked only when it is the official
// docker/dockerfile one; any other is refused. So is anything that hides the Dockerfile from this
// inspector: a remote context, a BuildKit session that supplies the
// Dockerfile, a context sockguard can't unpack, and a Dockerfile the context
// doesn't carry. With the option on a build sockguard can't read is refused,
// never allowed.

const (
	baseImageSubject         = "build"
	baseImageNoContextReason = "build denied: the request carries no build context, so its Dockerfile can't be checked against request_body.build.restrict_base_images_to_image_pull"
)

// plainImageReferencePattern is the only spelling of an image reference the
// base image check reads: no quotes, variables, whitespace or other
// characters the builder could turn into a different reference. The one place
// a bracket may appear is an IPv6 registry host in front of the first slash
// (`[::1]:5000/img`), which parseImageReference reads as the registry.
var plainImageReferencePattern = regexp.MustCompile(`^(\[[0-9A-Fa-f:.]+\](:[0-9]+)?/)?[A-Za-z0-9][A-Za-z0-9._:/@-]*$`)

// baseImageChecks is the per-request state of the base image check.
type baseImageChecks struct {
	pull      imagePullPolicy
	buildArgs map[string]string
	// podman is set for a Podman upstream or a libpod route, where the
	// builder is buildah and not BuildKit.
	podman bool
}

// refDeny reports why ref, named by what, may not be pulled, or "".
func (b *baseImageChecks) refDeny(ref, what string) string {
	if !plainImageReferencePattern.MatchString(ref) {
		return fmt.Sprintf("build denied: %s %q is not a plain image reference, so it can't be checked against request_body.image_pull", what, echoRefusedKey(ref))
	}
	if _, ok := parseImageReference(ref); !ok {
		return fmt.Sprintf("build denied: %s %q is not a valid image reference", what, echoRefusedKey(ref))
	}
	if reason := b.pull.denyReasonForReference(ref, baseImageSubject); reason != "" {
		return fmt.Sprintf("%s (%s %q, restrict_base_images_to_image_pull)", reason, what, echoRefusedKey(ref))
	}
	return ""
}

// dockerfileDenyReason is the Dockerfile verdict for one inspected file: the
// RUN, frontend and ADD checks first, then the base image check when it is on.
func (io_ ioDeps) dockerfileDenyReason(body []byte, name string) string {
	// With RUN and remote contexts allowed and no network rule, inspect() never
	// reads the Dockerfile at all unless the base image check is on, so the
	// RUN, frontend and ADD checks have nothing to say here either.
	if !io_.runAllowed || !io_.allowRemoteContext || io_.requireInternalNetworks {
		if reason := buildInstructionsDenyReason(body, name, io_.runAllowed, io_.requireInternalNetworks, io_.allowRemoteContext); reason != "" {
			return reason
		}
	}
	if io_.baseImages != nil {
		if reason := io_.baseImages.dockerfileDenyReason(body, name); reason != "" {
			return reason
		}
	}
	if io_.hostImages != nil {
		io_.hostImages.Dockerfiles = append(io_.hostImages.Dockerfiles, body)
	}
	return ""
}

func (b *baseImageChecks) dockerfileDenyReason(body []byte, name string) string {
	file := "the Dockerfile"
	if name != "" {
		file = fmt.Sprintf("Dockerfile %q", echoRefusedKey(name))
	}
	scan, refusal := dockerfileinspect.ScanBaseImages(body, b.buildArgs, b.podman)
	if refusal != "" {
		return fmt.Sprintf("build denied: %s can't be held to request_body.image_pull: %s", file, refusal)
	}
	// The daemon pulls the frontend like any other image, so it is held to the
	// same allowlist.
	if scan.Frontend != "" {
		if reason := b.refDeny(scan.Frontend, "syntax frontend"); reason != "" {
			return reason
		}
	}
	refs := scan.Refs
	for _, ref := range refs {
		if reason := b.refDeny(ref, "base image"); reason != "" {
			return reason
		}
	}
	return ""
}

// baseImageChecks gathers what the check needs from the query and refuses the
// requests whose Dockerfile or images it can't see. It runs before the body is
// read.
func (p buildPolicy) baseImageChecks(r *http.Request, normalizedPath string, query url.Values) (*baseImageChecks, string) {
	const option = "request_body.build.restrict_base_images_to_image_pull"
	if isLibpodLocalBuildPath(normalizedPath) {
		return nil, "build denied: Podman local build context reads its Containerfile from the daemon host, which can't be checked against " + option
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))), "multipart/") {
		return nil, "build denied: a multipart build context can't be unpacked to check its Dockerfile against " + option
	}

	session, _, ok := queryparam.Scalar(query, "session")
	if !ok {
		return nil, ambiguousQueryReason("build", "session")
	}
	if strings.TrimSpace(session) != "" {
		return nil, "build denied: a BuildKit session can stream the Dockerfile outside the request body, so it can't be checked against " + option
	}
	remote, _, ok := queryparam.Scalar(query, "remote")
	if !ok {
		return nil, ambiguousQueryReason("build", "remote")
	}
	if strings.TrimSpace(remote) != "" {
		return nil, "build denied: a remote build context's Dockerfile isn't in the request, so it can't be checked against " + option
	}
	contexts, ok := queryparam.List(query, "additionalbuildcontexts")
	if !ok {
		return nil, ambiguousQueryReason("build", "additionalbuildcontexts")
	}
	for _, value := range contexts {
		if strings.TrimSpace(value) != "" {
			return nil, "build denied: an additional build context can stand in for a base image, so it can't be checked against " + option
		}
	}

	// A Podman upstream or the native libpod route resolves an unqualified
	// name through registries.conf, which sockguard can't read, and builds
	// with buildah, which reads a build argument and a stage name differently
	// from BuildKit.
	podman := p.podmanUpstream || isLibpodBuildPath(normalizedPath)

	// Podman joins the files of a multi-file build into one instruction
	// stream, where an ARG in one file is global to a FROM in the next. Each
	// file is scanned alone here, so the build can't be held to the allowlist.
	dockerfile, _, ok := queryparam.Scalar(query, "dockerfile")
	if !ok {
		return nil, ambiguousQueryReason("build", "dockerfile")
	}
	var dockerfiles []string
	if json.Unmarshal([]byte(dockerfile), &dockerfiles) == nil && len(dockerfiles) > 1 {
		return nil, "build denied: a build of several Dockerfiles is read as one by Podman, so it can't be checked file by file against " + option
	}

	buildArgs, denyReason := baseImageBuildArgs(query, podman)
	if denyReason != "" {
		return nil, denyReason
	}

	pull := newImagePullPolicy(p.imagePull)
	pull.podman = podman
	checks := &baseImageChecks{pull: pull, buildArgs: buildArgs, podman: podman}

	cacheFrom, ok := queryparam.List(query, "cachefrom")
	if !ok {
		return nil, ambiguousQueryReason("build", "cachefrom")
	}
	for _, value := range cacheFrom {
		refs, err := cacheFromRefs(value)
		if err != nil {
			return nil, "build denied: malformed cachefrom"
		}
		for _, ref := range refs {
			if reason := checks.refDeny(ref, "cachefrom image"); reason != "" {
				return nil, reason
			}
		}
	}
	if reason := checks.podmanImageParams(query); reason != "" {
		return nil, reason
	}
	return checks, ""
}

// podmanImageParams checks the Podman build query parameters that name or
// rewrite an image the build pulls, which the Dockerfile inspection never
// sees. Podman serves them on POST /build and POST /libpod/build alike, and
// they are read whatever allowed_podman_controls grants, so the check runs on
// every build. Read from Podman 5.8.6 (pkg/api/handlers/compat/images_build.go):
//
//   - from replaces the image of the first FROM.
//   - sbom-scanner-image names a scanner image the build pulls and runs. With
//     it unset Podman passes an empty image, so buildah runs the scan in a
//     scratch container and pulls nothing. inspectPodmanSBOMControls gates the
//     scanner image and command behind RUN.
//   - sourcePolicy holds BuildKit-style rules whose CONVERT action rewrites a
//     base reference at pull time, so it is refused outright.
//
// A parameter sent twice or under another spelling is refused as ambiguous.
func (b *baseImageChecks) podmanImageParams(query url.Values) string {
	if queryparam.Present(query, "sourcePolicy") {
		return "build denied: a sourcePolicy can rewrite a base image at pull time, so it can't be held to request_body.image_pull"
	}

	from, _, ok := queryparam.Scalar(query, "from")
	if !ok {
		return ambiguousQueryReason("build", "from")
	}
	if from != "" {
		if reason := b.refDeny(from, "from image"); reason != "" {
			return reason
		}
	}

	scanner, _, ok := queryparam.Scalar(query, "sbom-scanner-image")
	if !ok {
		return ambiguousQueryReason("build", "sbom-scanner-image")
	}
	if scanner != "" {
		if reason := b.refDeny(scanner, "sbom-scanner-image"); reason != "" {
			return reason
		}
		return ""
	}
	return ""
}

// baseImageBuildArgs reads the buildargs query value. A BUILDKIT_SYNTAX
// argument swaps the Dockerfile frontend for an image, so it stays in the
// result for dockerfileinspect.ScanBaseImages, which accepts only the official
// frontend and refuses the rest. An argument with a null value is the same as an absent
// one for dockerd, which reads it as an unset pointer. Podman decodes the
// value into a string, so a null there is an explicit empty value that
// overrides the ARG default (Podman 5.8.6 compat/images_build.go).
func baseImageBuildArgs(query url.Values, podman bool) (map[string]string, string) {
	raw, _, ok := queryparam.Scalar(query, "buildargs")
	if !ok {
		return nil, ambiguousQueryReason("build", "buildargs")
	}
	if strings.TrimSpace(raw) == "" {
		return nil, ""
	}
	var values map[string]*string
	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		return nil, "build denied: malformed buildargs"
	}
	args := make(map[string]string, len(values))
	for name, value := range values {
		switch {
		case value != nil:
			args[name] = *value
		case podman:
			args[name] = ""
		}
	}
	return args, ""
}

// cacheFromRefs reads one cachefrom value: a JSON array of references, as
// dockerd's client sends, or a single reference.
func cacheFromRefs(value string) ([]string, error) {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "[") {
		var refs []string
		if err := json.Unmarshal([]byte(value), &refs); err != nil {
			return nil, err
		}
		return refs, nil
	}
	if value == "" {
		return nil, nil
	}
	return []string{value}, nil
}
