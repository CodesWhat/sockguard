package responsefilter

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	requestfilter "github.com/codeswhat/sockguard/v3/app/internal/filter"
)

// streamArrayBufferPool keeps growable bytes.Buffer instances warm so that
// list-endpoint responses don't pay for fresh buffer allocations and grow
// copies on every redaction. The final response payload is cloned out of the
// buffer before the buffer returns to the pool — the pooled storage is reused
// by the next caller and must not be referenced after release.
var streamArrayBufferPool = sync.Pool{
	New: func() any { return new(bytes.Buffer) },
}

// responseBodyBufferPool keeps growable bytes.Buffer instances warm for the
// whole-body read path, so an inspect or object-shaped response doesn't pay
// io.ReadAll's fresh 512-byte allocation and its doubling copies on every
// request. Same discipline as streamArrayBufferPool: the bytes handed to
// withResponseBody's callback belong to the pool and are reused by the next
// caller, so nothing may reference them after the callback returns.
var responseBodyBufferPool = sync.Pool{
	New: func() any { return new(bytes.Buffer) },
}

const (
	redactedValue = "<redacted>"
)

// ErrResponseRejected indicates Sockguard intentionally rejected an upstream
// response because a protected payload could not be sanitized safely.
var ErrResponseRejected = errors.New("upstream Docker response rejected by sockguard policy")

// ErrResponseTooLarge marks a rejection because the upstream body was bigger
// than response.max_buffered_body. It rides inside ErrResponseRejected, so
// code that only asks "was this rejected" still works, and the proxy error
// handler uses it to tell the client which setting to raise.
var ErrResponseTooLarge = errors.New("upstream Docker response exceeds the buffered body limit")

// responseTooLargeError builds the over-limit error with the limit in force.
func responseTooLargeError() error {
	return fmt.Errorf("%w: response body exceeds %d bytes", ErrResponseTooLarge, requestfilter.ResponseBodyLimit())
}

// Options configures response-side redaction policy.
type Options struct {
	RedactContainerEnv    bool
	RedactMountPaths      bool
	RedactNetworkTopology bool
	RedactSensitiveData   bool
	// RedactHostTopology redacts GET /info fields that fingerprint the host's
	// container-runtime plumbing (Containerd, FirewallBackend,
	// DiscoveredDevices, NRI). Separate from RedactNetworkTopology.
	RedactHostTopology bool
	// AllowAttestationStatements permits GET /images/{name}/attestations
	// responses that include the full statement content (?statement=true).
	// Default false: the response is rejected regardless of every other
	// option above — see denyAttestationStatement.
	AllowAttestationStatements bool
}

// Filter applies response redactions to selected Docker JSON response shapes.
type Filter struct {
	opts Options
	// profiles holds one precomputed filter per client profile, built from the
	// profile's effective (root merged with overrides) options. Each carries
	// no profile table of its own. resolveProfile names the profile a request
	// was assigned; an unnamed or unknown profile uses opts (the root).
	profiles       map[string]*Filter
	resolveProfile func(*http.Request) (string, bool)
}

// New constructs a response filter with the provided options.
func New(opts Options) *Filter {
	return &Filter{opts: opts}
}

// NewWithProfiles constructs a response filter whose options depend on the
// client profile resolveProfile reports for the request. profiles maps a
// profile name to its already-effective options; requests with no profile, or
// one absent from the map, use root. The per-profile filters are built here,
// once, so nothing is merged per request.
func NewWithProfiles(root Options, profiles map[string]Options, resolveProfile func(*http.Request) (string, bool)) *Filter {
	f := &Filter{opts: root, resolveProfile: resolveProfile}
	if len(profiles) > 0 && resolveProfile != nil {
		f.profiles = make(map[string]*Filter, len(profiles))
		for name, opts := range profiles {
			f.profiles[name] = &Filter{opts: opts}
		}
	}
	return f
}

// forRequest returns the filter whose options apply to req.
func (f *Filter) forRequest(req *http.Request) *Filter {
	if f.resolveProfile == nil || len(f.profiles) == 0 {
		return f
	}
	if name, ok := f.resolveProfile(req); ok {
		if pf, found := f.profiles[name]; found {
			return pf
		}
	}
	return f
}

// Enabled reports whether any response-side policy is active.
func (f *Filter) Enabled() bool {
	if f == nil {
		return false
	}
	return f.opts.RedactContainerEnv || f.opts.RedactMountPaths || f.opts.RedactNetworkTopology || f.opts.RedactSensitiveData || f.opts.RedactHostTopology
}

// ModifyResponse rewrites supported successful Docker JSON responses in place.
//
// Hijacked streams (exec output, container attach) bypass this method entirely:
// the proxy performs a raw bidirectional copy for those endpoints, so secrets
// appearing in exec output are passed through regardless of RedactSensitiveData.
func (f *Filter) ModifyResponse(resp *http.Response) error {
	if f == nil || resp == nil || resp.Request == nil {
		return nil
	}
	if pf := f.forRequest(resp.Request); pf != f {
		return pf.ModifyResponse(resp)
	}
	method := resp.Request.Method

	// A 304 on GET or HEAD is refused ahead of the status gate below, and
	// ahead of Enabled(), because neither can reason about it: it carries no
	// body to redact and its whole meaning is "the copy you already have is
	// current". That copy was fetched under whatever policy was in force at
	// the time, so confirming it hands the client back a body this build might
	// redact, drop items out of, or refuse outright today. It is the same
	// fail-closed direction as rejecting a body this package cannot parse, for
	// the sharper reason that here there is no body to look at at all.
	//
	// The conditional request headers are stripped on the way out (see
	// StripConditionalRequestHeaders), so a daemon cannot legitimately produce
	// this for a GET/HEAD: a 304 arriving anyway came from an upstream
	// answering something this proxy never asked, which is exactly the case
	// worth failing on.
	//
	// Every other method is left alone. A 304 there is not a cache
	// revalidation at all: the Docker Engine API documents it as an
	// idempotency status on POST /containers/{id}/start ("container already
	// started") and POST /containers/{id}/stop ("container already stopped"),
	// and Podman's libpod API mirrors both plus its own
	// POST /libpod/containers/{id}/init ("container already initialized").
	// Checked against the Engine API spec (moby/moby api/docs, through
	// v1.57) and Podman's server route comments (containers/podman
	// pkg/api/server/register_containers.go): restart, kill, pause and
	// unpause document no 304 response on either API, so start/stop/init are
	// the whole set today. Rejecting those turns a correct no-op into a 502
	// for orchestrators and retry loops that rely on the idempotent status,
	// so only GET/HEAD — where 304 can only mean cache revalidation — gets
	// refused here.
	if resp.StatusCode == http.StatusNotModified {
		if method == http.MethodGet || method == http.MethodHead {
			return rejectResponse(errNotModifiedRevalidation)
		}
		return nil
	}
	if method == http.MethodHead || !isSuccessfulBodyResponse(resp.StatusCode) {
		return nil
	}

	normPath := requestfilter.NormalizePath(resp.Request.URL.Path)

	// Attestation-statement gating runs independent of Enabled()/every other
	// option below: GET /images/{name}/attestations?statement=true (Engine
	// API 1.53+) is a read endpoint that broad allow rules ("/images/**" in
	// portainer.yaml) admit at the rule-engine layer without knowing it
	// exists. Default false closes that gap regardless of whether any
	// redaction option is otherwise enabled.
	if f.denyAttestationStatement(resp, normPath) {
		return rejectResponse(fmt.Errorf("attestation statement retrieval is not allowed (set response.allow_attestation_statements: true to permit)"))
	}

	// Enabled() is a cheap short-circuit for "no response policy at all", not
	// the per-route gate. Every handler below decides for itself whether an
	// enabled option can rewrite its body, because an option that applies to
	// one route applies to almost none of the others.
	if !f.Enabled() {
		return nil
	}

	// Bespoke handlers (non-uniform guard or body shape).
	switch {
	case isLibpodPath(normPath):
		// Podman's native API family is claimed whole, before any
		// Docker-compat predicate gets a look. NormalizePath strips the API
		// version prefix but not /libpod, so none of the predicates below
		// can match one of these paths today — routing first makes that a
		// property of the dispatch rather than a coincidence of how the
		// predicates happen to be anchored, so a future predicate loosened
		// to match a suffix cannot start feeding a libpod body to a handler
		// written against the Docker shape. modifyLibpodResponse returns nil
		// for every libpod read this package deliberately leaves alone,
		// including LibpodSystemDataUsagePath, which the ownership and
		// visibility middlewares refuse instead — see
		// LibpodSystemDataUsageDenyReason and modifyLibpodResponse's own
		// comment for the rest of that list.
		return f.modifyLibpodResponse(resp.Request.Method, normPath, resp)
	case isContainerInspectPath(normPath):
		return f.modifyContainerInspect(resp)
	case isImageInspectPath(normPath):
		return f.modifyImageInspect(resp)
	case isImageHistoryPath(normPath):
		return f.modifyImageHistory(resp)
	case normPath == "/containers/json":
		return f.modifyContainerList(resp)
	case normPath == "/networks":
		return f.modifyNetworkList(resp)
	case method == http.MethodGet && isNetworkInspectPath(normPath),
		method == http.MethodPost && normPath == "/networks/create":
		return f.modifyNetworkInspect(resp)
	case normPath == "/volumes":
		return f.modifyVolumeList(resp)
	case isVolumeInspectPath(normPath):
		return f.modifyVolumeInspect(resp)
	case normPath == "/swarm/unlockkey":
		return f.modifySwarmUnlockKey(resp)
	case normPath == "/info":
		return f.modifyInfo(resp)
	case normPath == SystemDataUsagePath:
		// LibpodSystemDataUsagePath reaches the libpod case above and falls
		// out of modifyLibpodResponse unhandled, on purpose, and that is not
		// the gap the ownership and visibility middlewares close. Everything
		// this handler rewrites is a field Podman's native report does not
		// have: redactSystemDataUsageContainers reads Mounts and the
		// container network topology, redactSystemDataUsageVolumes reads
		// Mountpoint, and SystemDfContainerReport/SystemDfVolumeReport carry
		// none of the three (see LibpodSystemDataUsageDenyReason for the full
		// field list). Routing the native shape here would decode a body and
		// rewrite nothing. TestLibpodSystemDataUsageHasNothingToRedact pins
		// that.
		return f.modifySystemDataUsage(resp)
	}

	// Table-driven list/inspect pairs (uniform guard + streamArrayResponse / modifyMapResponse).
	return f.dispatchTableEntry(normPath, resp)
}

func isSuccessfulBodyResponse(statusCode int) bool {
	if statusCode < http.StatusOK || statusCode >= http.StatusMultipleChoices {
		return false
	}
	return statusCode != http.StatusNoContent && statusCode != http.StatusResetContent
}

func (f *Filter) modifyContainerInspect(resp *http.Response) error {
	// Gate on the four options this function actually reads, not on
	// Enabled(). Enabled() is the OR of all five, so gating on it sent an
	// inspect body through the read-decode-re-encode round trip for a policy
	// that cannot rewrite a single field of it, and turned a body this
	// package refuses to parse — oversized, malformed, or carrying a second
	// document behind the first — into a 502 on a read no enabled option
	// applied to. Every other handler in this file already gates on its own
	// options; these two are the ones that did not.
	if !f.opts.RedactContainerEnv && !f.opts.RedactMountPaths && !f.opts.RedactNetworkTopology && !f.opts.RedactSensitiveData {
		return nil
	}

	payload, err := decodeResponseObject(resp)
	if err != nil {
		return rejectResponse(err)
	}

	if f.opts.RedactContainerEnv {
		if err := redactNestedValue(payload, "Config", "Env", []string{}); err != nil {
			return rejectResponse(err)
		}
	}
	// Podman's native inspect publishes Config.CreateCommand, the full
	// `podman run` command line the container was created with, and
	// Config.Secrets, the secrets mounted into it (libpod/define
	// InspectContainerConfig, Podman v5 and v6). The command line repeats
	// every -e value and every -v host path, so it is redacted under either
	// option that protects those two things, and Secrets under
	// redact_sensitive_data. dockerd has neither key and Podman omits Secrets
	// when empty, so they are cleared only where present: a Docker body comes
	// out byte-for-byte as before.
	if f.opts.RedactContainerEnv || f.opts.RedactMountPaths {
		if err := redactNestedValueIfPresent(payload, "Config", "CreateCommand", []string{}); err != nil {
			return rejectResponse(err)
		}
	}
	if f.opts.RedactSensitiveData {
		if err := redactNestedValueIfPresent(payload, "Config", "Secrets", []any{}); err != nil {
			return rejectResponse(err)
		}
		if err := redactOptionMap(payload, "HostConfig", "LogConfig", "Config"); err != nil {
			return rejectResponse(err)
		}
	}
	if f.redactsVolumes() {
		hostConfig, _, err := nestedMapValue(payload, "HostConfig")
		if err != nil {
			return rejectResponse(err)
		}
		if err := redactMountDriverOptions(hostConfig); err != nil {
			return rejectResponse(err)
		}
	}
	if f.opts.RedactMountPaths {
		// Docker and Podman both expose the host-side files bind-mounted over
		// resolv.conf, hostname and hosts, plus the host path of the
		// container's log file. Podman's native inspect shape also
		// publishes the container rootfs, persistent metadata directory, OCI
		// config and PID-file locations at the top level. They are host paths,
		// so leaving them intact would bypass the same option that redacts
		// Mounts[].Source and HostConfig.Binds below.
		//
		// LogPath is the daemon's own storage root, not anything the caller
		// asked for: dockerd answers
		// /var/lib/docker/containers/{id}/{id}-json.log and Podman
		// /var/lib/containers/storage/overlay-containers/{id}/userdata/ctr.log,
		// so one inspect discloses the storage driver, the graph root, and
		// whether the daemon is rootful, to a caller the operator has already
		// decided may not see Mounts[].Source.
		for _, key := range [...]string{
			"Rootfs",
			"ResolvConfPath",
			"HostnamePath",
			"HostsPath",
			"LogPath",
			"StaticDir",
			"OCIConfigPath",
			"ConmonPidFile",
			"PidFile",
		} {
			redactStringField(payload, key)
		}
		if err := redactGraphDriverData(payload); err != nil {
			return rejectResponse(err)
		}
		if err := redactMountObjects(payload, "Mounts"); err != nil {
			return rejectResponse(err)
		}
		if err := redactHostConfigMountSources(payload); err != nil {
			return rejectResponse(err)
		}
	}
	if f.opts.RedactNetworkTopology {
		if err := redactContainerNetworkTopology(payload); err != nil {
			return rejectResponse(err)
		}
	}

	return writeResponseBody(resp, payload)
}

// modifyImageInspect rewrites GET /images/{name}/json (types.ImageInspect).
// It carries the same two leaks container inspect does and reuses the same
// helpers to close them: Config.Env is the image's baked-in environment
// (Dockerfile ENV / --build-arg is a common secret carrier) and
// GraphDriver.Data is the storage driver's host filesystem paths for the
// image's layers. Image inspect has no Mounts, HostConfig or
// NetworkSettings block, so RedactNetworkTopology has nothing to do here.
func (f *Filter) modifyImageInspect(resp *http.Response) error {
	// RedactNetworkTopology is deliberately absent: image inspect has no
	// Mounts, HostConfig or NetworkSettings block, so it is an unrelated
	// option here even though container inspect gates on it. See
	// modifyContainerInspect for why the gate is per-option rather than
	// Enabled().
	if !f.opts.RedactContainerEnv && !f.opts.RedactMountPaths {
		return nil
	}

	payload, err := decodeResponseObject(resp)
	if err != nil {
		return rejectResponse(err)
	}

	if f.opts.RedactContainerEnv {
		for _, field := range [...]string{"Config", "ContainerConfig"} {
			if err := redactNestedValue(payload, field, "Env", []string{}); err != nil {
				return rejectResponse(err)
			}
		}
		if err := redactLegacyBuildCommand(payload); err != nil {
			return rejectResponse(err)
		}
	}
	if f.opts.RedactMountPaths {
		if err := redactGraphDriverData(payload); err != nil {
			return rejectResponse(err)
		}
	}

	return writeResponseBody(resp, payload)
}

// redactLegacyBuildCommand classifies ContainerConfig.Cmd the way image history
// classifies CreatedBy. The classic builder records the build step that
// produced the image in that deprecated field, so an image whose last step was
// an ENV or ARG carries its values there even with both Env arrays emptied.
// The command is joined with spaces, matching how history shows it. When the
// classification changes it, the whole command becomes one redacted element;
// a command that is not a value-bearing build step is left alone. Config.Cmd
// is the image's runtime command, a separate field, and is untouched.
func redactLegacyBuildCommand(payload map[string]any) error {
	containerConfig, found, err := nestedMapValue(payload, "ContainerConfig")
	if err != nil || !found {
		return err
	}
	value, present := containerConfig["Cmd"]
	if !present || value == nil {
		return nil
	}
	elements, ok := value.([]any)
	if !ok {
		return fmt.Errorf("ContainerConfig.Cmd has unexpected type %T", value)
	}
	parts := make([]string, len(elements))
	for i, element := range elements {
		part, ok := element.(string)
		if !ok {
			return fmt.Errorf("ContainerConfig.Cmd entry has unexpected type %T", element)
		}
		parts[i] = part
	}
	joined := strings.Join(parts, " ")
	if redacted := redactHistoryCreatedBy(joined); redacted != joined {
		containerConfig["Cmd"] = []any{redacted}
	}
	return nil
}

// modifyImageHistory rewrites GET /images/{name}/history (and the libpod
// spelling). Each entry's CreatedBy is the instruction that built the layer,
// so an ENV (or ARG) layer carries KEY=value pairs that redact_container_env
// already empties on image inspect. Those instructions are replaced with
// "ENV <redacted>" / "ARG <redacted>"; every other entry is left alone.
func (f *Filter) modifyImageHistory(resp *http.Response) error {
	if !f.opts.RedactContainerEnv {
		return nil
	}
	// No itemFields: Podman's native history spells the key differently from
	// Docker's (createdBy vs CreatedBy), so each entry is decoded whole and the
	// key matched case-insensitively.
	return streamArrayResponse(resp, func(entry map[string]any) error {
		for key, value := range entry {
			if !isCreatedByKey(key) {
				continue
			}
			if createdBy, ok := value.(string); ok {
				entry[key] = redactHistoryCreatedBy(createdBy)
			}
		}
		return nil
	})
}

func isCreatedByKey(key string) bool {
	return strings.EqualFold(strings.ReplaceAll(key, "_", ""), "createdby")
}

// redactHistoryCreatedBy hides the values an image build baked into a layer's
// CreatedBy: ENV and ARG instructions become "ENV <redacted>" / "ARG
// <redacted>". Entries with a "|N KEY=value ..." build-arg prefix
// (classic "|1 K=v /bin/sh -c ..." and BuildKit "RUN |1 K=v /bin/sh -c ...")
// are replaced in full because the argument and command boundary is ambiguous.
// Anything else is returned unchanged.
func redactHistoryCreatedBy(createdBy string) string {
	s := strings.TrimSpace(createdBy)
	body := strings.TrimSpace(strings.TrimSuffix(s, "# buildkit"))
	body = stripClassicMetadataShell(body)
	for _, keyword := range [...]string{"ENV", "ARG"} {
		if len(body) > len(keyword) && strings.EqualFold(body[:len(keyword)], keyword) {
			switch body[len(keyword)] {
			case ' ', '\t', '\n':
				return keyword + " <redacted>"
			}
		}
	}

	// BuildKit joins raw argument values and command text with spaces, so
	// their boundary cannot be recovered reliably. Redact the whole entry.
	rest := strings.TrimPrefix(s, "RUN ")
	if len(rest) < 2 || rest[0] != '|' {
		return createdBy
	}
	digits := 1
	for digits < len(rest) && rest[digits] >= '0' && rest[digits] <= '9' {
		digits++
	}
	if digits == 1 || (digits < len(rest) && rest[digits] != ' ' && rest[digits] != '\t' && rest[digits] != '\n') {
		return createdBy
	}
	return "<redacted>"
}

// classicMetadataMarker is the comment the classic builder puts after the
// shell invocation of a metadata-only layer ("#(nop) ENV K=v"). The shell is
// whatever the image's SHELL instruction set, or cmd /S /C on Windows, so the
// marker is matched on its own rather than behind a fixed "/bin/sh -c".
const classicMetadataMarker = "#(nop)"

// stripClassicMetadataShell returns the instruction after the classic
// builder's shell prefix and "#(nop)" marker, or body unchanged when there is
// no such marker. The marker must start a token, so "echo#(nop)" is not one.
func stripClassicMetadataShell(body string) string {
	for offset := 0; offset < len(body); {
		index := strings.Index(body[offset:], classicMetadataMarker)
		if index < 0 {
			return body
		}
		index += offset
		if index == 0 || body[index-1] == ' ' || body[index-1] == '\t' || body[index-1] == '\n' {
			return strings.TrimSpace(body[index+len(classicMetadataMarker):])
		}
		offset = index + len(classicMetadataMarker)
	}
	return body
}

func (f *Filter) modifyContainerList(resp *http.Response) error {
	if !f.opts.RedactMountPaths && !f.opts.RedactNetworkTopology {
		return nil
	}
	// Built from the options actually in force rather than declared static,
	// because this is the list a busy host answers hundreds of entries of and
	// the two option groups reach disjoint halves of an entry. With only
	// redact_mount_paths on, NetworkSettings is the largest block in the body
	// and nothing looks at it.
	itemFields := make([]string, 0, 4)
	if f.opts.RedactMountPaths {
		itemFields = append(itemFields, "Mounts")
	}
	if f.opts.RedactNetworkTopology {
		itemFields = append(itemFields, "HostConfig", "NetworkSettings", "Ports")
	}
	return streamArrayResponse(resp, func(container map[string]any) error {
		if f.opts.RedactMountPaths {
			if err := redactMountObjects(container, "Mounts"); err != nil {
				return err
			}
		}
		if f.opts.RedactNetworkTopology {
			if err := redactContainerNetworkTopology(container); err != nil {
				return err
			}
		}
		return nil
	}, itemFields...)
}

func (f *Filter) modifyNetworkList(resp *http.Response) error {
	if !f.opts.RedactNetworkTopology {
		return nil
	}
	return streamArrayResponse(resp, redactNetworkTopology, networkTopologyItemFields...)
}

func (f *Filter) modifyNetworkInspect(resp *http.Response) error {
	if !f.opts.RedactNetworkTopology {
		return nil
	}

	payload, err := decodeResponseObject(resp)
	if err != nil {
		return rejectResponse(err)
	}

	if err := redactNetworkTopology(payload); err != nil {
		return rejectResponse(err)
	}
	return writeResponseBody(resp, payload)
}

func (f *Filter) modifyVolumeList(resp *http.Response) error {
	if !f.redactsVolumes() {
		return nil
	}

	payload, err := decodeResponseObject(resp)
	if err != nil {
		return rejectResponse(err)
	}

	volumesValue, ok := payload["Volumes"]
	if !ok || volumesValue == nil {
		return writeResponseBody(resp, payload)
	}
	volumes, ok := volumesValue.([]any)
	if !ok {
		return rejectResponse(fmt.Errorf("volumes payload has unexpected Volumes type %T", volumesValue))
	}
	for _, volumeValue := range volumes {
		volume, ok := volumeValue.(map[string]any)
		if !ok {
			return rejectResponse(fmt.Errorf("volume entry has unexpected type %T", volumeValue))
		}
		if err := f.redactVolume(volume); err != nil {
			return rejectResponse(err)
		}
	}

	return writeResponseBody(resp, payload)
}

func (f *Filter) modifyVolumeInspect(resp *http.Response) error {
	if !f.redactsVolumes() {
		return nil
	}

	payload, err := decodeResponseObject(resp)
	if err != nil {
		return rejectResponse(err)
	}

	if err := f.redactVolume(payload); err != nil {
		return rejectResponse(err)
	}
	return writeResponseBody(resp, payload)
}

// redactsVolumes reports whether any option rewrites a volume object.
// Mountpoint follows redact_mount_paths, driver Options follow either
// redact_mount_paths or redact_sensitive_data.
func (f *Filter) redactsVolumes() bool {
	return f.opts.RedactMountPaths || f.opts.RedactSensitiveData
}

// redactVolume applies the volume redactions to one volume object: Mountpoint
// under redact_mount_paths, driver Options under either option.
func (f *Filter) redactVolume(volume map[string]any) error {
	if f.opts.RedactMountPaths {
		redactStringField(volume, "Mountpoint")
	}
	if f.opts.RedactSensitiveData {
		// A cluster volume names the secrets its storage plugin is given. They
		// are the same references redact_sensitive_data removes from services
		// and tasks; the secret material itself needs a separate endpoint.
		spec, found, err := nestedMapValue(volume, "ClusterVolume", "Spec")
		if err != nil {
			return err
		}
		if found {
			if err := redactReferenceObjects(spec, "Secrets", "Key", "Secret"); err != nil {
				return err
			}
		}
	}
	return redactOptionMap(volume, "Options")
}

// redactOptionMap masks every value while keeping the option keys and a
// string value type. A missing or null object is preserved.
func redactOptionMap(payload map[string]any, path ...string) error {
	options, found, err := nestedMapValue(payload, path...)
	if err != nil || !found {
		return err
	}
	for key := range options {
		options[key] = redactedValue
	}
	return nil
}

// tableEntry describes one list or inspect endpoint that follows the uniform
// guard-then-delegate pattern: if active(opts) is false, skip; otherwise
// call streamArrayResponse (isList=true) or modifyMapResponse (isList=false).
type tableEntry struct {
	// path is the exact normalized path (e.g. "/services") or "" for
	// inspect paths matched by an isXInspectPath predicate.
	path    string
	inspect func(string) bool // non-nil for inspect-path entries; nil for exact-match list entries
	isList  bool
	active  func(*Options) bool
	mutate  func(*Filter) func(map[string]any) error
	// itemFields is the streamArrayResponse itemFields set for a list entry,
	// and is ignored on an inspect entry (modifyMapResponse always decodes the
	// whole body — an inspect response is one object, so there is no
	// per-element decode to skip). It is declared as the union across every
	// option the mutator branches on rather than per option, because a
	// superset only ever costs a decode.
	itemFields []string
}

// responseTable covers the six list/inspect pairs whose guard + dispatch are uniform.
// Each resource appears as two consecutive entries: list then inspect.
var responseTable = []tableEntry{
	{
		path:       "/services",
		isList:     true,
		itemFields: []string{"Spec", "PreviousSpec", "Endpoint"},
		active: func(o *Options) bool {
			return o.RedactContainerEnv || o.RedactMountPaths || o.RedactNetworkTopology || o.RedactSensitiveData
		},
		mutate: func(f *Filter) func(map[string]any) error { return f.redactServicePayload },
	},
	{
		inspect: isServiceInspectPath,
		isList:  false,
		active: func(o *Options) bool {
			return o.RedactContainerEnv || o.RedactMountPaths || o.RedactNetworkTopology || o.RedactSensitiveData
		},
		mutate: func(f *Filter) func(map[string]any) error { return f.redactServicePayload },
	},
	{
		path:       "/tasks",
		isList:     true,
		itemFields: []string{"Spec", "ServiceID", "NodeID", "Status", "NetworksAttachments"},
		active: func(o *Options) bool {
			return o.RedactContainerEnv || o.RedactMountPaths || o.RedactNetworkTopology || o.RedactSensitiveData
		},
		mutate: func(f *Filter) func(map[string]any) error { return f.redactTaskPayload },
	},
	{
		inspect: isTaskInspectPath,
		isList:  false,
		active: func(o *Options) bool {
			return o.RedactContainerEnv || o.RedactMountPaths || o.RedactNetworkTopology || o.RedactSensitiveData
		},
		mutate: func(f *Filter) func(map[string]any) error { return f.redactTaskPayload },
	},
	{
		path:       "/secrets",
		isList:     true,
		itemFields: secretItemFields,
		active:     func(o *Options) bool { return o.RedactSensitiveData },
		mutate:     func(*Filter) func(map[string]any) error { return redactSecretPayload },
	},
	{
		inspect: isSecretInspectPath,
		isList:  false,
		active:  func(o *Options) bool { return o.RedactSensitiveData },
		mutate:  func(*Filter) func(map[string]any) error { return redactSecretPayload },
	},
	{
		path:       "/configs",
		isList:     true,
		itemFields: []string{"Spec"},
		active:     func(o *Options) bool { return o.RedactSensitiveData },
		mutate:     func(*Filter) func(map[string]any) error { return redactConfigPayload },
	},
	{
		inspect: isConfigInspectPath,
		isList:  false,
		active:  func(o *Options) bool { return o.RedactSensitiveData },
		mutate:  func(*Filter) func(map[string]any) error { return redactConfigPayload },
	},
	{
		path:       "/plugins",
		isList:     true,
		itemFields: []string{"Settings", "Config"},
		active:     func(o *Options) bool { return o.RedactContainerEnv || o.RedactMountPaths },
		mutate:     func(f *Filter) func(map[string]any) error { return f.redactPluginPayload },
	},
	{
		inspect: isPluginInspectPath,
		isList:  false,
		active:  func(o *Options) bool { return o.RedactContainerEnv || o.RedactMountPaths },
		mutate:  func(f *Filter) func(map[string]any) error { return f.redactPluginPayload },
	},
	{
		path:       "/nodes",
		isList:     true,
		itemFields: []string{"Status", "ManagerStatus", "Description"},
		active:     func(o *Options) bool { return o.RedactNetworkTopology || o.RedactSensitiveData },
		mutate:     func(f *Filter) func(map[string]any) error { return f.redactNodePayload },
	},
	{
		inspect: isNodeInspectPath,
		isList:  false,
		active:  func(o *Options) bool { return o.RedactNetworkTopology || o.RedactSensitiveData },
		mutate:  func(f *Filter) func(map[string]any) error { return f.redactNodePayload },
	},
	{
		path:   "/swarm",
		isList: false,
		active: func(o *Options) bool { return o.RedactNetworkTopology || o.RedactSensitiveData },
		mutate: func(f *Filter) func(map[string]any) error { return f.redactSwarmPayload },
	},
}

// dispatchTableEntry walks responseTable and calls the appropriate modify function
// for the first entry whose path/inspect predicate matches normPath.
//
// Table-driven redaction is a read-side feature, so it only runs on GET. A
// write on a table path (DELETE /services/{id}, POST /services/create) returns
// an empty or non-resource body, and decoding that as the resource rejects or
// rewrites a response the daemon got right. A GET that comes back 2xx with an
// empty body is still rejected, on purpose: it is malformed, and relaying it
// unredacted would fail open.
func (f *Filter) dispatchTableEntry(normPath string, resp *http.Response) error {
	if resp.Request.Method != http.MethodGet {
		return nil
	}
	for _, e := range responseTable {
		matched := (e.path != "" && normPath == e.path) ||
			(e.inspect != nil && e.inspect(normPath))
		if !matched {
			continue
		}
		if !e.active(&f.opts) {
			return nil
		}
		mutate := e.mutate(f)
		if e.isList {
			return streamArrayResponse(resp, mutate, e.itemFields...)
		}
		return modifyMapResponse(resp, mutate)
	}
	return nil
}

func (f *Filter) modifySwarmUnlockKey(resp *http.Response) error {
	if !f.opts.RedactSensitiveData {
		return nil
	}
	return modifyMapResponse(resp, func(payload map[string]any) error {
		redactStringField(payload, "UnlockKey")
		return nil
	})
}

func (f *Filter) modifyInfo(resp *http.Response) error {
	if !f.opts.RedactNetworkTopology && !f.opts.RedactSensitiveData && !f.opts.RedactHostTopology {
		return nil
	}
	return modifyMapResponse(resp, f.redactInfoPayload)
}

// isImageAttestationsPath reports whether normPath is
// /images/{name}/attestations. The image name segment itself may contain
// slashes (registry/owner/repo), so the match is anchored on the last path
// segment being "attestations" with a non-empty identifier before it, mirroring
// isContainerInspectPath's approach for a similarly-shaped path.
func isImageAttestationsPath(normPath string) bool {
	if !strings.HasPrefix(normPath, "/images/") {
		return false
	}
	rest := strings.TrimPrefix(normPath, "/images/")
	idx := strings.LastIndex(rest, "/")
	if idx <= 0 {
		return false
	}
	return rest[idx+1:] == "attestations"
}

// isImageInspectPath reports whether normPath is /images/{name}/json. The
// image name segment itself may contain slashes (registry/owner/repo), so
// this cannot reuse isContainerInspectPath's single-Cut split — a container
// ID never contains a slash, an image reference routinely does. It follows
// isImageAttestationsPath's approach instead: anchor on the last path
// segment being "json" with a non-empty identifier before it.
func isImageInspectPath(normPath string) bool {
	if !strings.HasPrefix(normPath, "/images/") {
		return false
	}
	rest := strings.TrimPrefix(normPath, "/images/")
	idx := strings.LastIndex(rest, "/")
	if idx <= 0 {
		return false
	}
	return rest[idx+1:] == "json"
}

// isImageHistoryPath reports whether normPath is /images/{name}/history. The
// name may contain slashes, so it anchors on the last segment like
// isImageInspectPath does.
func isImageHistoryPath(normPath string) bool {
	return hasImageNameSuffix(normPath, "/images/", "history")
}

func hasImageNameSuffix(normPath, prefix, last string) bool {
	rest, ok := strings.CutPrefix(normPath, prefix)
	if !ok {
		return false
	}
	idx := strings.LastIndex(rest, "/")
	if idx <= 0 {
		return false
	}
	return rest[idx+1:] == last
}

// denyAttestationStatement reports whether resp is a
// GET /images/{name}/attestations?statement=true response that must be
// rejected under the current AllowAttestationStatements policy.
func (f *Filter) denyAttestationStatement(resp *http.Response, normPath string) bool {
	if f.opts.AllowAttestationStatements {
		return false
	}
	if !isImageAttestationsPath(normPath) {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(resp.Request.URL.Query().Get("statement"))) {
	case "", "0", "no", "false", "none":
		return false
	default:
		return true
	}
}

// redactFieldAnyShape zeroes payload[key] to the empty form of its own JSON
// type (string/array/object) when present. Used for GET /info host-topology
// fields whose exact shape varies by Engine version/build — redacting by
// type rather than a fixed shape stays correct across schema variance.
func redactFieldAnyShape(payload map[string]any, key string) {
	value, ok := payload[key]
	if !ok || value == nil {
		return
	}
	switch value.(type) {
	case string:
		payload[key] = redactedValue
	case []any:
		payload[key] = []any{}
	case map[string]any:
		payload[key] = map[string]any{}
	}
}

func (f *Filter) modifySystemDataUsage(resp *http.Response) error {
	if !f.opts.RedactMountPaths && !f.opts.RedactNetworkTopology && !f.opts.RedactSensitiveData {
		return nil
	}
	return modifyMapResponse(resp, f.redactSystemDataUsagePayload)
}

func modifyMapResponse(resp *http.Response, mutate func(map[string]any) error) error {
	payload, err := decodeResponseObject(resp)
	if err != nil {
		return rejectResponse(err)
	}
	if err := mutate(payload); err != nil {
		return rejectResponse(err)
	}
	return writeResponseBody(resp, payload)
}

// acquirePooledBuffer returns an empty *bytes.Buffer from one of this
// package's two buffer pools. get is streamArrayBufferPool.Get (the rewritten
// list response) or responseBodyBufferPool.Get (the whole-body read) in
// production.
//
// A sync.Pool Get can hand back something that is not a usable *bytes.Buffer:
// a pool whose New returns nil, or (in a future refactor) a pool holding a
// different type. Both land on a nil out, which would panic on the Reset
// below, so the fallback allocates instead. Taking get as a parameter is what
// makes that fallback reachable from a test without draining the real pool,
// whose Put deliberately discards entries at random under -race.
func acquirePooledBuffer(get func() any) *bytes.Buffer {
	out, _ := get().(*bytes.Buffer)
	if out == nil {
		out = &bytes.Buffer{}
	}
	out.Reset()
	return out
}

// listItemPartialDecode is true in production and is turned off only by the
// differential test.
//
// Declaring a short itemFields set is the one way the partial decode can be
// wrong, and it is wrong in the direction that matters: a key the mutator
// reaches for but nobody declared is a key the mutator is handed nothing for,
// so the redaction silently does not happen and the response still looks
// well-formed. No ordinary test catches that, because the fixture the route's
// own tests use goes down the same short path. Turning this off decodes every
// element whole, which is what the code did before itemFields existed, so a
// route whose set is short produces a different body with it off — and that
// difference is what the test asserts cannot exist.
var listItemPartialDecode = true

// listItemCodec decodes and re-encodes one array element at a time, reusing
// its scratch across every element of the same response.
//
// It exists for the partial-decode path. A list body is mostly fields no
// redaction option can reach — a container list entry's Names, Image, Command,
// Ports, Labels, State and Status are most of its bytes, and none of them is
// anything redact_mount_paths or redact_network_topology looks at — and
// decoding those into map[string]any costs an allocation per string, per
// nested map and per interface box, all of it thrown away at the re-encode.
// Here each element is decoded one level deep into json.RawMessage per key,
// only the declared keys are decoded the rest of the way, and everything else
// is re-emitted from the bytes the daemon sent.
//
// Everything the loop touches is reused: the shallow field map, the map the
// mutator is handed, and the buffer the rewritten values are marshaled into.
// The values that buffer holds are handed to encoding/json inside the same
// iteration that wrote them and are never referenced after it, which is what
// makes reusing it safe.
type listItemCodec struct {
	fields  map[string]json.RawMessage
	elem    map[string]any
	scratch bytes.Buffer
	enc     *json.Encoder
	spans   []listItemSpan

	// valueReader/valueDec decode one declared field's raw bytes. They are a
	// pair and are reused for every field of every element, because a fresh
	// json.Decoder carries a 512-byte read buffer it allocates on first use
	// and that dominated everything the partial decode was saving. Reusing
	// them is what encoding/json's Decoder is built for: it is a reader over a
	// stream of concatenated values, and each Reset supplies the next one.
	valueReader bytes.Reader
	valueDec    *json.Decoder
}

// listItemSpan locates one rewritten value inside listItemCodec.scratch. The
// slices are taken after every value is written, because appending to the
// buffer can move its storage and invalidate a slice taken earlier.
type listItemSpan struct {
	name       string
	start, end int
}

func newListItemCodec(itemFields []string) *listItemCodec {
	c := &listItemCodec{
		fields: make(map[string]json.RawMessage),
		elem:   make(map[string]any, len(itemFields)),
		spans:  make([]listItemSpan, 0, len(itemFields)),
	}
	c.enc = newJSONEncoder(&c.scratch)
	c.valueDec = newJSONDecoder(&c.valueReader)
	return c
}

// decode reads one element and returns the map the mutator operates on. Only
// the keys in itemFields are decoded; the rest stay as raw bytes in c.fields.
func (c *listItemCodec) decode(dec *json.Decoder, itemFields []string) (map[string]any, error) {
	// json.Decoder adds to an existing map rather than replacing it, so a key
	// the previous element carried and this one does not would otherwise be
	// re-emitted here.
	clear(c.fields)
	clear(c.elem)

	if err := dec.Decode(&c.fields); err != nil {
		return nil, err
	}
	for _, name := range itemFields {
		raw, ok := c.fields[name]
		if !ok {
			continue
		}
		c.valueReader.Reset(raw)
		var value any
		if err := c.valueDec.Decode(&value); err != nil {
			return nil, err
		}
		c.elem[name] = value
	}
	return c.elem, nil
}

// encode writes the element back out through enc.
//
// The mutated values are marshaled into the scratch buffer and put back into
// the raw field map, and that map is what gets encoded, so the output is what
// encoding/json would have produced from a full map[string]any either way:
// the same sorted key order, the same escaping, the same rewritten values.
// What differs is the fields the mutator never saw, which carry through as the
// daemon's own bytes with insignificant whitespace removed rather than being
// round-tripped through map[string]any.
//
// Both directions of change survive. A key the mutator added lands in the
// field map through the first loop, and a key it deleted is dropped by the
// second, which walks the declared names for exactly that reason: a declared
// key missing from elem after mutate either was never in the element or was
// deleted from it, and delete handles both.
func (c *listItemCodec) encode(enc *json.Encoder, itemFields []string) error {
	c.scratch.Reset()
	c.spans = c.spans[:0]
	for name, value := range c.elem {
		start := c.scratch.Len()
		if err := c.enc.Encode(value); err != nil {
			return err
		}
		// json.Encoder.Encode terminates every value with a newline.
		c.scratch.Truncate(c.scratch.Len() - 1)
		c.spans = append(c.spans, listItemSpan{name: name, start: start, end: c.scratch.Len()})
	}
	marshaled := c.scratch.Bytes()
	for _, span := range c.spans {
		c.fields[span.name] = marshaled[span.start:span.end]
	}
	for _, name := range itemFields {
		if _, kept := c.elem[name]; !kept {
			delete(c.fields, name)
		}
	}
	return enc.Encode(c.fields)
}

// streamArrayResponse decodes a JSON array from resp.Body one element at a
// time, calls mutate on each element, and writes the mutated array back to
// resp.  It replaces the previous read-all → unmarshal → mutate → marshal
// round-trip for array-shaped endpoints, eliminating the intermediate
// full-unmarshal allocation while keeping identical output semantics.
//
// itemFields names the top-level object keys mutate may read, rewrite or
// delete; see decodeListItem for what that buys. It has to be a superset of
// every key mutate and its helpers index into, because a key left out is a
// key mutate is handed nothing for and therefore cannot redact. Declaring one
// too many costs a decode and nothing else, so the set errs wide by
// construction, and passing none at all is the safe default: the element is
// decoded whole, exactly as before.
//
// The size limit (MaxResponseBodyBytes) is enforced by wrapping the body
// reader before handing it to json.Decoder, so oversized responses are
// still rejected.
//
// It decodes through newJSONDecoder and rejects trailing content after the
// closing bracket for the same two reasons decodeJSONObject does, and neither
// is cosmetic: this path re-encodes what the client receives, so a number it
// decoded as a float64 reaches the client with different digits, and a second
// document after the array was silently dropped rather than refused.
func streamArrayResponse(resp *http.Response, mutate func(map[string]any) error, itemFields ...string) error {
	if resp.Body == nil {
		return rejectResponse(errors.New("missing response body"))
	}
	upstreamBody := resp.Body
	defer func() { _ = upstreamBody.Close() }()

	decoded, err := decodedResponseReader(resp)
	if err != nil {
		return rejectResponse(err)
	}

	// Enforce the same response.max_buffered_body cap as withResponseBody. It counts decoded
	// bytes, so on a compressed body it is also the gzip-bomb guard.
	limited := &io.LimitedReader{
		R: decoded,
		N: requestfilter.ResponseBodyLimit() + 1,
	}
	dec := newJSONDecoder(limited)

	// Consume the opening '['.
	tok, err := dec.Token()
	if err != nil {
		return rejectResponse(err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return rejectResponse(fmt.Errorf("expected JSON array, got %T %v", tok, tok))
	}

	out := acquirePooledBuffer(streamArrayBufferPool.Get)
	defer streamArrayBufferPool.Put(out)

	enc := newJSONEncoder(out)

	// Nil when the caller declared no fields: every element is decoded whole,
	// exactly as before, and there is no scratch to carry.
	var codec *listItemCodec
	if len(itemFields) > 0 && listItemPartialDecode {
		codec = newListItemCodec(itemFields)
	}

	out.WriteByte('[')
	first := true
	for dec.More() {
		// Enforce the size cap: if the limited reader is exhausted the next
		// Decode call will return an error (unexpected EOF or similar), which
		// we surface as a rejection. We add an explicit check here so that we
		// can emit the same "response body exceeds N bytes" message.
		if limited.N <= 0 {
			return rejectResponse(responseTooLargeError())
		}

		var elem map[string]any
		if codec == nil {
			if err := dec.Decode(&elem); err != nil {
				return rejectResponse(err)
			}
		} else {
			decoded, err := codec.decode(dec, itemFields)
			if err != nil {
				return rejectResponse(err)
			}
			elem = decoded
		}
		if err := mutate(elem); err != nil {
			return rejectResponse(err)
		}
		if !first {
			out.WriteByte(',')
		}
		first = false
		if codec == nil {
			if err := enc.Encode(elem); err != nil {
				return rejectResponse(err)
			}
		} else if err := codec.encode(enc, itemFields); err != nil {
			return rejectResponse(err)
		}
		// enc.Encode appends a newline; trim it so the output is compact and
		// byte-for-byte predictable (no trailing newlines inside the array).
		if out.Len() > 0 && out.Bytes()[out.Len()-1] == '\n' {
			out.Truncate(out.Len() - 1)
		}
	}
	// Consume the closing ']' the loop stopped on, then reject anything after
	// it. A truncated array already fails closed inside the loop, because
	// dec.More() reports true and the next Decode returns the EOF; what got
	// through was the opposite shape. json.Decoder stops at the end of the
	// first value, so a body carrying a second document — or one stray byte —
	// after the array was quietly truncated to the first document and
	// forwarded as though it were the whole response. decodeJSONObject has
	// refused that since the whole-body decode sites were consolidated, via
	// the same trailingJSONError; this is the streaming path's counterpart.
	// A filter that decides what a client may see cannot silently drop the
	// rest of a body.
	if _, err := dec.Token(); err != nil {
		return rejectResponse(err)
	}
	trailing, err := io.ReadAll(io.MultiReader(dec.Buffered(), limited))
	if err != nil {
		return rejectResponse(err)
	}
	if err := trailingJSONError(trailing, 0); err != nil {
		return rejectResponse(err)
	}

	out.WriteByte(']')

	// Re-check the limit after consuming the closing token.
	if limited.N <= 0 {
		return rejectResponse(responseTooLargeError())
	}

	// Clone the body out of the pooled buffer: ReverseProxy reads resp.Body
	// after we return, but the buffer's storage will be reused by the next
	// caller via streamArrayBufferPool. Sizing the destination exactly avoids
	// the second growth pass that bytes.NewBuffer would otherwise pay.
	body := make([]byte, out.Len())
	copy(body, out.Bytes())
	if resp.Header == nil {
		resp.Header = make(http.Header)
	}
	ClearUpstreamRepresentationHeaders(resp.Header)
	resp.Trailer = nil
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.TransferEncoding = nil
	return nil
}

// redactContainerSpec applies redactions common to Swarm container specs.
func (f *Filter) redactContainerSpec(containerSpec map[string]any) error {
	if f.opts.RedactContainerEnv {
		redactArrayField(containerSpec, "Env")
	}
	if f.opts.RedactNetworkTopology {
		if err := redactStringArrayField(containerSpec, "ContainerSpec.Hosts", "Hosts"); err != nil {
			return err
		}
		dnsConfig, found, err := nestedMapValue(containerSpec, "DNSConfig")
		if err != nil {
			return err
		}
		if found {
			for _, key := range [...]string{"Nameservers", "Search"} {
				if err := redactStringArrayField(dnsConfig, "ContainerSpec.DNSConfig."+key, key); err != nil {
					return err
				}
			}
		}
	}
	if f.redactsVolumes() {
		if err := redactMountDriverOptions(containerSpec); err != nil {
			return err
		}
	}
	if f.opts.RedactMountPaths {
		if err := redactMountObjects(containerSpec, "Mounts"); err != nil {
			return err
		}
	}
	if f.opts.RedactSensitiveData {
		if err := redactReferenceObjects(containerSpec, "Secrets", "SecretID", "SecretName"); err != nil {
			return err
		}
		if err := redactReferenceObjects(containerSpec, "Configs", "ConfigID", "ConfigName"); err != nil {
			return err
		}
	}
	return nil
}

func (f *Filter) redactSwarmTaskSpec(taskSpec map[string]any) error {
	if f.opts.RedactSensitiveData {
		if err := redactOptionMap(taskSpec, "LogDriver", "Options"); err != nil {
			return err
		}
	}
	containerSpec, found, err := nestedMapValue(taskSpec, "ContainerSpec")
	if err != nil || !found {
		return err
	}
	return f.redactContainerSpec(containerSpec)
}

func (f *Filter) redactServicePayload(payload map[string]any) error {
	// PreviousSpec keeps the task template from before the last update.
	for _, specKey := range []string{"Spec", "PreviousSpec"} {
		taskSpec, found, err := nestedMapValue(payload, specKey, "TaskTemplate")
		if err != nil {
			return err
		}
		if found {
			if err := f.redactSwarmTaskSpec(taskSpec); err != nil {
				return err
			}
		}
	}
	if f.opts.RedactNetworkTopology {
		if err := redactVirtualIPs(payload, "Endpoint", "VirtualIPs"); err != nil {
			return err
		}
	}
	return nil
}

func (f *Filter) redactTaskPayload(payload map[string]any) error {
	taskSpec, found, err := nestedMapValue(payload, "Spec")
	if err != nil {
		return err
	}
	if found {
		if err := f.redactSwarmTaskSpec(taskSpec); err != nil {
			return err
		}
	}
	if f.opts.RedactNetworkTopology {
		if err := redactTaskStatus(payload); err != nil {
			return err
		}
		if err := redactTaskNetworkAttachments(payload); err != nil {
			return err
		}
	}
	return nil
}

// redactSecretPayload redacts the secret material from a secret list entry or
// inspect body across both shapes that reach this proxy.
//
// Spec.Data is the Docker Engine's swarm secret payload. SecretData is
// Podman's, and it is NOT a nested field: entities.SecretInfoReport
// (pkg/domain/entities/types/secrets.go at v5.8.1) declares
// `SecretData string \`json:"SecretData,omitempty"\“ at the top level, while
// its Spec is {Name, Driver{Name,Options}, Labels} with no Data field at all.
// abi.SecretInspect fills SecretData from SecretsManager.LookupSecretData
// whenever the request carries ?showsecret=true.
//
// That query parameter reaches BOTH of Podman's surfaces from one handler:
// compat.InspectSecret reads showsecret before it branches on
// utils.IsLibpodRequest, and the Docker-compat branch returns
// SecretInfoReportCompat, which embeds SecretInfoReport and therefore
// promotes SecretData to the top level too. So GET /secrets/{id}?showsecret=true
// against a Podman upstream leaked the plaintext through the compat path as
// well, not just through /libpod/secrets/{name}/json. Handling both fields
// here closes both. Docker's own daemon never emits SecretData, so the extra
// rewrite is inert against dockerd.
// secretItemFields are the top-level keys redactSecretPayload indexes into.
// Both spellings are needed: SecretData is Podman's flat field and Spec is
// where the Docker Engine's Data lives.
var secretItemFields = []string{"SecretData", "Spec"}

func redactSecretPayload(payload map[string]any) error {
	redactStringField(payload, "SecretData")
	spec, found, err := nestedMapValue(payload, "Spec")
	if err != nil || !found {
		return err
	}
	redactByteField(spec, "Data")
	// Spec.Driver.Options is the external secret driver's own settings: on
	// Podman the shell driver's commands and the file driver's host storage
	// directory, on Swarm whatever the plugin was configured with. The driver
	// name and the option keys stay so clients can still tell which driver
	// holds the secret.
	return redactOptionMap(spec, "Driver", "Options")
}

func redactConfigPayload(payload map[string]any) error {
	spec, found, err := nestedMapValue(payload, "Spec")
	if err != nil || !found {
		return err
	}
	redactByteField(spec, "Data")
	return nil
}

func (f *Filter) redactPluginPayload(payload map[string]any) error {
	if err := f.redactPluginSettings(payload); err != nil {
		return err
	}
	return f.redactPluginConfig(payload)
}

func (f *Filter) redactPluginSettings(payload map[string]any) error {
	settings, found, err := nestedMapValue(payload, "Settings")
	if err != nil || !found {
		return err
	}
	if f.opts.RedactContainerEnv {
		if err := redactEnvStrings(settings, "Env"); err != nil {
			return err
		}
	}
	if !f.opts.RedactMountPaths {
		return nil
	}
	if err := redactMountObjects(settings, "Mounts"); err != nil {
		return err
	}
	return redactReferenceObjects(settings, "Devices", "Path")
}

func (f *Filter) redactPluginConfig(payload map[string]any) error {
	config, found, err := nestedMapValue(payload, "Config")
	if err != nil || !found {
		return err
	}
	if f.opts.RedactContainerEnv {
		if err := redactPluginEnvObjects(config, "Env"); err != nil {
			return err
		}
	}
	if !f.opts.RedactMountPaths {
		return nil
	}
	if err := redactMountObjects(config, "Mounts"); err != nil {
		return err
	}
	redactStringField(config, "PropagatedMount")
	linux, found, err := nestedMapValue(config, "Linux")
	if err != nil || !found {
		return err
	}
	return redactReferenceObjects(linux, "Devices", "Path")
}

func (f *Filter) redactNodePayload(payload map[string]any) error {
	if f.opts.RedactNetworkTopology {
		if status, found, err := nestedMapValue(payload, "Status"); err != nil {
			return err
		} else if found {
			redactStringField(status, "Addr")
		}
		if status, found, err := nestedMapValue(payload, "ManagerStatus"); err != nil {
			return err
		} else if found {
			redactStringField(status, "Addr")
		}
	}
	if f.opts.RedactSensitiveData {
		if tlsInfo, found, err := nestedMapValue(payload, "Description", "TLSInfo"); err != nil {
			return err
		} else if found {
			redactTLSInfo(tlsInfo)
		}
	}
	return nil
}

func (f *Filter) redactSwarmPayload(payload map[string]any) error {
	if f.opts.RedactSensitiveData {
		if joinTokens, found, err := nestedMapValue(payload, "JoinTokens"); err != nil {
			return err
		} else if found {
			redactStringField(joinTokens, "Worker")
			redactStringField(joinTokens, "Manager")
		}
		if tlsInfo, found, err := nestedMapValue(payload, "TLSInfo"); err != nil {
			return err
		} else if found {
			redactTLSInfo(tlsInfo)
		}
		if caConfig, found, err := nestedMapValue(payload, "Spec", "CAConfig"); err != nil {
			return err
		} else if found {
			redactStringField(caConfig, "SigningCACert")
			redactStringField(caConfig, "SigningCAKey")
			redactArrayField(caConfig, "ExternalCAs")
		}
	}
	if f.opts.RedactNetworkTopology {
		redactArrayField(payload, "DefaultAddrPool")
		if err := redactAddressPoolBases(payload); err != nil {
			return err
		}
	}
	return nil
}

func (f *Filter) redactInfoPayload(payload map[string]any) error {
	if f.opts.RedactHostTopology {
		for _, key := range []string{"Containerd", "FirewallBackend", "DiscoveredDevices", "NRI"} {
			redactFieldAnyShape(payload, key)
		}
	}

	if f.opts.RedactNetworkTopology {
		if err := redactAddressPoolBases(payload); err != nil {
			return err
		}
	}

	swarmInfo, found, err := nestedMapValue(payload, "Swarm")
	if err != nil || !found {
		return err
	}
	if f.opts.RedactNetworkTopology {
		redactStringField(swarmInfo, "NodeAddr")
		redactArrayField(swarmInfo, "RemoteManagers")
		if cluster, found, err := nestedMapValue(swarmInfo, "Cluster"); err != nil {
			return err
		} else if found {
			redactArrayField(cluster, "DefaultAddrPool")
			if err := redactAddressPoolBases(cluster); err != nil {
				return err
			}
		}
	}
	if f.opts.RedactSensitiveData {
		if cluster, found, err := nestedMapValue(swarmInfo, "Cluster"); err != nil {
			return err
		} else if found {
			if tlsInfo, found, err := nestedMapValue(cluster, "TLSInfo"); err != nil {
				return err
			} else if found {
				redactTLSInfo(tlsInfo)
			}
		}
	}
	return nil
}

func (f *Filter) redactSystemDataUsagePayload(payload map[string]any) error {
	if err := f.redactSystemDataUsageContainers(payload); err != nil {
		return err
	}
	return f.redactSystemDataUsageVolumes(payload)
}

func (f *Filter) redactSystemDataUsageContainers(payload map[string]any) error {
	containers, err := systemDataUsageItems(payload, "ContainerUsage", "Containers")
	if err != nil {
		return err
	}
	for _, container := range containers {
		if f.opts.RedactMountPaths {
			if err := redactMountObjects(container, "Mounts"); err != nil {
				return err
			}
		}
		if f.opts.RedactNetworkTopology {
			if err := redactContainerNetworkTopology(container); err != nil {
				return err
			}
		}
	}
	return nil
}

func (f *Filter) redactSystemDataUsageVolumes(payload map[string]any) error {
	if !f.redactsVolumes() {
		return nil
	}
	volumes, err := systemDataUsageItems(payload, "VolumeUsage", "Volumes")
	if err != nil {
		return err
	}
	for _, volume := range volumes {
		if err := f.redactVolume(volume); err != nil {
			return err
		}
	}
	return nil
}

// systemDataUsageItems returns one /system/df section's items as object maps,
// reading both response shapes the Docker Engine API has used.
//
// Engine API >= 1.52 nests a section's items under a per-section usage object
// (ContainerUsage.Items); <= 1.51 returns a bare top-level array (Containers).
// A daemon answers in exactly one shape, but the proxy cannot know which: the
// client's requested API version is advisory, and the upstream may be Podman's
// Docker-compat API. So both keys are read and whatever is present is returned.
//
// Reading only the >= 1.52 key silently made every redaction on this endpoint
// a no-op against every daemon below that version, which is currently almost
// all of them — redact_mount_paths and redact_network_topology are documented
// to cover /system/df and did nothing there. Absent keys yield no items, which
// also covers the ?type= query that asks for only some sections.
func systemDataUsageItems(payload map[string]any, usageKey, arrayKey string) ([]map[string]any, error) {
	var out []map[string]any

	usage, found, err := nestedMapValue(payload, usageKey)
	if err != nil {
		return nil, err
	}
	if found {
		nested, err := systemDataUsageItemObjects(usage[systemDataUsageItemsKey], usageKey+"."+systemDataUsageItemsKey)
		if err != nil {
			return nil, err
		}
		out = append(out, nested...)
	}

	legacy, err := systemDataUsageItemObjects(payload[arrayKey], arrayKey)
	if err != nil {
		return nil, err
	}
	return append(out, legacy...), nil
}

const systemDataUsageItemsKey = "Items"

// systemDataUsageItemObjects decodes one array of /system/df items. label is
// the config-facing path used in error messages.
func systemDataUsageItemObjects(value any, label string) ([]map[string]any, error) {
	if value == nil {
		return nil, nil
	}
	arr, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("%s has unexpected type %T", label, value)
	}
	out := make([]map[string]any, 0, len(arr))
	for _, entry := range arr {
		obj, ok := entry.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s entry has unexpected type %T", label, entry)
		}
		out = append(out, obj)
	}
	return out, nil
}

func nestedMapValue(payload map[string]any, keys ...string) (map[string]any, bool, error) {
	current := payload
	for index, key := range keys {
		value, ok := current[key]
		if !ok || value == nil {
			return nil, false, nil
		}
		object, ok := value.(map[string]any)
		if !ok {
			return nil, false, fmt.Errorf("%s has unexpected type %T", strings.Join(keys[:index+1], "."), value)
		}
		current = object
	}
	return current, true, nil
}

func redactReferenceObjects(payload map[string]any, field string, keys ...string) error {
	values, ok := payload[field]
	if !ok || values == nil {
		return nil
	}
	items, ok := values.([]any)
	if !ok {
		return fmt.Errorf("%s has unexpected type %T", field, values)
	}
	for _, value := range items {
		object, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("%s entry has unexpected type %T", field, value)
		}
		for _, key := range keys {
			redactStringField(object, key)
		}
	}
	return nil
}

func redactVirtualIPs(payload map[string]any, keys ...string) error {
	values, found, err := nestedArrayValue(payload, keys...)
	if err != nil || !found {
		return err
	}
	for _, value := range values {
		object, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("%s entry has unexpected type %T", strings.Join(keys, "."), value)
		}
		redactTypedAddressFields(object, "Addr")
	}
	return nil
}

func nestedArrayValue(payload map[string]any, keys ...string) ([]any, bool, error) {
	if len(keys) == 0 {
		return nil, false, nil
	}
	current := payload
	for index, key := range keys[:len(keys)-1] {
		value, ok := current[key]
		if !ok || value == nil {
			return nil, false, nil
		}
		object, ok := value.(map[string]any)
		if !ok {
			return nil, false, fmt.Errorf("%s has unexpected type %T", strings.Join(keys[:index+1], "."), value)
		}
		current = object
	}
	value, ok := current[keys[len(keys)-1]]
	if !ok || value == nil {
		return nil, false, nil
	}
	array, ok := value.([]any)
	if !ok {
		return nil, false, fmt.Errorf("%s has unexpected type %T", strings.Join(keys, "."), value)
	}
	return array, true, nil
}

func redactTaskStatus(payload map[string]any) error {
	containerStatus, found, err := nestedMapValue(payload, "Status", "ContainerStatus")
	if err != nil || !found {
		return err
	}
	redactNumberField(containerStatus, "PID")
	return nil
}

func redactTaskNetworkAttachments(payload map[string]any) error {
	values, ok := payload["NetworksAttachments"]
	if !ok || values == nil {
		return nil
	}
	attachments, ok := values.([]any)
	if !ok {
		return fmt.Errorf("NetworksAttachments has unexpected type %T", values)
	}
	for _, value := range attachments {
		attachment, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("NetworksAttachments entry has unexpected type %T", value)
		}
		redactArrayField(attachment, "Addresses")
		if network, found, err := nestedMapValue(attachment, "Network"); err != nil {
			return err
		} else if found {
			if ipam, found, err := nestedMapValue(network, "IPAMOptions"); err != nil {
				return err
			} else if found {
				redactArrayField(ipam, "Configs")
			}
		}
	}
	return nil
}

func redactEnvStrings(payload map[string]any, field string) error {
	values, ok := payload[field]
	if !ok || values == nil {
		return nil
	}
	items, ok := values.([]any)
	if !ok {
		return fmt.Errorf("%s has unexpected type %T", field, values)
	}
	for index, value := range items {
		entry, ok := value.(string)
		if !ok {
			return fmt.Errorf("%s entry has unexpected type %T", field, value)
		}
		items[index] = redactEnvVar(entry)
	}
	return nil
}

func redactPluginEnvObjects(payload map[string]any, field string) error {
	values, ok := payload[field]
	if !ok || values == nil {
		return nil
	}
	items, ok := values.([]any)
	if !ok {
		return fmt.Errorf("%s has unexpected type %T", field, values)
	}
	for _, value := range items {
		entry, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("%s entry has unexpected type %T", field, value)
		}
		redactStringField(entry, "Value")
	}
	return nil
}

func redactEnvVar(value string) string {
	name, _, hasValue := strings.Cut(value, "=")
	if !hasValue {
		return redactedValue
	}
	return name + "=" + redactedValue
}

func redactTLSInfo(payload map[string]any) {
	redactStringField(payload, "TrustRoot")
	redactByteField(payload, "CertIssuerSubject")
	redactByteField(payload, "CertIssuerPublicKey")
}

// withResponseBody reads resp's body into a buffer borrowed from
// responseBodyBufferPool and hands the bytes to use.
//
// The bounds are the ones readResponseBody enforced before the buffer was
// pooled, in the same order and with the same messages: the upstream body is
// closed on every exit, decodedResponseReader decompresses an
// unsolicited Content-Encoding while bounding the compressed stream, and the
// LimitedReader is sized to MaxResponseBodyBytes+1 so a body of exactly the
// cap is read in full and one byte more is refused. A body that overruns the
// cap is rejected rather than truncated, which is what makes the read
// fail-closed.
//
// The callback form is what makes the pooling safe. body is the pooled
// buffer's own storage, and the buffer goes back to the pool the moment use
// returns — including the read-error, over-cap and decode-error paths, and
// the 502s the callers turn those into — so use must not keep a reference to
// it. Every caller decodes into freshly allocated values before returning:
// encoding/json copies keys, strings and json.Number out of the input, and
// writeResponseBody marshals into a new slice, so nothing this package hands
// back to a client points into the pool.
func withResponseBody(resp *http.Response, use func(body []byte) error) error {
	return withPooledResponseBody(resp, responseBodyBufferPool.Get, responseBodyBufferPool.Put, use)
}

// withPooledResponseBody is withResponseBody with the pool handed in. get and
// put are responseBodyBufferPool's in production; taking them as parameters is
// what lets a test watch the acquire/release pairing directly, because
// sync.Pool's own Put discards entries at random under -race and so cannot be
// used as the observation point.
func withPooledResponseBody(resp *http.Response, get func() any, put func(any), use func(body []byte) error) error {
	if resp.Body == nil {
		return errors.New("missing response body")
	}

	upstreamBody := resp.Body
	defer func() { _ = upstreamBody.Close() }()

	decoded, err := decodedResponseReader(resp)
	if err != nil {
		return err
	}

	buf := acquirePooledBuffer(get)
	defer put(buf)

	limit := requestfilter.ResponseBodyLimit()
	reader := &io.LimitedReader{R: decoded, N: limit + 1}
	if _, err := buf.ReadFrom(reader); err != nil {
		return err
	}
	if int64(buf.Len()) > limit {
		return responseTooLargeError()
	}
	return use(buf.Bytes())
}

// decodeResponseObject reads resp's body through withResponseBody and decodes
// it into a JSON object. It is the whole-body counterpart to
// streamArrayResponse, and the reason the pooled bytes never escape: the
// decoded payload owns its own storage, so the buffer is back in the pool
// before this returns.
func decodeResponseObject(resp *http.Response) (map[string]any, error) {
	var payload map[string]any
	if err := withResponseBody(resp, func(body []byte) error {
		var err error
		payload, err = decodeJSONObject(body)
		return err
	}); err != nil {
		return nil, err
	}
	return payload, nil
}

// newJSONDecoder returns the one json.Decoder configuration this package uses
// for every response body it decodes and re-encodes, whether the body is read
// whole or streamed.
//
// UseNumber is the load-bearing part. Without it encoding/json coerces every
// JSON number into a float64, so an integer above 2^53 comes back out of the
// re-encoded response with different digits than the daemon sent. Configuring
// the decoder here rather than at each call site is the point: when that bug
// was first fixed, the five whole-body decode sites were consolidated onto
// decodeJSONObject and the streaming array path kept its own
// json.NewDecoder call and therefore kept the float64 coercion. Two decoder
// setups that have to agree eventually will not.
func newJSONDecoder(r io.Reader) *json.Decoder {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	return dec
}

// newJSONEncoder returns the one json.Encoder configuration this package uses
// for rewritten response bodies. Docker API JSON is not embedded in HTML, so
// preserve <, >, and & instead of emitting their HTML-safe escape sequences.
func newJSONEncoder(w io.Writer) *json.Encoder {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc
}

// decodeJSONObject decodes body into a JSON object map through newJSONDecoder,
// so integers that don't fit in a float64 (e.g. LayersSize above 2^53)
// round-trip through the filter as json.Number instead of losing precision to
// the default float64 coercion. Error text matches json.Unmarshal's for the
// same input, including its "unexpected end of JSON input" wording for
// truncated/empty bodies, since callers reuse that message via rejectResponse.
//
// json.Decoder stops at the end of the first value and would accept a body
// carrying a second document after it, which json.Unmarshal rejects. This
// filter decides what a client is allowed to see from those bytes, so
// silently dropping everything after the first document is a smuggling
// surface. trailingJSONError restores the rejection.
func decodeJSONObject(body []byte) (map[string]any, error) {
	dec := newJSONDecoder(bytes.NewReader(body))
	var payload map[string]any
	if err := dec.Decode(&payload); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			err = errors.New("unexpected end of JSON input")
		}
		return nil, err
	}
	if err := trailingJSONError(body, dec.InputOffset()); err != nil {
		return nil, err
	}
	return payload, nil
}

// trailingJSONError reports the same error json.Unmarshal gives for content
// after a complete top-level value, or nil when only whitespace remains.
func trailingJSONError(body []byte, offset int64) error {
	if offset < 0 || offset > int64(len(body)) {
		return nil
	}
	for _, c := range body[offset:] {
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			return fmt.Errorf("invalid character %q after top-level value", c)
		}
	}
	return nil
}

func writeResponseBody(resp *http.Response, payload any) error {
	body, err := marshalJSONPreservingEscapes(payload)
	if err != nil {
		return err
	}

	if resp.Header == nil {
		resp.Header = make(http.Header)
	}
	ClearUpstreamRepresentationHeaders(resp.Header)
	resp.Trailer = nil
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.TransferEncoding = nil
	return nil
}

func redactNestedValue(payload map[string]any, objectKey, fieldKey string, replacement any) error {
	objectValue, ok := payload[objectKey]
	if !ok || objectValue == nil {
		return nil
	}

	object, ok := objectValue.(map[string]any)
	if !ok {
		return fmt.Errorf("%s has unexpected type %T", objectKey, objectValue)
	}
	object[fieldKey] = replacement
	return nil
}

// redactNestedValueIfPresent is redactNestedValue for a field the upstream may
// not send at all: it replaces fieldKey only when the object already carries
// it, so a daemon that has no such field gets none added.
func redactNestedValueIfPresent(payload map[string]any, objectKey, fieldKey string, replacement any) error {
	objectValue, ok := payload[objectKey]
	if !ok || objectValue == nil {
		return nil
	}
	object, ok := objectValue.(map[string]any)
	if !ok {
		return fmt.Errorf("%s has unexpected type %T", objectKey, objectValue)
	}
	if _, present := object[fieldKey]; present {
		object[fieldKey] = replacement
	}
	return nil
}

func redactMountDriverOptions(payload map[string]any) error {
	return mapObjectArray(payload, "Mounts", func(mount map[string]any) error {
		return redactOptionMap(mount, "VolumeOptions", "DriverConfig", "Options")
	})
}

func redactMountObjects(payload map[string]any, field string) error {
	mountsValue, ok := payload[field]
	if !ok || mountsValue == nil {
		return nil
	}

	mounts, ok := mountsValue.([]any)
	if !ok {
		return fmt.Errorf("%s has unexpected type %T", field, mountsValue)
	}

	for _, mountValue := range mounts {
		mount, ok := mountValue.(map[string]any)
		if !ok {
			return fmt.Errorf("mount entry has unexpected type %T", mountValue)
		}
		redactStringField(mount, "Source")
	}

	return nil
}

// redactBindMountObjects is redactMountObjects except that entries whose Type is
// volume, tmpfs, image or cluster keep their Source. Every other Type, including
// a missing one, is redacted. HostConfig.Mounts carries the create-time spec, where a volume's
// Source is its name rather than a host path.
func redactBindMountObjects(payload map[string]any, field string) error {
	mountsValue, ok := payload[field]
	if !ok || mountsValue == nil {
		return nil
	}

	mounts, ok := mountsValue.([]any)
	if !ok {
		return fmt.Errorf("%s has unexpected type %T", field, mountsValue)
	}

	for _, mountValue := range mounts {
		mount, ok := mountValue.(map[string]any)
		if !ok {
			return fmt.Errorf("mount entry has unexpected type %T", mountValue)
		}
		switch mountType, _ := mount["Type"].(string); mountType {
		case "volume", "tmpfs", "image", "cluster":
			// Source is a name or empty, not a host path.
		default:
			// bind, npipe, a missing Type and anything unknown fail closed.
			redactStringField(mount, "Source")
		}
	}

	return nil
}

// redactHostConfigMountSources redacts host-path leaks from a container's
// HostConfig: both the legacy string Binds ("/host/src:/ctr/dst") and the
// structured Mounts array (each entry's "Source"). The structured Mounts API
// (docker run --mount type=bind,source=...) surfaces the host source under
// HostConfig.Mounts, a distinct field from the top-level runtime Mounts list,
// so it must be redacted here too or the host path leaks despite RedactMountPaths.
// Entries of Type volume, tmpfs, image and cluster keep their Source (a volume's
// is its name, not a host path); bind, npipe, a missing Type and unknown types
// are redacted. MaskedPaths/ReadonlyPaths are left intact. They are
// not mount paths, and emptying them breaks replay: moby applies the default
// masked and read-only paths only when the field is nil, so an inspect-to-create
// replay of "[]" disables the container's masking.
func redactHostConfigMountSources(payload map[string]any) error {
	hostConfigValue, ok := payload["HostConfig"]
	if !ok || hostConfigValue == nil {
		return nil
	}

	hostConfig, ok := hostConfigValue.(map[string]any)
	if !ok {
		return fmt.Errorf("HostConfig has unexpected type %T", hostConfigValue)
	}

	if err := redactBindMountObjects(hostConfig, "Mounts"); err != nil {
		return err
	}
	// A device mapping's host half is a host path like a bind source. The
	// container-side path and cgroup permissions stay.
	if err := redactReferenceObjects(hostConfig, "Devices", "PathOnHost"); err != nil {
		return err
	}

	bindsValue, ok := hostConfig["Binds"]
	if !ok || bindsValue == nil {
		return nil
	}

	binds, ok := bindsValue.([]any)
	if !ok {
		return fmt.Errorf("HostConfig.Binds has unexpected type %T", bindsValue)
	}

	for i, bindValue := range binds {
		bind, ok := bindValue.(string)
		if !ok {
			return fmt.Errorf("HostConfig.Binds entry has unexpected type %T", bindValue)
		}
		binds[i] = redactBindSpec(bind)
	}

	return nil
}

// redactGraphDriverData masks every value under GraphDriver.Data on a
// container inspect. The whole map is host filesystem layout: overlay2
// answers LowerDir, MergedDir, UpperDir and WorkDir, all absolute paths under
// the daemon's graph root; zfs answers Dataset and Mountpoint; vfs answers
// RootDir; devicemapper answers DeviceName. Redacting the values rather than
// deleting the key keeps the response shape a client's decoder expects, and
// redacting every value rather than a known-path allowlist means a storage
// driver that publishes a new key is covered the day it ships instead of the
// day someone notices.
//
// GraphDriver.Name is left alone. It names the driver, not a path, and it is
// the one field a client legitimately reads out of this object.
func redactGraphDriverData(payload map[string]any) error {
	graphDriverValue, ok := payload["GraphDriver"]
	if !ok || graphDriverValue == nil {
		return nil
	}
	graphDriver, ok := graphDriverValue.(map[string]any)
	if !ok {
		return fmt.Errorf("GraphDriver has unexpected type %T", graphDriverValue)
	}

	dataValue, ok := graphDriver["Data"]
	if !ok || dataValue == nil {
		return nil
	}
	data, ok := dataValue.(map[string]any)
	if !ok {
		return fmt.Errorf("GraphDriver.Data has unexpected type %T", dataValue)
	}
	for key := range data {
		data[key] = redactedValue
	}
	return nil
}

func redactStringField(payload map[string]any, key string) {
	value, ok := payload[key]
	if !ok || value == nil {
		return
	}
	payload[key] = redactedValue
}

// redactByteField blanks a field Docker clients decode as []byte (base64 on
// the wire). "<redacted>" is not valid base64, so a Go client fails the whole
// response; "" is valid empty base64 and decodes to a nil slice.
func redactByteField(payload map[string]any, key string) {
	value, ok := payload[key]
	if !ok || value == nil {
		return
	}
	payload[key] = ""
}

// redactTypedAddressFields blanks IP and MAC address fields to "". Current
// Docker clients decode these as netip.Addr, netip.Prefix and HardwareAddr,
// which reject the "<redacted>" placeholder and fail the whole response.
// "" is what the daemon itself emits for an unset address, and every typed
// decoder accepts it.
func redactTypedAddressFields(payload map[string]any, keys ...string) {
	for _, key := range keys {
		value, ok := payload[key]
		if !ok || value == nil {
			continue
		}
		payload[key] = ""
	}
}

func redactBindSpec(bind string) string {
	source, rest := splitBindSpec(bind)
	if !isSensitiveHostPath(source) {
		return bind
	}
	return redactedValue + rest
}

func splitBindSpec(bind string) (string, string) {
	if bind == "" {
		return "", ""
	}

	if isWindowsAbsolutePath(bind) {
		if idx := strings.IndexByte(bind[2:], ':'); idx >= 0 {
			cut := idx + 2
			return bind[:cut], bind[cut:]
		}
		return bind, ""
	}

	if idx := strings.IndexByte(bind, ':'); idx >= 0 {
		return bind[:idx], bind[idx:]
	}
	return bind, ""
}

func isSensitiveHostPath(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	if strings.HasPrefix(value, "/") || strings.HasPrefix(value, `\\`) || strings.HasPrefix(value, "//") {
		return true
	}
	return isWindowsAbsolutePath(value)
}

func isWindowsAbsolutePath(value string) bool {
	if len(value) < 3 {
		return false
	}
	drive := value[0]
	return ((drive >= 'a' && drive <= 'z') || (drive >= 'A' && drive <= 'Z')) &&
		value[1] == ':' &&
		(value[2] == '\\' || value[2] == '/')
}

func isContainerInspectPath(normPath string) bool {
	// dockerd's {name:.*} is slash-permissive, so the name is everything
	// before the suffix, not the first segment.
	_, ok := apipath.DockerContainerAction(normPath, "json")
	return ok
}

func isVolumeInspectPath(normPath string) bool {
	if !strings.HasPrefix(normPath, "/volumes/") {
		return false
	}
	rest := strings.TrimPrefix(normPath, "/volumes/")
	return rest != "" && !strings.Contains(rest, "/")
}

func isServiceInspectPath(normPath string) bool {
	if !strings.HasPrefix(normPath, "/services/") {
		return false
	}
	rest := strings.TrimPrefix(normPath, "/services/")
	return rest != "" && !strings.Contains(rest, "/")
}

func isTaskInspectPath(normPath string) bool {
	if !strings.HasPrefix(normPath, "/tasks/") {
		return false
	}
	rest := strings.TrimPrefix(normPath, "/tasks/")
	return rest != "" && !strings.Contains(rest, "/")
}

// isNetworkInspectPath matches GET /networks/{id}. dockerd registers the route
// as /networks/{id:.*}, so a network name may itself contain slashes and the
// whole remainder is the identifier.
func isNetworkInspectPath(normPath string) bool {
	rest, ok := strings.CutPrefix(normPath, "/networks/")
	return ok && rest != ""
}

func isSecretInspectPath(normPath string) bool {
	if !strings.HasPrefix(normPath, "/secrets/") {
		return false
	}
	rest := strings.TrimPrefix(normPath, "/secrets/")
	return rest != "" && !strings.Contains(rest, "/")
}

func isConfigInspectPath(normPath string) bool {
	if !strings.HasPrefix(normPath, "/configs/") {
		return false
	}
	rest := strings.TrimPrefix(normPath, "/configs/")
	return rest != "" && !strings.Contains(rest, "/")
}

// isPluginInspectPath matches GET /plugins/{name}/json. dockerd registers it as
// /plugins/{name:.*}/json, so a namespaced plugin such as "vendor/driver:tag"
// is addressable and the name is everything before the final "/json".
func isPluginInspectPath(normPath string) bool {
	rest, ok := strings.CutPrefix(normPath, "/plugins/")
	if !ok {
		return false
	}
	name, ok := strings.CutSuffix(rest, "/json")
	return ok && name != ""
}

func isNodeInspectPath(normPath string) bool {
	if !strings.HasPrefix(normPath, "/nodes/") {
		return false
	}
	rest := strings.TrimPrefix(normPath, "/nodes/")
	return rest != "" && !strings.Contains(rest, "/")
}

func redactContainerNetworkTopology(payload map[string]any) error {
	if value, present := payload["HostConfig"]; present && value != nil {
		host, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("HostConfig has unexpected type %T", value)
		}
		if mode, ok := host["NetworkMode"].(string); ok && strings.HasPrefix(mode, "ns:") {
			host["NetworkMode"] = ""
		}
		// HostConfig.PortBindings is the configured twin of
		// NetworkSettings.Ports: the same "port/proto" to {HostIp, HostPort}
		// shape, carrying the host address each port was asked to bind to.
		if err := redactPortBindingMap(host, "HostConfig.PortBindings", "PortBindings"); err != nil {
			return err
		}
		// Configured resolvers, search domains and static host mappings name
		// addresses and hosts of the network the workload sits on.
		for _, key := range [...]string{"Dns", "DnsSearch", "ExtraHosts"} {
			if err := redactStringArrayField(host, "HostConfig."+key, key); err != nil {
				return err
			}
		}
	}
	// Ports[].IP on a list entry is the host bind address, a netip.Addr in
	// current Docker clients, so it reads "" like the other typed addresses.
	if err := redactPortSummaryIPs(payload); err != nil {
		return err
	}
	networkSettingsValue, ok := payload["NetworkSettings"]
	if !ok || networkSettingsValue == nil {
		return nil
	}
	networkSettings, ok := networkSettingsValue.(map[string]any)
	if !ok {
		return fmt.Errorf("NetworkSettings has unexpected type %T", networkSettingsValue)
	}

	redactNetworkAddressFields(networkSettings,
		[]string{
			"Bridge",
			"SandboxKey",
		},
		[]string{
			"GlobalIPv6PrefixLen",
			"IPPrefixLen",
			"LinkLocalIPv6PrefixLen",
		},
	)
	redactTypedAddressFields(networkSettings,
		"Gateway",
		"GlobalIPv6Address",
		"IPAddress",
		"IPv6Gateway",
		"LinkLocalIPv6Address",
		"MacAddress",
	)
	if err := redactPortBindingMap(networkSettings, "NetworkSettings.Ports", "Ports"); err != nil {
		return err
	}
	redactArrayField(networkSettings, "SecondaryIPAddresses")
	redactArrayField(networkSettings, "SecondaryIPv6Addresses")
	// AdditionalMACAddresses is a libpod-only field. Podman's
	// libpod/define.InspectBasicNetworkConfig carries
	// `AdditionalMacAddresses []string \`json:"AdditionalMACAddresses,omitempty"\``
	// alongside the singular MacAddress this function already redacts, for the
	// case where more than one interface is configured on a single network.
	// Docker's daemon has no such field, so this is inert on the compat shape
	// and is the difference between redacting a container's MAC addresses and
	// redacting only the first one on the native shape.
	redactArrayField(networkSettings, "AdditionalMACAddresses")

	networksValue, ok := networkSettings["Networks"]
	if !ok || networksValue == nil {
		return nil
	}
	networks, ok := networksValue.(map[string]any)
	if !ok {
		return fmt.Errorf("NetworkSettings.Networks has unexpected type %T", networksValue)
	}
	for name, networkValue := range networks {
		network, ok := networkValue.(map[string]any)
		if !ok {
			return fmt.Errorf("NetworkSettings.Networks[%s] has unexpected type %T", name, networkValue)
		}
		redactNetworkAddressFields(network,
			nil,
			[]string{
				"GlobalIPv6PrefixLen",
				"IPPrefixLen",
			},
		)
		redactTypedAddressFields(network,
			"Gateway",
			"GlobalIPv6Address",
			"IPAddress",
			"IPv6Gateway",
			"LinkLocalIPv6Address",
			"MacAddress",
		)
		// Docker's EndpointSettings stops at the scalar addresses above.
		// Podman's InspectAdditionalNetwork embeds the same
		// InspectBasicNetworkConfig as NetworkSettings itself, so a per-network
		// entry on the native shape can also carry the secondary address lists
		// and the additional MAC list. All three are absent from a compat body.
		redactArrayField(network, "SecondaryIPAddresses")
		redactArrayField(network, "SecondaryIPv6Addresses")
		redactArrayField(network, "AdditionalMACAddresses")
		// IPAMConfig is the address the endpoint was configured with, copied
		// into the returned settings next to the runtime addresses above.
		if err := redactEndpointIPAMConfig(network); err != nil {
			return fmt.Errorf("NetworkSettings.Networks[%s]: %w", name, err)
		}
	}
	return nil
}

// redactEndpointIPAMConfig clears the static addresses of an endpoint's
// IPAMConfig. Docker's EndpointIPAMConfig holds IPv4Address, IPv6Address and
// the LinkLocalIPs list; Podman's InspectAdditionalNetwork carries the same
// keys in a string map. Strings read "" and lists empty, the daemon's own
// spelling of unset, and the key set is left in place.
func redactEndpointIPAMConfig(endpoint map[string]any) error {
	config, found, err := nestedMapValue(endpoint, "IPAMConfig")
	if err != nil || !found {
		return err
	}
	for key, value := range config {
		switch value.(type) {
		case string:
			config[key] = ""
		case []any:
			config[key] = []any{}
		case nil:
		default:
			return fmt.Errorf("IPAMConfig.%s has unexpected type %T", key, value)
		}
	}
	return nil
}

// networkTopologyItemFields are the top-level keys redactNetworkTopology
// indexes into. It sits here rather than at the /networks call site so a key
// added to the function below is added a line away from the list that has to
// name it.
var networkTopologyItemFields = []string{"IPAM", "Status", "Containers", "Peers", "Services", "Options"}

// networkOptionsKeptKeys are the driver options whose values describe behavior
// rather than the host's layout: switches, a gateway mode, the MTU, an overlay
// VXLAN list. Every other key is blanked. The bridge name, the host binding
// addresses, a macvlan or ipvlan parent interface and a third-party driver's
// own settings all name something on the host, and a driver this proxy has
// never seen can carry anything, so the list says what is safe to show and not
// what is secret.
var networkOptionsKeptKeys = map[string]struct{}{
	"com.docker.network.bridge.default_bridge":       {},
	"com.docker.network.bridge.enable_icc":           {},
	"com.docker.network.bridge.enable_ip_masquerade": {},
	"com.docker.network.bridge.gateway_mode_ipv4":    {},
	"com.docker.network.bridge.gateway_mode_ipv6":    {},
	"com.docker.network.bridge.inhibit_ipv4":         {},
	"com.docker.network.driver.mtu":                  {},
	"com.docker.network.driver.overlay.vxlanid_list": {},
	"encrypted":    {},
	"ipvlan_flag":  {},
	"ipvlan_mode":  {},
	"macvlan_mode": {},
}

// redactNetworkDriverOptions masks the value of every network driver option
// outside networkOptionsKeptKeys and keeps the keys. A missing or null Options
// is left alone; any other shape is rejected.
func redactNetworkDriverOptions(payload map[string]any) error {
	options, found, err := nestedMapValue(payload, "Options")
	if err != nil || !found {
		return err
	}
	for key := range options {
		if _, keep := networkOptionsKeptKeys[key]; !keep {
			options[key] = redactedValue
		}
	}
	return nil
}

func redactNetworkTopology(payload map[string]any) error {
	ipamValue, ok := payload["IPAM"]
	if ok && ipamValue != nil {
		ipam, ok := ipamValue.(map[string]any)
		if !ok {
			return fmt.Errorf("IPAM has unexpected type %T", ipamValue)
		}
		ipam["Config"] = []any{}
	}

	// Status carries per-subnet IPAM allocation statistics (in-use/available IP
	// counts) that Engine API 1.53 added to network inspect responses,
	// independent of the IPAM.Config redaction above. Left unredacted it leaks
	// the same subnet utilization/topology detail redact_network_topology
	// exists to hide.
	if statusValue, ok := payload["Status"]; ok && statusValue != nil {
		if _, ok := statusValue.(map[string]any); !ok {
			return fmt.Errorf("status field has unexpected type %T", statusValue)
		}
		payload["Status"] = map[string]any{}
	}

	if containersValue, ok := payload["Containers"]; ok && containersValue != nil {
		if _, ok := containersValue.(map[string]any); !ok {
			return fmt.Errorf("containers field has unexpected type %T", containersValue)
		}
		payload["Containers"] = map[string]any{}
	}

	// Services is only present on GET /networks/{id}?verbose=true. Each entry
	// carries the service VIP and every task's endpoint IP, both netip.Addr in
	// current Docker clients. The map keys are service names and stay.
	if servicesValue, ok := payload["Services"]; ok && servicesValue != nil {
		services, ok := servicesValue.(map[string]any)
		if !ok {
			return fmt.Errorf("services field has unexpected type %T", servicesValue)
		}
		for name, serviceValue := range services {
			service, ok := serviceValue.(map[string]any)
			if !ok {
				return fmt.Errorf("services entry %q has unexpected type %T", name, serviceValue)
			}
			redactTypedAddressFields(service, "VIP")
			if err := mapObjectArray(service, "Tasks", func(task map[string]any) error {
				redactTypedAddressFields(task, "EndpointIP")
				if value, present := task["Info"]; present && value != nil {
					info, ok := value.(map[string]any)
					if !ok {
						return fmt.Errorf("task info has unexpected type %T", value)
					}
					redactTypedAddressFields(info, "Host IP")
				}
				return nil
			}); err != nil {
				return fmt.Errorf("services entry %q: %w", name, err)
			}
		}
	}

	if err := redactNetworkDriverOptions(payload); err != nil {
		return err
	}

	if peersValue, ok := payload["Peers"]; ok && peersValue != nil {
		if _, ok := peersValue.([]any); !ok {
			return fmt.Errorf("peers field has unexpected type %T", peersValue)
		}
		payload["Peers"] = []any{}
	}

	return nil
}

func redactNumberField(payload map[string]any, key string) {
	value, ok := payload[key]
	if !ok || value == nil {
		return
	}
	switch value.(type) {
	case float64, json.Number, int, int32, int64:
		payload[key] = 0
	}
}

func redactArrayField(payload map[string]any, key string) {
	value, ok := payload[key]
	if !ok || value == nil {
		return
	}
	if _, ok := value.([]any); ok {
		payload[key] = []any{}
	}
}

// redactStringArrayField empties an array field, failing closed on any other
// non-null type. label names the field in the error.
func redactStringArrayField(payload map[string]any, label, key string) error {
	value, ok := payload[key]
	if !ok || value == nil {
		return nil
	}
	if _, ok := value.([]any); !ok {
		return fmt.Errorf("%s has unexpected type %T", label, value)
	}
	payload[key] = []any{}
	return nil
}

func redactNetworkAddressFields(payload map[string]any, stringKeys, numberKeys []string) {
	for _, key := range stringKeys {
		redactStringField(payload, key)
	}
	for _, key := range numberKeys {
		redactNumberField(payload, key)
	}
}

func rejectResponse(err error) error {
	if err == nil {
		return ErrResponseRejected
	}
	return fmt.Errorf("%w: %w", ErrResponseRejected, err)
}

// redactObjectArrayTypedAddresses blanks the named typed-address keys on every
// object of payload[field]. A missing or null field is fine; any other shape
// fails closed.
func redactObjectArrayTypedAddresses(payload map[string]any, field string, keys ...string) error {
	return mapObjectArray(payload, field, func(object map[string]any) error {
		redactTypedAddressFields(object, keys...)
		return nil
	})
}

func mapObjectArray(payload map[string]any, field string, fn func(map[string]any) error) error {
	value, ok := payload[field]
	if !ok || value == nil {
		return nil
	}
	items, ok := value.([]any)
	if !ok {
		return fmt.Errorf("%s has unexpected type %T", field, value)
	}
	for _, item := range items {
		object, ok := item.(map[string]any)
		if !ok {
			return fmt.Errorf("%s entry has unexpected type %T", field, item)
		}
		if err := fn(object); err != nil {
			return err
		}
	}
	return nil
}

// unspecifyBindAddress replaces a published-port bind address with the
// unspecified address of the same family. docker/cli only prints
// host:public->private when the port IP is valid, so "" would collapse every
// mapping to a bare container port. 0.0.0.0 and :: keep the mapping display
// and hide which host interface is bound. An empty string is left as the
// daemon sent it; anything unparseable fails closed.
func unspecifyBindAddress(object map[string]any, key string) error {
	value, ok := object[key]
	if !ok || value == nil {
		return nil
	}
	text, ok := value.(string)
	if !ok {
		return fmt.Errorf("%s has unexpected type %T", key, value)
	}
	if text == "" {
		return nil
	}
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return fmt.Errorf("%s is not an IP address", key)
	}
	if addr.Is4() {
		object[key] = "0.0.0.0"
	} else {
		object[key] = "::"
	}
	return nil
}

// redactPortSummaryIPs rewrites Ports[].IP, the host bind address on container
// list entries. PublicPort and PrivatePort stay: clients build links from them.
func redactPortSummaryIPs(payload map[string]any) error {
	return mapObjectArray(payload, "Ports", func(port map[string]any) error {
		return unspecifyBindAddress(port, "IP")
	})
}

// redactPortBindingMap rewrites HostIp in parent[field], a map of "port/proto"
// to a (possibly null) list of {HostIp, HostPort} bindings. It serves both
// NetworkSettings.Ports (what is bound) and HostConfig.PortBindings (what was
// asked for). where names the field for the fail-closed error.
func redactPortBindingMap(parent map[string]any, where, field string) error {
	portsValue, ok := parent[field]
	if !ok || portsValue == nil {
		return nil
	}
	ports, ok := portsValue.(map[string]any)
	if !ok {
		return fmt.Errorf("%s has unexpected type %T", where, portsValue)
	}
	for port := range ports {
		err := mapObjectArray(ports, port, func(binding map[string]any) error {
			return unspecifyBindAddress(binding, "HostIp")
		})
		if err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
	}
	return nil
}

// redactAddressPoolBases blanks Base (a netip.Prefix in current Docker
// clients) on each DefaultAddressPools entry.
func redactAddressPoolBases(payload map[string]any) error {
	return redactObjectArrayTypedAddresses(payload, "DefaultAddressPools", "Base")
}
