package cmd

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

var (
	validateConfig = config.Validate
	// validateConfigStructural is the filesystem-free validator used for a
	// candidate config that arrived over the admin API. See
	// config.ValidateStructural.
	validateConfigStructural = config.ValidateStructural
	compileFilterRule        = filter.CompileRule
)

type bodySensitiveWriteEndpoint struct {
	method          string
	path            string
	identifierShape catalogIdentifierShape
	exclusions      []catalogPathExclusion
}

type sensitiveExfilEndpoint struct {
	method          string
	path            string
	identifierShape catalogIdentifierShape
	exclusions      []catalogPathExclusion
}

type catalogPathExclusion struct {
	path            string
	identifierShape catalogIdentifierShape
}

var bodySensitiveWriteEndpoints = []bodySensitiveWriteEndpoint{
	{method: http.MethodPost, path: "/containers/sockguard-test/exec", identifierShape: catalogIdentifierPath},
	{method: http.MethodPost, path: "/exec/sockguard-test/start"},
	{method: http.MethodPost, path: "/containers/sockguard-test/update"},
	{method: http.MethodPut, path: "/containers/sockguard-test/archive"},
	{method: http.MethodPost, path: "/images/create"},
	{method: http.MethodPost, path: "/images/load"},
	{method: http.MethodPost, path: "/build"},
	{method: http.MethodPost, path: "/libpod/build"},
	{method: http.MethodPost, path: "/volumes/create"},
	// The Swarm cluster-volume (CSI) update. Spelled as a slash-bearing
	// identifier because moby registers the route as
	// `PUT /volumes/{name:.*}`, the same reason the container top and image
	// get entries carry that shape, so a rule constrained below one literal
	// segment is still recognized as reaching it. Inspected by
	// request_body.volume (filter.volumePolicy.inspectUpdate), the same
	// config block that governs POST /volumes/create.
	{method: http.MethodPut, path: "/volumes/sockguard-test", identifierShape: catalogIdentifierPath},
	{method: http.MethodPost, path: "/networks/create"},
	// Docker registers these as /networks/{id:.*}/connect and /disconnect, so
	// the identifier may hold slashes (a network named a/b), and a rule
	// constrained below one literal segment still reaches them.
	{method: http.MethodPost, path: "/networks/sockguard-test/connect", identifierShape: catalogIdentifierPath},
	{method: http.MethodPost, path: "/networks/sockguard-test/disconnect", identifierShape: catalogIdentifierPath},
	{method: http.MethodPost, path: "/secrets/create"},
	{method: http.MethodPost, path: "/configs/create"},
	{method: http.MethodPost, path: "/services/create"},
	{method: http.MethodPost, path: "/services/sockguard-test/update"},
	{method: http.MethodPost, path: "/swarm/init"},
	{method: http.MethodPost, path: "/swarm/join"},
	{method: http.MethodPost, path: "/swarm/update"},
	{method: http.MethodPost, path: "/swarm/unlock"},
	{method: http.MethodPost, path: "/nodes/sockguard-test/update"},
	{method: http.MethodPost, path: "/plugins/pull"},
	{method: http.MethodPost, path: "/plugins/sockguard-test/upgrade"},
	{method: http.MethodPost, path: "/plugins/sockguard-test/set", identifierShape: catalogIdentifierPath},
	{method: http.MethodPost, path: "/plugins/create"},
	// Docker's experimental checkpoint routes (daemon started with
	// --experimental). Neither has a request-body inspector. Create takes a
	// caller-chosen CheckpointDir naming a host path, and delete is
	// DELETE /containers/{name}/checkpoints/{checkpoint}?dir=<host path>,
	// where the daemon joins dir and checkpoint and RemoveAlls the result, so
	// ?dir=/ with checkpoint "etc" removes /etc on the daemon host. No existing
	// checkpoint or working CRIU install is needed. Create's container name is
	// registered as {name:.*}, so it is a slash-bearing identifier; delete
	// registers a single-segment name. Admitting either takes
	// insecure_allow_body_blind_writes.
	{method: http.MethodPost, path: "/containers/sockguard-test/checkpoints", identifierShape: catalogIdentifierPath},
	{method: http.MethodDelete, path: "/containers/sockguard-test/checkpoints/sockguard-test"},
	// libpod native surface (#148 PR2). POST /libpod/containers/create always
	// runs through an inspector with fail-closed defaults exactly like its
	// Docker-compat counterpart /containers/create (deliberately NOT listed
	// here — see bodyInspectionConfiguredForEndpoint's cases below), but is
	// included in this catalog per the design doc's "Agreed core" item 4 so
	// an operator auditing acknowledged sensitive endpoints sees it listed
	// alongside the rest of the libpod write surface as it grows.
	{method: http.MethodPost, path: "/libpod/containers/create"},
	// libpod-native writes (#148). Pod-create, exec, and volume/network/
	// secret create have real inspectors (see bodyInspectionConfiguredForEndpoint)
	// wired through request_body.libpod_pod_create / the shared
	// request_body.exec / request_body.libpod_volume|network|secret.
	{method: http.MethodPost, path: "/libpod/pods/create"},
	{method: http.MethodPost, path: "/libpod/containers/sockguard-test/exec"},
	{method: http.MethodPost, path: "/libpod/exec/sockguard-test/start"},
	// GET /libpod/containers/{name}/healthcheck is a read by method only:
	// Podman runs the container's configured healthcheck command inside the
	// container and returns the result. It is an exec primitive with no
	// request body, so it has no case in bodyInspectionConfiguredForEndpoint
	// and admitting it takes insecure_allow_body_blind_writes, like the other
	// uninspectable execution routes. Podman registers {name:.*}, so the
	// identifier may hold slashes.
	{method: http.MethodGet, path: "/libpod/containers/sockguard-test/healthcheck", identifierShape: catalogIdentifierPath},
	{method: http.MethodPost, path: "/libpod/volumes/create"},
	{method: http.MethodPost, path: "/libpod/networks/create"},
	// Podman's native network connect/disconnect. Connect runs its own
	// libpod handler and body shape; disconnect is registered straight onto
	// the Docker-compat handler. Both go through request_body.libpod_network
	// (filter.networkPolicy.inspectLibpod), the same config block that
	// governs libpod network create.
	{method: http.MethodPost, path: "/libpod/networks/sockguard-test/connect"},
	{method: http.MethodPost, path: "/libpod/networks/sockguard-test/disconnect"},
	// Podman's netavark-only network update, which rewrites an existing
	// network's DNS resolvers. No Docker analog exists at any Engine API
	// version. Gated by request_body.libpod_network.allow_dns_servers
	// (filter.networkPolicy.inspectLibpodUpdate).
	{method: http.MethodPost, path: "/libpod/networks/sockguard-test/update"},
	{method: http.MethodPost, path: "/libpod/secrets/create"},
	// Podman's native image pull, the libpod counterpart of
	// POST /images/create. It runs through the SAME request_body.image_pull
	// registry allowlist (filter.imagePullPolicy.inspectLibpod), so it is
	// recognized as inspected below rather than requiring the blind-write
	// acknowledgment — it is listed here so an operator auditing the
	// body-sensitive write surface sees it alongside the rest of it.
	{method: http.MethodPost, path: "/libpod/images/pull"},
	// Podman's native image load and import. Both run through the SAME
	// config an operator already sets for the Docker-compat spellings —
	// request_body.image_load for the archive, request_body.image_pull's
	// allow_imports for the import — so both are recognized as inspected
	// below rather than requiring the blind-write acknowledgment.
	{method: http.MethodPost, path: "/libpod/images/load"},
	{method: http.MethodPost, path: "/libpod/images/import"},
	// The two libpod "local API" routes have no Docker analog and, unlike
	// every other entry in this catalog, take their input from a path on the
	// DAEMON HOST rather than from the request: /libpod/local/build's
	// required `localcontextdir` and /libpod/local/images/load's required
	// `path` are absolute server-side paths that Podman v5.8.1 validates
	// only as absolute-and-exists (internal/localapi's
	// ValidatePathForLocalAPI — no sandbox root). Nothing crosses the socket
	// for sockguard to read, so they deliberately have no case in
	// bodyInspectionConfiguredForEndpoint and always require
	// insecure_allow_body_blind_writes, which is also exactly what the
	// runtime inspectors demand (filter.buildPolicy.inspectPodmanBuildControls
	// and filter.imageLoadPolicy.inspect).
	{method: http.MethodPost, path: "/libpod/local/build"},
	{method: http.MethodPost, path: "/libpod/local/images/load"},
	// Image SCP creates a local image from an archive fetched over SSH from
	// a host the CALLER names, so it is an uninspectable image-ingest path
	// that bypasses request_body.image_pull's registry allowlist entirely
	// (Podman v5.8.1 pkg/domain/utils/scp.go: an unknown connection name
	// falls back to a literal "ssh://"+name rather than being rejected). It
	// is also an egress channel, so it appears in sensitiveExfilEndpoints
	// too — admitting it takes both acknowledgments, one per direction.
	//
	// The identifier is spelled as a route path, not a decoded one, because
	// the trailing empty segment is what separates this catch-all from the
	// push/tag/untag routes registered ahead of it: Podman routes
	// POST /libpod/images/scp/{name}/push/ here while the exclusions below
	// hold for the bare .../push. The same shape covers the empty name, since
	// POST /libpod/images/scp/ routes here too. See
	// catalogIdentifierRoutePath.
	{
		method:          http.MethodPost,
		path:            "/libpod/images/scp/sockguard-test",
		identifierShape: catalogIdentifierRoutePath,
		exclusions: []catalogPathExclusion{
			{path: "/libpod/images/scp/push"},
			{path: "/libpod/images/scp/tag"},
			{path: "/libpod/images/scp/untag"},
			{path: "/libpod/images/scp/sockguard-test/push", identifierShape: catalogIdentifierPath},
			{path: "/libpod/images/scp/sockguard-test/tag", identifierShape: catalogIdentifierPath},
			{path: "/libpod/images/scp/sockguard-test/untag", identifierShape: catalogIdentifierPath},
		},
	},
	// Podman's native copy-into-container and container-update writes. Both
	// were absent from this catalog and from compileRuntimePolicy's
	// inspection table while their Docker-compat twins above were in both,
	// so an allow rule opened them with no inspection and no startup
	// warning. Both are inspected now (see
	// bodyInspectionConfiguredForEndpoint), archive by the very same
	// containerArchivePolicy — Podman routes PUT /containers/{name}/archive
	// and PUT /libpod/containers/{name}/archive to one compat.Archive
	// handler — and update by containerUpdatePolicy.inspectLibpod, which
	// reads libpod's own body and query shape against the same
	// request_body.container_update gates.
	{method: http.MethodPut, path: "/libpod/containers/sockguard-test/archive"},
	{method: http.MethodPost, path: "/libpod/containers/sockguard-test/update"},
	// POST /libpod/containers/{name}/restore has NO request-body inspector,
	// so it deliberately gets no case in bodyInspectionConfiguredForEndpoint
	// and always requires insecure_allow_body_blind_writes. With ?import=1
	// Podman reads the entire request body as a CRIU checkpoint archive
	// (libpod.Restore -> compat.SaveFromBody in Podman v5.8.1's
	// pkg/api/handlers/libpod/containers.go) and CREATES A CONTAINER from
	// it, bypassing every containers/create gate on both surfaces — the
	// container's spec lives inside a gzipped tar as spec.dump, not in any
	// JSON sockguard can read. Treat it with the caution play/kube gets: the
	// ?pod parameter means one restore can also join a pod. (Podman's own
	// swagger doc for this route lists no publishPorts parameter — that
	// belongs to play/kube, not restore.)
	{method: http.MethodPost, path: "/libpod/containers/sockguard-test/restore"},
	// play/kube, its "kube/play" alias (Podman registers both spellings on
	// the identical libpod.PlayKube/KubePlay handlers), kube/apply, and
	// manifest-list writes have NO request-body inspector at all (#148
	// design doc decision C2: full YAML/PodSpec modeling is deferred past
	// v1.6) — a single POST /libpod/play/kube can provision an arbitrary
	// number of privileged containers from a Kubernetes-shaped manifest sockguard
	// never parses. These deliberately have no case in
	// bodyInspectionConfiguredForEndpoint below (falling through to its
	// `default: return false`), so any allow rule admitting them requires
	// insecure_allow_body_blind_writes — see that flag's docs for the
	// N-privileged-containers blast-radius warning specific to play/kube.
	{method: http.MethodPost, path: "/libpod/play/kube"},
	{method: http.MethodPost, path: "/libpod/kube/play"},
	{method: http.MethodPost, path: "/libpod/kube/apply"},
	// Kube down (DELETE on the play/kube spelling and its kube/play alias)
	// takes the same unparsed Kubernetes YAML in its body and tears down every
	// pod it names, plus the secrets it lists and, with force, its named
	// volumes. The remove gates (allow_force, allow_remove_volumes) cover the
	// containers and anonymous volumes, but nothing reads the YAML, so a rule
	// admitting it needs the same acknowledgment as kube play.
	{method: http.MethodDelete, path: "/libpod/play/kube"},
	{method: http.MethodDelete, path: "/libpod/kube/play"},
	// Quadlet install writes a unit file the caller supplies; the file can
	// carry Secret= and other references nothing parses. Owner isolation
	// already refuses the route, so this is the path with no ownership
	// configured. It has no case in bodyInspectionConfiguredForEndpoint.
	{method: http.MethodPost, path: "/libpod/quadlets"},
	// Podman's auto-update runs the `podman auto-update` machinery over every
	// running systemd-managed container carrying an auto-update label: it
	// pulls the image reference stored on each, restarts the whole unit when
	// the image changed, and returns the per-unit report. The route takes no
	// image or registry from the caller, only authfile, dryRun, rollback and
	// container filters, so there is no body for an inspector to read and a
	// whole-host effect to acknowledge. It also appears in
	// sensitiveExfilEndpoints for the unredacted workload report it returns.
	// Owner isolation refuses it outright (filter.LibpodUnscopeableWrites).
	{method: http.MethodPost, path: "/libpod/autoupdate"},
	{method: http.MethodPost, path: "/libpod/manifests/create"},
	{
		method:          http.MethodPost,
		path:            "/libpod/manifests/sockguard-test",
		identifierShape: catalogIdentifierPath,
		// Podman registers the v4 registry-push route before the generic
		// manifest-create route. Subtract that route language so a push does
		// not falsely demand the body-blind acknowledgment in addition to its
		// read-exfiltration acknowledgment.
		exclusions: []catalogPathExclusion{{
			path:            "/libpod/manifests/sockguard-test/registry/sockguard-test",
			identifierShape: catalogIdentifierPath,
		}},
	},
	{method: http.MethodPut, path: "/libpod/manifests/sockguard-test", identifierShape: catalogIdentifierPath},
}

type buildkitTunnelEndpoint struct {
	method string
	path   string
}

// buildkitTunnelEndpoints probes the opaque, unversioned BuildKit
// session/gRPC transport: POST /session (frontend/session bridge) and
// POST /grpc (the moby.buildkit.v1.Control gRPC service tunneled over an
// HTTP/1.1 hijack), still used by current Buildx (0.39.1) despite Engine API
// 1.53 deprecating both. Neither carries a request body sockguard can bound
// or inspect once opened, so admitting either requires the dedicated
// insecure_accept_opaque_buildkit_tunnels acknowledgment rather than the
// bounded-exec insecure_allow_body_blind_writes escape hatch. A literal
// "/moby.buildkit.v1.Control/*"-shaped rule is probed too: sockguard's
// net/http server has no h2c support today (see the h2c-preface guard
// integration test), so a native-gRPC path can't reach an operator-authored
// rule yet, but a rule that would admit one is still a live gap for the day
// it does.
var buildkitTunnelEndpoints = []buildkitTunnelEndpoint{
	{method: http.MethodPost, path: "/session"},
	{method: http.MethodPost, path: "/grpc"},
	{method: http.MethodPost, path: "/moby.buildkit.v1.Control/Solve"},
}

// Docker registers every per-container route as /containers/{name:.*}/<action>
// (moby api/server/router/container), so a legacy link alias such as "a/b" is
// addressable. Each Docker-compat container entry below therefore carries
// catalogIdentifierPath; Podman's libpod routes use a single-segment {name}
// and keep the default shape.
var sensitiveExfilEndpoints = []sensitiveExfilEndpoint{
	{method: http.MethodGet, path: "/containers/sockguard-test/archive", identifierShape: catalogIdentifierPath},
	{method: http.MethodGet, path: "/containers/sockguard-test/export", identifierShape: catalogIdentifierPath},
	// Validation only sees method+path, not query strings, so treat the
	// path-level logs surface conservatively rather than trying to special-case
	// follow=1 or other streaming toggles here.
	{method: http.MethodGet, path: "/containers/sockguard-test/logs", identifierShape: catalogIdentifierPath},
	// Container top accepts caller-selected ps_args and returns process command
	// lines without response redaction. A version-prefixed request normalizes to
	// this same Docker-compatible path before rule matching. Docker registers
	// the route as /containers/{name:.*}/top, so the identifier is a
	// slash-bearing path and a rule constrained below one literal segment is
	// still reachable. Podman's two libpod top routes below use {name}, which
	// is a single segment, so they keep the default shape.
	{method: http.MethodGet, path: "/containers/sockguard-test/top", identifierShape: catalogIdentifierPath},
	{method: http.MethodGet, path: "/containers/sockguard-test/attach/ws", identifierShape: catalogIdentifierPath},
	// GET /containers/{name}/checkpoints?dir=<host path> lists the entries of
	// a caller-selected directory on the daemon host (experimental only), so it
	// is a host-directory enumeration primitive.
	{method: http.MethodGet, path: "/containers/sockguard-test/checkpoints", identifierShape: catalogIdentifierPath},
	{method: http.MethodGet, path: "/services/sockguard-test/logs"},
	{method: http.MethodGet, path: "/tasks/sockguard-test/logs"},
	{method: http.MethodPost, path: "/containers/sockguard-test/attach", identifierShape: catalogIdentifierPath},
	{method: http.MethodGet, path: "/images/get"},
	{method: http.MethodGet, path: "/images/sockguard-test/get", identifierShape: catalogIdentifierPath},
	// Registry pushes are writes at the Docker API layer, but they read local
	// artifact content and transmit it to a caller-selected registry. Treat
	// them as exfiltration surfaces alongside archive/export downloads.
	{method: http.MethodPost, path: "/images/sockguard-test/push", identifierShape: catalogIdentifierPath},
	{method: http.MethodPost, path: "/plugins/sockguard-test/push", identifierShape: catalogIdentifierPath},
	// libpod read/export surface (#148). Confirmed against Podman v5.8.1's
	// own route table (pkg/api/server/register_archive.go,
	// register_containers.go, register_images.go) rather than assumed from
	// naming symmetry with the compat entries above — libpod has no
	// /attach/ws variant (Docker-only dual attach mechanism) and no
	// plugin API at all (plugins are a Moby-only concept), so neither has a
	// libpod counterpart here. GET /libpod/generate/kube is also included:
	// despite the "generate" name suggesting a write, Podman registers it as
	// a GET (libpod.GenerateKube) that dumps existing pod/container
	// definitions to YAML — a read/export surface that can leak env vars and
	// other resource data — so it belongs here, not in
	// bodySensitiveWriteEndpoints above where the #148 design doc's initial
	// pass listed it.
	{method: http.MethodGet, path: "/libpod/containers/sockguard-test/archive"},
	{method: http.MethodGet, path: "/libpod/containers/sockguard-test/export"},
	{method: http.MethodGet, path: "/libpod/containers/sockguard-test/logs"},
	{method: http.MethodGet, path: "/libpod/containers/sockguard-test/top"},
	{method: http.MethodGet, path: "/libpod/pods/sockguard-test/top"},
	{method: http.MethodPost, path: "/libpod/containers/sockguard-test/attach"},
	{method: http.MethodGet, path: "/libpod/containers/showmounted"},
	{method: http.MethodGet, path: "/libpod/images/export"},
	{method: http.MethodGet, path: "/libpod/images/sockguard-test/get", identifierShape: catalogIdentifierPath},
	{method: http.MethodPost, path: "/libpod/images/sockguard-test/push", identifierShape: catalogIdentifierPath},
	// Image SCP transfers a local image to another HOST over SSH, with the
	// destination named by the caller in the `destination` query parameter
	// (Podman v5.8.1 pkg/api/server/register_images.go routes
	// POST /libpod/images/scp/{name:.*} to libpod.ImageScp, which parses
	// source from the path and destination from the query and hands both to
	// domainUtils.ExecuteTransfer). It is the push entries' problem without
	// their one mitigation: there is no registry to allowlist, and an
	// unrecognized connection name is turned into "ssh://"+name instead of
	// being refused, so the destination is an arbitrary SSH endpoint.
	//
	// Spelled as a route path for the same reason as its body-write twin: the
	// trailing empty segment carries POST /libpod/images/scp/{name}/push/ into
	// this catch-all, and an absent name carries POST /libpod/images/scp/ into
	// it. See catalogIdentifierRoutePath.
	{
		method:          http.MethodPost,
		path:            "/libpod/images/scp/sockguard-test",
		identifierShape: catalogIdentifierRoutePath,
		exclusions: []catalogPathExclusion{
			{path: "/libpod/images/scp/push"},
			{path: "/libpod/images/scp/tag"},
			{path: "/libpod/images/scp/untag"},
			{path: "/libpod/images/scp/sockguard-test/push", identifierShape: catalogIdentifierPath},
			{path: "/libpod/images/scp/sockguard-test/tag", identifierShape: catalogIdentifierPath},
			{path: "/libpod/images/scp/sockguard-test/untag", identifierShape: catalogIdentifierPath},
		},
	},
	// Moby installs its debug router on every API listener, with or without
	// --debug. /debug/vars is expvar (the daemon's full command line, memory
	// statistics and runtime counters), and /debug/pprof/* serves the pprof
	// index, cmdline, CPU/heap/goroutine profiles and traces. The profile name
	// is one arbitrary segment (/debug/pprof/{name}), so it takes the default
	// shape. A trailing slash is normalized away before matching, which is why
	// the index is spelled without one.
	{method: http.MethodGet, path: "/debug/vars"},
	{method: http.MethodGet, path: "/debug/pprof"},
	{method: http.MethodGet, path: "/debug/pprof/sockguard-test"},
	// POST /libpod/autoupdate returns a report naming every systemd unit,
	// container, image and policy the auto-update pass touched, across the
	// whole host and without response redaction. The same route is in
	// bodySensitiveWriteEndpoints for its unit restarts.
	{method: http.MethodPost, path: "/libpod/autoupdate"},
	{method: http.MethodGet, path: "/libpod/generate/kube"},
	// GET /libpod/kube/generate is Podman's alias of the route above, served
	// by the same handler, so it carries the same exfiltration risk.
	{method: http.MethodGet, path: "/libpod/kube/generate"},
	{method: http.MethodGet, path: "/libpod/volumes/sockguard-test/export"},
	{method: http.MethodGet, path: filter.LibpodArtifactExtractPath, identifierShape: catalogIdentifierPath},
	// GET /libpod/quadlets/{name}/file returns the installed unit file as
	// stored, which can carry Secret=, Environment= and other references the
	// installer wrote. Podman's {name} is one segment, so it keeps the
	// default shape. The sibling /exists and /json reads return no file
	// content and stay out of the catalog. This is a literal, not
	// filter.LibpodQuadletFilePath: that constant is a realistic sample whose
	// "sockguard-test.container" segment would pin the template to one unit
	// type, and the placeholder must be a whole segment.
	{method: http.MethodGet, path: "/libpod/quadlets/sockguard-test/file"},
	{method: http.MethodGet, path: filter.LibpodGenerateSystemdPath, identifierShape: catalogIdentifierPath},
	// Two libpod-only POSTs whose risk is entirely in the RESPONSE, which is
	// why neither gets a request-body inspector: verified against Podman
	// v5.8.1's pkg/api/handlers/libpod/containers.go, Checkpoint reads only
	// the query and MountContainer reads nothing at all, so there is no
	// request content for an inspector to evaluate and one would degenerate
	// into an unconditional verdict.
	//
	// POST /libpod/containers/*/checkpoint with ?export=1 streams a
	// tar.gz of the container's CRIU checkpoint back to the caller — the
	// process memory dump plus root-filesystem changes, so every secret the
	// container had in memory. That is the same exfiltration shape as
	// /libpod/containers/*/export above, with more in it.
	//
	// POST /libpod/containers/*/mount returns the container root
	// filesystem's path on the DAEMON host and mounts it there. The response
	// discloses the storage driver's layout and the container-id-to-path
	// mapping; it does not return file contents, so it sits here on the
	// strength of the disclosure rather than being described as a read of
	// the container's files.
	{method: http.MethodPost, path: "/libpod/containers/sockguard-test/checkpoint"},
	{method: http.MethodPost, path: "/libpod/containers/sockguard-test/mount"},
	// Manifest-list push routes read local manifest content and transmit it
	// to a caller-selected registry — a write at the Docker API layer but an
	// exfiltration surface just like the image/plugin push entries above.
	// POST .../registry/{destination} is the current (Podman v4.0.0+) route;
	// POST .../push is kept for backward compat (deprecated since v4.0.0 but
	// still routable). Both are registered in Podman v5.8.1's
	// pkg/api/server/register_manifest.go.
	{method: http.MethodPost, path: "/libpod/manifests/sockguard-test/registry/sockguard-test", identifierShape: catalogIdentifierPath},
	{method: http.MethodPost, path: "/libpod/manifests/sockguard-test/push"},
	// POST /libpod/artifacts/{name}/push sends a local OCI artifact's content
	// to a caller-selected registry, the same egress as the image and manifest
	// pushes above. Podman registers {name:.*}, so the identifier may hold
	// slashes (an artifact named by a registry reference).
	{method: http.MethodPost, path: "/libpod/artifacts/sockguard-test/push", identifierShape: catalogIdentifierPath},
}

// validateAndCompileRules validates and compiles an operator-supplied config.
// It uses the full validator, which loads the TLS material the config names.
func validateAndCompileRules(cfg *config.Config) ([]*filter.CompiledRule, error) {
	return validateAndCompileRulesWith(cfg, validateConfig)
}

// validateAndCompileRulesStructural is validateAndCompileRules for a candidate
// config supplied by a remote caller. Every check that does not touch the
// filesystem still runs; the TLS material named by listen.tls is never opened,
// so the admin API's POST /validate cannot be used to probe host paths. See
// config.ValidateStructural.
func validateAndCompileRulesStructural(cfg *config.Config) ([]*filter.CompiledRule, error) {
	return validateAndCompileRulesWith(cfg, validateConfigStructural)
}

func validateAndCompileRulesWith(cfg *config.Config, validate func(*config.Config) error) ([]*filter.CompiledRule, error) {
	if err := validate(cfg); err != nil {
		return nil, err
	}

	compiled, err := compileConfiguredRules(cfg.Rules)
	if err != nil {
		return nil, err
	}

	if err := validateBodyBlindWriteRules(cfg, compiled); err != nil {
		return nil, err
	}
	if err := validateReadExfiltrationRules(cfg, compiled); err != nil {
		return nil, err
	}
	if err := validateBuildkitTunnelRules(cfg, compiled); err != nil {
		return nil, err
	}
	if _, err := compileClientProfiles(cfg); err != nil {
		return nil, err
	}

	return compiled, nil
}

func compileConfiguredRules(rules []config.RuleConfig) ([]*filter.CompiledRule, error) {
	compiled := make([]*filter.CompiledRule, 0, len(rules))
	for i, rule := range rules {
		spec := filter.Rule{
			Methods: splitMethods(rule.Match.Method),
			Pattern: rule.Match.Path,
			Action:  ruleFilterAction(rule.Action),
			Hold:    rule.Action == config.RuleActionHold,
			Reason:  rule.Reason,
			Index:   i,
			Query:   rule.Match.Query,
			Body:    rule.Match.Body,
		}

		compiledRule, err := compileFilterRule(spec)
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", i+1, err)
		}
		compiled = append(compiled, compiledRule)
	}
	return compiled, nil
}

// ruleFilterAction maps a configured action to the filter's binary Action. A
// hold rule compiles to a deny carrying CompiledRule.Hold, so anything that
// does not know about holds reads it as a deny.
func ruleFilterAction(action string) filter.Action {
	if action == config.RuleActionHold {
		return filter.ActionDeny
	}
	return filter.Action(action)
}

// holdProjectedRules reads every hold rule as an allow rule, in both the
// configured and the compiled list. The static exposure checks use it, so
// anything an operator can approve must already be something they were
// allowed to configure as allow.
func holdProjectedRules(configured []config.RuleConfig, compiled []*filter.CompiledRule) ([]config.RuleConfig, []*filter.CompiledRule) {
	projected := make([]config.RuleConfig, len(configured))
	for i, rule := range configured {
		if rule.Action == config.RuleActionHold {
			rule.Action = string(filter.ActionAllow)
		}
		projected[i] = rule
	}
	return projected, filter.ProjectHoldToAllow(compiled)
}

func splitMethods(methods string) []string {
	parts := strings.Split(methods, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		result = append(result, trimmed)
	}
	return result
}

func validateBodyBlindWriteRules(cfg *config.Config, compiled []*filter.CompiledRule) error {
	return validateBodyBlindWriteRulesForPolicy("", cfg.InsecureAllowBodyBlindWrites, cfg.RequestBody, cfg.Rules, compiled)
}

func validateReadExfiltrationRules(cfg *config.Config, compiled []*filter.CompiledRule) error {
	return validateReadExfiltrationRulesForPolicy("", cfg.InsecureAllowReadExfiltration, cfg.Rules, compiled)
}

func validateBuildkitTunnelRules(cfg *config.Config, compiled []*filter.CompiledRule) error {
	//nolint:staticcheck // SA1019: deprecated flag still needs validating for as long as it stays functional
	return validateBuildkitTunnelRulesForPolicy("", cfg.InsecureAcceptOpaqueBuildkitTunnels, cfg.RequestBody.Buildkit.ToPolicy(cfg.RequestBody.Build).Configured(), compatBuildkitTunnelOrigin(cfg), compiled)
}

// compatBuildkitTunnelOrigin returns the clause that replaces the generic
// cure in a top-level tunnel refusal when the rules being refused were
// synthesized from Tecnativa env vars rather than written by the operator.
//
// Without it the message tells an operator who has migrated to
// request_body.buildkit to "configure request_body.buildkit", because it
// cannot see that the rule under it came from GRPC=1 or SESSION=1 and that
// their policy sits on a client profile. It also has to stop offering the
// acknowledgment, which is a dead end here: ApplyCompat only leaves the flag
// unset when a mediation policy exists somewhere, and that policy is exactly
// what validateBuildkitAckMutualExclusion rejects the flag against, so
// setting it trades this error for that one.
//
// Returns "" for hand-written rules, which keep the original message.
func compatBuildkitTunnelOrigin(cfg *config.Config) string {
	if !cfg.HasCompatGeneratedRules() {
		return ""
	}

	const cure = "configure request_body.buildkit at the top level so those rules are mediated too, or unset GRPC and SESSION"

	if profileConfiguresBuildkitMediation(cfg) {
		return "these rules came from the GRPC/SESSION Tecnativa compat env vars rather than the config file, and compat did not set " +
			"insecure_accept_opaque_buildkit_tunnels because a client profile configures request_body.buildkit and the two are " +
			"mutually exclusive — a profile policy cannot mediate top-level rules, which apply to every client that matches no " +
			"profile, so " + cure
	}

	return "these rules came from the GRPC/SESSION Tecnativa compat env vars rather than the config file, so " + cure
}

// profileConfiguresBuildkitMediation reports whether any client profile
// carries a request_body.buildkit policy. Deliberately NOT reused as an
// admission input: a profile's policy mediates that profile's own rules only,
// so letting it admit the top-level tunnel rules would open an uninspected
// tunnel for every client the profile does not match.
func profileConfiguresBuildkitMediation(cfg *config.Config) bool {
	for _, profile := range cfg.Clients.Profiles {
		if profile.RequestBody.Buildkit.ToPolicy(profile.RequestBody.Build).Configured() {
			return true
		}
	}
	return false
}

func validateBodyBlindWriteRulesForPolicy(scope string, insecure bool, requestBody config.RequestBodyConfig, configured []config.RuleConfig, compiled []*filter.CompiledRule) error {
	if insecure {
		return nil
	}

	exposed := allowedBodySensitiveWriteEndpoints(requestBody, configured, compiled)
	if len(exposed) == 0 {
		return nil
	}

	if scope == "" {
		return fmt.Errorf(
			"rules allow body-sensitive write endpoints without request body inspection; set insecure_allow_body_blind_writes=true to acknowledge this risk: %s",
			strings.Join(exposed, ", "),
		)
	}

	return fmt.Errorf(
		"client profile %q allows body-sensitive write endpoints without request body inspection; set the top-level insecure_allow_body_blind_writes=true to acknowledge this risk (it is a global setting, not per-profile): %s",
		scope,
		strings.Join(exposed, ", "),
	)
}

func validateReadExfiltrationRulesForPolicy(scope string, insecure bool, configured []config.RuleConfig, compiled []*filter.CompiledRule) error {
	if insecure {
		return nil
	}

	exposed := allowedSensitiveExfilEndpoints(configured, compiled)
	if len(exposed) == 0 {
		return nil
	}

	if scope == "" {
		return fmt.Errorf(
			"rules allow raw archive/export, process-list, log/attach streaming, checkpoint export, container rootfs mount, daemon debug/profiling, or registry push endpoints "+
				"(these can exfiltrate container files, container memory, images, plugins, process arguments, environment variables, secrets, and daemon-host filesystem paths); "+
				"either tighten the allow rules to omit these paths or set "+
				"insecure_allow_read_exfiltration: true to acknowledge the risk. "+
				"Exposed endpoints: %s",
			strings.Join(exposed, ", "),
		)
	}

	return fmt.Errorf(
		"client profile %q allows raw archive/export, process-list, log/attach streaming, checkpoint export, container rootfs mount, daemon debug/profiling, or registry push endpoints "+
			"(these can exfiltrate container files, container memory, images, plugins, process arguments, environment variables, secrets, and daemon-host filesystem paths); "+
			"either tighten the profile's allow rules to omit these paths or set the "+
			"top-level insecure_allow_read_exfiltration: true to acknowledge the risk "+
			"(it is a global setting, not per-profile). "+
			"Exposed endpoints: %s",
		scope,
		strings.Join(exposed, ", "),
	)
}

// validateBuildkitTunnelRulesForPolicy admits a rule allowing the opaque
// BuildKit tunnel endpoints when EITHER the wholesale
// insecure_accept_opaque_buildkit_tunnels acknowledgment is set OR
// buildkitConfigured is true — i.e. request_body.buildkit
// (config.BuildkitRequestBodyConfig, translated via
// buildkitproxy.Policy.Configured) is configured for this scope. The two
// are mutually exclusive by construction (see
// validateBuildkitAckMutualExclusion in the config package), so in practice
// exactly one of these two conditions can ever be true for a given scope —
// this function does not need to (and does not) re-check that invariant.
//
// IMPORTANT — this function governs STARTUP admission only, i.e. whether
// sockguard refuses to boot at all. What actually happens to a /session or
// /grpc request at request time depends on which of the two conditions above
// admitted the rule, enforced by the filter inspector + mediator pair
// (filter.buildkitPolicy.inspect in buildkit.go, and cmd/serve.go's
// withBuildkitMediator): when request_body.buildkit IS configured for the
// resolved policy, withBuildkitMediator hands POST /session and POST /grpc to
// internal/buildkitproxy.Mediator, which terminates the h2c tunnel and
// enforces buildkitproxy.Classify + Policy.Allowed per gRPC method — the
// literal /moby.buildkit.v1.Control/<Method> probe path stays hard-denied by
// the filter inspector regardless of PolicyConfig.Buildkit.TunnelConfigured
// (see buildkit.go's inspect doc comment for why: it carries no upgrade for
// any mediator to terminate). When request_body.buildkit is NOT configured —
// the insecure_accept_opaque_buildkit_tunnels path — withBuildkitMediator is
// a no-op and the request falls through to the plain ReverseProxy exactly as
// it did pre-#185; that flag's meaning and denial message below are
// unchanged.
func validateBuildkitTunnelRulesForPolicy(scope string, insecure, buildkitConfigured bool, compatOrigin string, compiled []*filter.CompiledRule) error {
	if insecure || buildkitConfigured {
		return nil
	}

	exposed := allowedBuildkitTunnelEndpoints(compiled)
	if len(exposed) == 0 {
		return nil
	}

	if scope == "" {
		if compatOrigin != "" {
			return fmt.Errorf(
				"rules allow the opaque BuildKit session/gRPC tunnel (POST /session, POST /grpc, or a moby.buildkit.v1.Control method path) — "+
					"these streams carry secrets, SSH agent forwarding, and file sync that sockguard cannot inspect or bound once opened; %s: %s",
				compatOrigin,
				strings.Join(exposed, ", "),
			)
		}
		return fmt.Errorf(
			"rules allow the opaque BuildKit session/gRPC tunnel (POST /session, POST /grpc, or a moby.buildkit.v1.Control method path) — "+
				"these streams carry secrets, SSH agent forwarding, and file sync that sockguard cannot inspect or bound once opened; "+
				"set insecure_accept_opaque_buildkit_tunnels=true to acknowledge this risk, or configure request_body.buildkit (issue #185) "+
				"to admit them under sockguard's BuildKit gRPC mediation policy instead: %s",
			strings.Join(exposed, ", "),
		)
	}

	return fmt.Errorf(
		"client profile %q allows the opaque BuildKit session/gRPC tunnel (POST /session, POST /grpc, or a moby.buildkit.v1.Control method path); "+
			"set the top-level insecure_accept_opaque_buildkit_tunnels=true to acknowledge this risk (it is a global setting, not per-profile), "+
			"or configure this profile's request_body.buildkit (issue #185) to admit them under sockguard's BuildKit gRPC mediation policy instead: %s",
		scope,
		strings.Join(exposed, ", "),
	)
}

func allowedBuildkitTunnelEndpoints(compiled []*filter.CompiledRule) []string {
	compiled = filter.ProjectHoldToAllow(compiled)
	allowed := make([]string, 0, len(buildkitTunnelEndpoints))
	for _, endpoint := range buildkitTunnelEndpoints {
		req := &http.Request{Method: endpoint.method, URL: &url.URL{Path: endpoint.path}}
		action, _, _ := filter.EvaluateStatic(compiled, req)
		if action != filter.ActionAllow {
			continue
		}
		allowed = append(allowed, endpoint.method+" "+endpoint.path)
	}
	return allowed
}

func allowedBodySensitiveWriteEndpoints(requestBody config.RequestBodyConfig, configured []config.RuleConfig, compiled []*filter.CompiledRule) []string {
	configured, compiled = holdProjectedRules(configured, compiled)
	allowed := make([]string, 0, len(bodySensitiveWriteEndpoints))
	for _, endpoint := range bodySensitiveWriteEndpoints {
		if bodyInspectionConfiguredForEndpoint(requestBody, endpoint) {
			continue
		}
		for _, path := range allowedCatalogPaths(endpoint.method, endpoint.path, endpoint.identifierShape, endpoint.exclusions, configured, compiled) {
			allowed = append(allowed, endpoint.method+" "+path)
		}
	}
	return allowed
}

func allowedCatalogPaths(method, catalogPath string, identifierShape catalogIdentifierShape, exclusions []catalogPathExclusion, sourceRules []config.RuleConfig, compiledRules []*filter.CompiledRule) []string {
	// Preserve the stable catalog spelling when its representative route is
	// itself exposed. Exact reachability is only needed when ordered rules
	// shadow that representative but may leave another identifier reachable.
	if policyAllowsPath(method, catalogPath, compiledRules) {
		return []string{catalogPath}
	}

	witness, result := firstAllowedCatalogPath(method, catalogPath, identifierShape, exclusions, sourceRules)
	switch result {
	case catalogReachable:
		// Verify the automaton witness through the production evaluator. Any
		// future matcher-dialect drift fails closed instead of hiding exposure.
		if policyAllowsPath(method, witness, compiledRules) {
			return []string{witness}
		}
		// The witness did not survive the evaluator, so the endpoint is
		// reported conservatively under its catalog spelling rather than as a
		// path. Every concrete path this function returns is evaluator-
		// confirmed; a returned catalog spelling is either allowed outright
		// (the fast path above) or a conservative stand-in. The
		// read-exfiltration warning says so, because it is the one caller that
		// reports rather than refuses.
		return []string{catalogPath}
	case catalogReachabilityIndeterminate:
		return []string{catalogPath}
	default:
		return nil
	}
}

func policyAllowsPath(method, path string, compiledRules []*filter.CompiledRule) bool {
	req := &http.Request{Method: method, URL: &url.URL{Path: path}}
	// A path probe carries no query, so a query-constrained allow is read as
	// reachable (EvaluateStatic) rather than as absent.
	action, _, _ := filter.EvaluateStatic(compiledRules, req)
	return action == filter.ActionAllow
}

func allowedSensitiveExfilEndpoints(configured []config.RuleConfig, compiled []*filter.CompiledRule) []string {
	configured, compiled = holdProjectedRules(configured, compiled)
	allowed := make([]string, 0, len(sensitiveExfilEndpoints))
	for _, endpoint := range sensitiveExfilEndpoints {
		for _, path := range allowedCatalogPaths(endpoint.method, endpoint.path, endpoint.identifierShape, endpoint.exclusions, configured, compiled) {
			allowed = append(allowed, endpoint.method+" "+path)
		}
	}
	return allowed
}

// allowedSensitiveExfilEndpointsByProfile probes each named client profile's
// configured and compiled rule sets for the endpoints
// allowedSensitiveExfilEndpoints checks, returning
// "<profile>: <METHOD> <path>" entries.
//
// The acknowledgment is global but profile rules are evaluated in place of the
// top-level set, so a profile can be the only reason
// insecure_allow_read_exfiltration has to be set. The per-profile refusal in
// validateReadExfiltrationRulesForPolicy never fires once the acknowledgment
// is present, which leaves the profile's exposure unreported everywhere else.
//
// Profile names come from a map, so they are sorted before the walk; within a
// profile the entries keep sensitiveExfilEndpoints' declaration order. The
// result is therefore stable across runs, which a log field has to be.
func allowedSensitiveExfilEndpointsByProfile(configured []config.ClientProfileConfig, profiles map[string]filter.Policy) []string {
	configuredByName := make(map[string][]config.RuleConfig, len(configured))
	for _, profile := range configured {
		configuredByName[profile.Name] = profile.Rules
	}

	names := make([]string, 0, len(profiles))
	for name := range profiles {
		names = append(names, name)
	}
	sort.Strings(names)

	exposed := make([]string, 0, len(names))
	for _, name := range names {
		for _, endpoint := range allowedSensitiveExfilEndpoints(configuredByName[name], profiles[name].Rules) {
			exposed = append(exposed, name+": "+endpoint)
		}
	}
	return exposed
}

func bodyInspectionConfiguredForEndpoint(requestBody config.RequestBodyConfig, endpoint bodySensitiveWriteEndpoint) bool {
	switch endpoint.path {
	case "/containers/sockguard-test/exec", "/exec/sockguard-test/start",
		"/libpod/containers/sockguard-test/exec", "/libpod/exec/sockguard-test/start":
		// Shared request_body.exec config covers both the Docker-compat and
		// libpod exec paths (#148 design doc decision C3) — same field,
		// same condition.
		return len(requestBody.Exec.AllowedCommands) > 0
	case "/containers/sockguard-test/update", "/containers/sockguard-test/archive", "/images/create", "/images/load", "/build", "/libpod/build":
		return true
	case "/volumes/create", "/networks/create", "/networks/sockguard-test/connect", "/networks/sockguard-test/disconnect", "/secrets/create", "/configs/create", "/services/create", "/services/sockguard-test/update", "/swarm/init", "/plugins/pull", "/plugins/sockguard-test/upgrade":
		return true
	case "/volumes/sockguard-test":
		// PUT /volumes/{name}, the Swarm cluster-volume update, on the same
		// terms as its create sibling above: request_body.volume's
		// allow_cluster_volume_secrets and allow_cluster_volume_updates are
		// plain booleans that both default false, so the inspector denies
		// every ClusterVolumeSpec field out of the box whether or not the
		// operator has configured anything.
		return true
	case "/swarm/join":
		return len(requestBody.Swarm.AllowedJoinRemoteAddrs) > 0
	case "/swarm/update", "/swarm/unlock", "/nodes/sockguard-test/update":
		return true
	case "/plugins/sockguard-test/set":
		return len(requestBody.Plugin.AllowedSetEnvPrefixes) > 0
	case "/plugins/create":
		return true
	case "/libpod/containers/create":
		return true
	case "/libpod/containers/sockguard-test/archive", "/libpod/containers/sockguard-test/update":
		// Both share their Docker-compat twin's config block and its
		// fail-closed defaults, so they are covered on exactly the terms the
		// "/containers/sockguard-test/update", "/containers/sockguard-test/archive"
		// case above is covered on: container_archive's target-path,
		// setuid, device-node and escaping-link checks apply verbatim
		// (Podman runs one compat.Archive handler for both spellings), and
		// container_update's allow_* gates are enforced against libpod's own
		// body and query shape by containerUpdatePolicy.inspectLibpod.
		return true
	case "/libpod/pods/create", "/libpod/volumes/create", "/libpod/networks/create", "/libpod/networks/sockguard-test/connect", "/libpod/networks/sockguard-test/disconnect", "/libpod/networks/sockguard-test/update", "/libpod/secrets/create", "/libpod/images/pull", "/libpod/images/load", "/libpod/images/import":
		// libpod_pod_create/libpod_volume/libpod_network/libpod_secret gates
		// are all plain booleans/allowlists with real fail-closed defaults —
		// none of them read insecure_allow_body_blind_writes the way exec
		// does — so, like the Docker-compat entries above, the built-in
		// inspector always provides real protection independent of whether
		// the operator has customized it. #148. POST /libpod/images/pull
		// joins them on the same terms: it reuses request_body.image_pull,
		// whose allow_official-only default already denies a pull from any
		// non-Docker-Hub-official registry, exactly as it does for the
		// Docker-compat /images/create entry above. So do
		// POST /libpod/images/load, which carries the same archive body the
		// /images/load entry above is inspected on and is read by the same
		// imageLoadPolicy, and POST /libpod/images/import, which is gated by
		// request_body.image_pull.allow_imports — false by default, and the
		// same flag that already gates the Docker-compat fromSrc import. The
		// libpod network connect/disconnect entries reuse
		// request_body.libpod_network, whose allow_endpoint_config and
		// allow_disconnect_force both default false, matching the
		// Docker-compat /networks/*/connect and /networks/*/disconnect
		// entries above. /libpod/networks/*/update joins them on the same
		// terms via allow_dns_servers, also default false; it has no
		// Docker-compat entry to match because the Engine API has no
		// network-update route.
		return true
	// /libpod/play/kube, /libpod/kube/play, /libpod/kube/apply,
	// /libpod/manifests/*, /libpod/local/build, /libpod/local/images/load,
	// /libpod/images/scp/*, and /libpod/containers/*/restore deliberately have
	// NO case here. The kube/manifest set is deferred by #148 design decision
	// C2; the rest accepts a daemon-host path, an SSH destination, or an opaque
	// CRIU checkpoint archive that sockguard cannot inspect. They fall through
	// to `default: false` and require insecure_allow_body_blind_writes.
	default:
		return false
	}
}

func compileClientProfiles(cfg *config.Config) (map[string]filter.Policy, error) {
	profiles := make(map[string]filter.Policy, len(cfg.Clients.Profiles))
	for _, profile := range cfg.Clients.Profiles {
		compiledRules, err := compileConfiguredRules(profile.Rules)
		if err != nil {
			return nil, fmt.Errorf("client profile %q: %w", profile.Name, err)
		}
		if err := validateBodyBlindWriteRulesForPolicy(profile.Name, cfg.InsecureAllowBodyBlindWrites, profile.RequestBody, profile.Rules, compiledRules); err != nil {
			return nil, err
		}
		if err := validateReadExfiltrationRulesForPolicy(profile.Name, cfg.InsecureAllowReadExfiltration, profile.Rules, compiledRules); err != nil {
			return nil, err
		}
		//nolint:staticcheck // SA1019: deprecated flag still needs validating for as long as it stays functional
		// No compat origin for a profile: ApplyCompat only ever replaces the
		// top-level ruleset, so a profile's rules are always the operator's own.
		if err := validateBuildkitTunnelRulesForPolicy(profile.Name, cfg.InsecureAcceptOpaqueBuildkitTunnels, profile.RequestBody.Buildkit.ToPolicy(profile.RequestBody.Build).Configured(), "", compiledRules); err != nil {
			return nil, err
		}
		profiles[profile.Name] = filter.Policy{
			Rules:        compiledRules,
			PolicyConfig: profile.RequestBody.ToFilterOptions(),
		}
	}
	return profiles, nil
}
