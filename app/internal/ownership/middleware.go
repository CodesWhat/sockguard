package ownership

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerclient"
	"github.com/codeswhat/sockguard/v3/app/internal/dockerfilters"
	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

const DefaultLabelKey = "com.sockguard.owner"

const (
	reasonCodeOwnerRequestInvalid     = "owner_request_invalid"
	reasonCodeOwnerRequestBodyTimeout = "owner_request_body_timeout"
	reasonCodeOwnerPolicyLookupFailed = "owner_policy_lookup_failed"
	reasonCodeOwnerPolicyDeniedAccess = "owner_policy_denied_access"
	reasonCodeOwnerPodmanSecretList   = "owner_podman_secret_list_unscopeable" // #nosec G101 -- reason code, not a credential
)

// maxOwnershipBodyBytes caps the request body the ownership middleware will
// read when it mutates a create body, extracts network-membership references,
// or injects an owner label into a build query. Docker's own payloads are at most
// a few KiB, so 1 MiB is generous while preventing an allowlisted client
// from OOMing the proxy with an unbounded JSON body.
const maxOwnershipBodyBytes = 1 << 20 // 1 MiB

// ownershipVerdict is the outcome of an ownership policy check against an
// inbound request. Callers should forward `verdictPassThrough` and
// `verdictAllow` unchanged to the next handler; the two denial verdicts should
// short circuit with the status their denialStatus reports and the
// accompanying reason.
type ownershipVerdict int

const (
	// verdictPassThrough means the request does not target a resource that
	// the ownership middleware knows how to inspect, so it is forwarded
	// unchanged to the next handler.
	verdictPassThrough ownershipVerdict = iota
	// verdictAllow means the request targets a labeled resource that matches
	// the configured owner.
	verdictAllow
	// verdictDeny means the request targets a resource that exists and whose
	// labels do not satisfy the active owner policy, or names a reference
	// ownership refuses to authorize at all.
	verdictDeny
	// verdictDenyMissing means the request targets a resource the daemon
	// could not resolve. It is as fail-closed as verdictDeny — nothing is
	// forwarded in enforce mode — and differs only in the status the client
	// sees. See denialStatus.
	verdictDenyMissing
)

// denied reports whether the verdict refuses the request. Both denial
// verdicts fail closed identically; a caller that needs the difference asks
// denialStatus for it rather than comparing against one constant, which is
// how a missing target could otherwise leak past a `!= verdictDeny` test.
func (v ownershipVerdict) denied() bool {
	return v == verdictDeny || v == verdictDenyMissing
}

// denialStatus is the HTTP status a denial answers with in enforce mode.
//
// A target the daemon could not resolve answers 404, not 403, for two
// reasons. It matches what the visibility layer already returns for a
// resource its policy hides (see handleVisibilityInspectRequest), so a
// deployment running both layers reports one status for "you cannot have
// this" rather than two. And it is the status an idempotent client expects:
// compose teardown, Ryuk and terraform all DELETE resources that may already
// be gone, and a 403 there turns a converged run into an error.
//
// A resolved resource with a foreign owner keeps 403: the request named
// something real that policy refuses.
func (v ownershipVerdict) denialStatus() int {
	if v == verdictDenyMissing {
		return http.StatusNotFound
	}
	return http.StatusForbidden
}

type embeddedOwnershipReference struct {
	kind       dockerresource.Kind
	identifier string
	source     string
}

type ownershipRequestReferences struct {
	namespaceContainers []string
	embeddedResources   []embeddedOwnershipReference
	imageBatch          *imageBatchOwnershipReferences
	// denyReason, when set, is a refusal the request-shape inspection
	// reached on its own, before any inspect. It exists because some
	// requests name their resource in the query string rather than the
	// path, so the decision needs the *http.Request the mutation pass
	// already holds, while the refusal still has to travel the ordinary
	// verdict path — a 403 an operator can stage through warn mode and read
	// in the access log under reasonCodeOwnerPolicyDeniedAccess, not the
	// unconditional 400 a mutation error produces.
	denyReason string
	// volumeNamespaces marks a volume write whose daemon effect can reach
	// both volume stores, so the target is authorized against the local and
	// the cluster volume it can address. See volume_namespaces.go.
	volumeNamespaces bool
	// imagePushTag carries the ?tag= value of POST /images/{name}/push,
	// captured by the mutation pass for the authorization pass: the
	// Docker-compatible push route splits its subject between the path
	// (repository) and the query (tag), and only the qualified
	// {name}:{tag} reference is the local image the daemon will push. See
	// imagePushOwnershipReferences for the shapes that refuse instead.
	imagePushTag string
	// imageTag carries the reference POST /images/{name}/tag and POST
	// /libpod/images/{name}/tag create, read from `repo` and `tag` by the
	// mutation pass. It is kept apart from denyReason so a refusal applies
	// only where the authorization pass classifies the request as a retag,
	// after the image-SCP route view has had its say. See
	// imageTagOwnershipReferences.
	imageTag *imageTagOwnershipReference
	// imageDestinations carries every image name the request writes on a
	// route other than a retag: a commit's `repo` and `tag`, a build's `t`,
	// an import's `repo`, a pull's `fromImage`, the names in a load's
	// archive. The path of such a route names no image, so there is no route
	// view to wait for and a refusal travels in denyReason. See
	// image_destination.go.
	imageDestinations *imageDestinationReferences
	// existingResources are resources the request acts on only if they
	// already exist, such as the secret a libpod secret create with
	// `replace` or `ignore` would take over or return. Unlike an embedded
	// reference, one the daemon can't resolve is no denial: the request then
	// creates it. See checkExistingOwnershipReferences.
	existingResources []embeddedOwnershipReference
	// existingSharedResources are existingResources an unlabeled resource may
	// satisfy, so only one labeled for a different owner is refused.
	existingSharedResources []embeddedOwnershipReference
	// libpodCreate carries what a libpod container or pod create names besides
	// its image, its pod and its namespace targets: other containers,
	// networks, named volumes and image volumes, or the reason the body is
	// refused for how it names one. See libpod_create_references.go.
	libpodCreate *libpodCreateReferences
	// lockNames are the names the request creates or takes over, for the
	// keyed create locks. See keyed_lock.go.
	lockNames []lockName
	// volumeLockKeys counts the lock names added for implicit volume creates
	// (the names and the volume write key), which are allowed on top of
	// maxLockKeysPerRequest. See acquireCreateLocks.
	volumeLockKeys int
	// implicitVolumes are the named volumes a Docker-compatible container
	// create references, for Options.ImplicitVolumes. A libpod create keeps
	// its own on libpodCreate. See implicit_volumes.go.
	implicitVolumes *implicitVolumeCandidates
}

// Options configures per-proxy resource ownership labeling and enforcement.
type Options struct {
	Owner              string
	LabelKey           string
	AllowUnownedImages bool
	// BodyReadTimeout bounds how long this layer waits on the client for a
	// request body it has to read before forwarding. Zero uses
	// defaultBodyReadTimeout, which mirrors the filter's inspection deadline.
	BodyReadTimeout time.Duration
	// AllowCrossOwnerNamespaceSharing restores the pre-v1.5 pass-through
	// behavior for POST /containers/create: by default (false), every
	// HostConfig.NetworkMode/PidMode/IpcMode/UTSMode/UsernsMode/CgroupnsMode
	// "container:<ref>" namespace-sharing target is looked up and the request
	// is denied if the referenced container is missing or does not belong to
	// the configured owner. Set true to restore the old unchecked behavior.
	AllowCrossOwnerNamespaceSharing bool
	// AllOwners lifts owner scoping for the requests these options serve
	// (client profile ownership.scope: all). Owner is still required: creates
	// are stamped with it. Reads are not narrowed, no owner check is made on
	// any resource a request names or references, and the owner-scoping
	// refusals (host-wide libpod reads and writes, the Podman compat secret
	// list) do not apply. The build refusals stay, because a build stamps its
	// output with Owner. Body and path policy is not this layer's concern and
	// is untouched.
	AllOwners bool
	// UpstreamFlavor is the engine behind the upstream socket, resolved at
	// startup from upstream.flavor (see internal/upstreamflavor). It changes
	// two things here. The Docker-compat GET /secrets is refused on Podman,
	// because that path is compat.ListSecrets there, whose filter grammar
	// rejects the owner label this layer injects into every other list. See
	// filter.PodmanCompatSecretListDenyReason. And a Docker-compat image
	// retag onto a name with no registry is checked under two names on
	// Podman, which can store it under localhost/ where dockerd has one
	// reading of a name. See imageTagNamingFor.
	//
	// Podman's other divergence, the disjunctive GET /events filter, needs no
	// flavor here: addOwnerLabelFilter writes the owner value as the sole
	// `label` value on event paths, and one value evaluates the same under
	// either engine's rule. Visibility selectors on a Podman upstream are
	// verified by the visibility layer on the event stream rather than by the
	// daemon's filter, so they compose with the owner value.
	//
	// The zero value means Docker, so a chain builder that drops the field
	// leaves the compat /secrets 500 in place, and the retag checked under
	// one name, with every unit test green;
	// TestServeChainPassesResolvedFlavorToOwnership is the wiring proof, and
	// TestServeChainImageTagChecksTheLocalhostNameOnPodman is a second one.
	UpstreamFlavor upstreamflavor.Flavor

	// buildSourcesAuthorized lifts the refusal of Docker builds under
	// ownership. Nothing sets it in production: it exists so the build name
	// authorization this package still implements stays under test until
	// build sources can be authorized and the refusal is removed.
	buildSourcesAuthorized bool
	// UpstreamProbedDocker is true only when GET /version positively
	// identified dockerd on every endpoint. Flavor can read Docker with no
	// probe behind it, and the pull untag sends force=1 only on this evidence,
	// because on Podman force removes the containers using the image.
	UpstreamProbedDocker bool
	// PodmanConjunctiveVolumeFilters is true only when all upstream endpoints
	// positively report a released Podman version with AND across volume filter keys.
	PodmanConjunctiveVolumeFilters bool
	// Locks serializes create-by-name routes across owners. It is set only
	// when more than one distinct owner shares the instance; nil leaves the
	// single-owner path untouched. Every per-owner middleware of one instance
	// has to share the same set, or two owners would hold different locks for
	// one name.
	Locks *KeyedLocks
	// ImplicitVolumes is ImplicitVolumesCreate to have the proxy create a
	// named volume a container create references and nothing holds yet,
	// stamped with Owner, before the create is forwarded. Any other value
	// refuses such a create with a 404. See implicit_volumes.go.
	ImplicitVolumes string
	// ImplicitVolumeNames, when non-empty, limits ImplicitVolumes to missing
	// names matching one of these globs. A missing name that matches none is
	// not created and keeps the refusal it gets with implicit creation off.
	// Empty means any name. See implicit_volumes.go.
	ImplicitVolumeNames []string
	// implicitVolumeNameMatchers are ImplicitVolumeNames compiled once in
	// normalized.
	implicitVolumeNameMatchers []*regexp.Regexp
	// createVolume makes one volume with labels and returns the labels the
	// upstream stored. Set from the upstream inspector; nil, as in a test
	// that stubs only the inspects, keeps the default refusal.
	createVolume func(ctx context.Context, libpod bool, versionPrefix, name string, labels map[string]string) (map[string]string, error)
	// VolumeExecutor, when set, has the middleware leave its planned volume
	// creates on the request for the executor to make at the last moment
	// before the proxy, after every later guard has admitted the request.
	// Without one they are made in the middleware as soon as it authorizes the
	// request. The serve chain sets it and wraps the proxy with it. A request
	// that has volumes to create is refused with a 500 when the executor was
	// never wrapped.
	VolumeExecutor *VolumeCreateExecutor
}

type upstreamInspector struct {
	client *http.Client
}

// Middleware applies owner-label mutation and enforcement for a single proxy
// identity. When Owner is empty, it is a no-op. It is the single-local-socket
// shorthand; MiddlewareWithRoundTripper takes the shared upstream transport so
// owner-label inspects follow the same active endpoint as the proxied request.
func Middleware(upstreamSocket string, logger *slog.Logger, opts Options) func(http.Handler) http.Handler {
	return middlewareWithClient(dockerclient.New(upstreamSocket), logger, opts)
}

// MiddlewareWithRoundTripper is Middleware over the shared upstream RoundTripper
// (typically an *upstream.Resolver), keeping owner-label inspection coherent
// with the request path under failover.
func MiddlewareWithRoundTripper(rt http.RoundTripper, logger *slog.Logger, opts Options) func(http.Handler) http.Handler {
	return middlewareWithClient(dockerclient.NewWithRoundTripper(rt), logger, opts)
}

func middlewareWithClient(client *http.Client, logger *slog.Logger, opts Options) func(http.Handler) http.Handler {
	inspector := upstreamInspector{
		client: client,
	}
	if opts.createVolume == nil {
		opts.createVolume = inspector.createVolume
	}
	// Ownership decisions must observe current daemon state. Docker names and
	// image tags are mutable, so memoizing even a positive label result can
	// authorize a different resource after a delete/recreate or retag. Inspect
	// every request instead; per-request embedded references are deduplicated
	// before reaching this boundary.
	//
	// The one reuse allowed is within a single request: visibility, which runs
	// first, leaves its successful inspect result on the request meta, and
	// reading it back is the same inspect-then-proxy window the request
	// already has. Cross-request caching stays forbidden.
	inspectResource := reuseRequestInspect(inspector.inspectResource)
	// The check after a pull inspects what the pull just wrote, so it takes
	// the unmemoized inspect.
	return middlewareWithPullCheck(logger, opts, inspectResource, inspector.inspectExec,
		&postPullChecks{inspect: inspector.inspectPulledImage, untag: inspector.untagImage, retag: inspector.retagImage, list: inspector.listImages})
}

// reuseRequestInspect serves an inspect from the result visibility left on the
// request meta, and dials through inspect otherwise.
func reuseRequestInspect(
	inspect func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error),
) func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error) {
	return func(ctx context.Context, kind dockerresource.Kind, identifier string) (map[string]string, bool, error) {
		// Exact reference checks need identity data that the label-only memo
		// does not retain. Fetch their inspect instead of reusing labels.
		skipMemo := (kind == dockerresource.KindSecret && exactSecretLookup(ctx)) ||
			(kind == dockerresource.KindNetwork && networkDeleteName(ctx)) ||
			(kind == dockerresource.KindImage && imageVolumeID(ctx)) ||
			(kind == dockerresource.KindImage && imageBatchInspectsFrom(ctx) != nil)
		if _, bothNamespaces := volumeNamespacesLabelKey(ctx); bothNamespaces && kind == dockerresource.KindVolume {
			skipMemo = true
		}
		if kind == dockerresource.KindVolume && localVolumeOnly(ctx) {
			skipMemo = true
		}
		if freshInspect(ctx) {
			skipMemo = true
		}
		if labels, found, ok := logging.Meta(ctx).InspectedLabels(string(kind), identifier); ok && !skipMemo {
			return labels, found, nil
		}
		return inspect(ctx, kind, identifier)
	}
}

func middlewareWithDeps(
	logger *slog.Logger,
	opts Options,
	inspectResource func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error),
	inspectExec func(context.Context, string) (string, bool, error),
) func(http.Handler) http.Handler {
	return middlewareWithPullCheck(logger, opts, inspectResource, inspectExec, nil)
}

// middlewareWithPullCheck is middlewareWithDeps with the check that follows a
// pull. A nil post leaves pulls unchecked, which is what a test that stubs
// only the request-side inspects gets.
func middlewareWithPullCheck(
	logger *slog.Logger,
	opts Options,
	inspectResource func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error),
	inspectExec func(context.Context, string) (string, bool, error),
	post *postPullChecks,
) func(http.Handler) http.Handler {
	opts = opts.normalized()
	if opts.Owner == "" {
		return func(next http.Handler) http.Handler { return next }
	}

	// Hoisted out of the request closure for the reason the visibility
	// middleware hoists its own copy: upstream.flavor is reload-immutable and
	// the chain is rebuilt on reload anyway, so the request path compares a
	// bool rather than a string.
	podmanUpstream := opts.UpstreamFlavor == upstreamflavor.Podman

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Prefer the normalized path the filter middleware already stamped
			// on the access-log meta so we don't re-run NormalizePath on the
			// hot path. If ownership runs outside a filter chain (rare — tests
			// and isolated usage), fall back to computing it here.
			var normPath string
			if meta := logging.MetaForRequest(w, r); meta != nil && meta.NormPath != "" {
				normPath = meta.NormPath
			} else {
				normPath = filter.NormalizePath(r.URL.Path)
			}

			// Refuse host-wide libpod reads before ordinary resource-path
			// classification. Two collection words ("showmounted" and
			// "stats") are otherwise indistinguishable here from container
			// names, which would trigger an inspect and let a foreign-resource
			// denial pass through under warn/audit rollout before the
			// unconditional collection refusal got a chance to run.
			//
			// HEAD is refused alongside GET for the reason
			// serveOwnershipAllowed gives for the two disk-usage reads:
			// nothing here has a body-filtering step HEAD could legitimately
			// need, so gating on GET alone would forward it to the daemon.
			if !opts.AllOwners && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
				if read, ok := filter.LookupLibpodUnscopeableRead(normPath); ok {
					denyUnscopeableLibpodRead(w, r, read)
					return
				}
				// The Docker-compat secret list is the same refusal on a
				// Podman upstream, gated on the flavor because "/secrets"
				// exists on both engines and only Podman serves it from
				// compat.ListSecrets. needsOwnerFilter has it, so without
				// this the owner label reaches a filter grammar that accepts
				// only name and id and every request answers 500. See
				// filter.PodmanCompatSecretListDenyReason.
				if podmanUpstream && normPath == filter.PodmanCompatSecretListPath {
					denyPodmanCompatSecretList(w, r)
					return
				}
			}

			// Refuse the libpod writes owner isolation cannot scope, for the
			// reason filter.LibpodPodPruneDenyReason gives: the endpoint
			// takes no filters and names no resource, so forwarding it
			// deletes other owners' resources. Kube down is here too: it
			// names what it removes in a YAML body nothing parses. Like the
			// read refusals above it is unconditional — a warn-mode
			// measurement is worth nothing once the pods are gone.
			if write, ok := filter.LookupLibpodUnscopeableWrite(r.Method, normPath); ok && !opts.AllOwners {
				denyUnscopeableLibpodWrite(w, r, write)
				return
			}

			// Buildah can import a FROM archive outside the registry pull-policy
			// path, so even pullpolicy=never cannot constrain its naming effects.
			// Refuse before mutation or inspection, including warn/audit rollouts.
			if r.Method == http.MethodPost && (normPath == libpodPrefix+"build" || normPath == libpodPrefix+"local/build" || (podmanUpstream && normPath == "/build")) {
				logging.SetDeniedWithCode(w, r, reasonCodeOwnerPolicyDeniedAccess, buildDenyPodman, nil)
				_ = httpjson.Write(w, http.StatusForbidden, httpjson.ErrorResponse{Message: buildDenyPodman, ReasonCode: logging.ReasonCodeForRequest(w, r)})
				return
			}

			// A Docker build can use any local image as a FROM source, and the
			// owner stamp then labels the copy as this owner's. Nothing reads
			// the Dockerfile's sources, so a build under ownership is refused
			// until they can be authorized. An upstream not identified as
			// Podman is treated as Docker, which fails closed.
			if r.Method == http.MethodPost && normPath == "/build" && !opts.buildSourcesAuthorized {
				logging.SetDeniedWithCode(w, r, reasonCodeOwnerPolicyDeniedAccess, buildDenyOwned, nil)
				_ = httpjson.Write(w, http.StatusForbidden, httpjson.ErrorResponse{Message: buildDenyOwned, ReasonCode: logging.ReasonCodeForRequest(w, r)})
				return
			}

			if opts.AllOwners {
				// Stamp creates while skipping resource owner comparisons.
				// mutateOwnershipRequest skips list filters for AllOwners.
				adminRefs, err := mutateOwnershipRequestBounded(logger, w, r, normPath, opts)
				if err != nil {
					denyOwnershipMutation(w, r, err)
					return
				}
				// Image writes must still expose every destination for stamping
				// and locking. Refusals about referenced resource owners, such
				// as service volume templates, do not apply to admin scope.
				reason := ""
				if adminRefs != nil {
					imageWrite := isImageCreateRoutePath(r.Method, normPath) || isImageLoadRoutePath(r.Method, normPath) ||
						(r.Method == http.MethodPost && (isCommitPath(normPath) || normPath == "/build" || normPath == libpodPrefix+"build"))
					if imageWrite {
						reason = adminRefs.denyReason
					}
					if reason == "" && adminRefs.imageTag != nil {
						reason = adminRefs.imageTag.denyReason
					}
				}
				if reason != "" {
					logging.SetDeniedWithCode(w, r, reasonCodeOwnerPolicyDeniedAccess, reason, nil)
					_ = httpjson.Write(w, http.StatusForbidden, httpjson.ErrorResponse{Message: reason, ReasonCode: logging.ReasonCodeForRequest(w, r)})
					return
				}
				release, ok := acquireCreateLocks(w, r, opts, adminRefs)
				if !ok {
					return
				}
				defer release()
				next.ServeHTTP(w, r)
				return
			}

			ownerFilterApplies := needsOwnerFilter(r.Method, normPath) || libpodNeedsOwnerFilter(r.Method, normPath)
			if ownerFilterApplies && refuseInvalidFilterKeys(w, r) {
				return
			}
			if ownerFilterApplies && refuseUnsupportedPodmanVolumeFilters(w, r, normPath, podmanUpstream && !opts.PodmanConjunctiveVolumeFilters) {
				return
			}
			refs, err := mutateOwnershipRequestBounded(logger, w, r, normPath, opts)
			if err != nil {
				denyOwnershipMutation(w, r, err)
				return
			}
			// Volumes a create may make implicitly are names it creates, so
			// they are locked with the rest.
			refs = refs.withVolumeLocks(opts)

			// The SCP route view is filter.NormalizePodmanRoutePath, not
			// filter.NormalizePath. Podman's router matches on the escaped
			// path INCLUDING a trailing slash, and that slash decides the
			// route: /libpod/images/scp/victim/push/ misses the anchored
			// per-image /push handler registered earlier and falls through to
			// the /libpod/images/scp/{name:.*} catch-all, so the daemon SCPs
			// the local image "victim/push/". NormalizePath's path.Clean drops
			// the slash, which read the same request as a push of an image
			// named "scp/victim", a name no daemon has, so the inspect came
			// back not-found and ownership passed the transfer through.
			//
			// The prefilter below stops one character before that separator on
			// purpose. path.Clean turns the bare /libpod/images/scp/ route,
			// whose source is empty, into /libpod/images/scp, so requiring the
			// slash here would leave that request on the cleaned path and read
			// it as a push of an image named "scp". Every path whose route view
			// is an SCP route still starts with this prefix once cleaned, so
			// the guard stays a cheap string compare and never skips one.
			// Hold the names this request creates from the preflight below
			// until the upstream response is finished, so another owner's
			// create can't take a name between the lookup and the write.
			release, locked := acquireCreateLocks(w, r, opts, refs)
			if !locked {
				return
			}
			defer release()

			routePath := normPath
			if r.Method == http.MethodPost && strings.HasPrefix(normPath, libpodPrefix+"images/scp") {
				routePath = filter.NormalizePodmanRoutePath(r.URL.EscapedPath())
			}
			implicitPlan, err := planImplicitVolumes(r.Context(), inspectResource, refs, opts, requestVersionPrefix(r.URL.Path))
			var verdict ownershipVerdict
			var reason string
			if err == nil {
				verdict, reason, err = allowOwnershipRequestWithRoutePath(r.Context(), r.Method, normPath, routePath, opts, inspectResource, inspectExec, refs)
			}
			if err != nil {
				logger.ErrorContext(r.Context(), "owner policy lookup failed", "error", logging.SafeString(err.Error()), "method", logging.SafeString(r.Method), "path", logging.SafeString(r.URL.Path))
				logging.SetDeniedWithCode(w, r, reasonCodeOwnerPolicyLookupFailed, "owner policy lookup failed", nil)
				_ = httpjson.Write(w, http.StatusBadGateway, httpjson.ErrorResponse{Message: "owner policy lookup failed", ReasonCode: logging.ReasonCodeForRequest(w, r)})
				return
			}
			if !verdict.denied() {
				// The volumes the plan set aside are created only now that
				// nothing here refused the request, and, when the chain defers
				// them, only after every later guard has admitted it too: the
				// last handler before the proxy runs them, still under the
				// name locks this middleware holds until the response is done.
				if implicitPlan != nil {
					if opts.VolumeExecutor != nil {
						if !opts.VolumeExecutor.installed.Load() {
							refuseMissingVolumeExecutor(w, r)
							return
						}
						r = r.WithContext(withPendingVolumeCreates(r.Context(), &pendingVolumeCreates{plan: implicitPlan, logger: logger}))
					} else if !(&pendingVolumeCreates{plan: implicitPlan, logger: logger}).run(w, r) {
						return
					}
				}
				// Bind what was authorized to the resource that was inspected,
				// so a name the daemon resolves again can't land on another
				// owner's replacement. Image export references are not pinned:
				// an archive saved by ID has no RepoTags.
				if !pinOwnedContainer(logger, w, r, normPath) {
					return
				}
				// Native batch removal binds ID-prefix members to the full
				// inspected ID and short names to the stored name the inspect
				// resolved them to. Registry-qualified names stay as sent,
				// since an ID spelling would fail on a multi-tag image where a
				// tag only untags; the keyed locks hold them still instead.
				var imageBatch *imageBatchOwnershipReferences
				if refs != nil {
					imageBatch = refs.imageBatch
				}
				if !pinImageBatchRemoval(logger, w, r, normPath, imageBatch) {
					return
				}
				// Warn and audit rollouts forward what enforce would refuse, so
				// they do not untag either.
				if pull, libpod := isImagePullDestinations(refsImageDestinations(refs)); pull && post != nil && !logging.MetaForRequest(w, r).AllowsPassThrough() {
					servePullWithOwnerCheck(logger, next, w, r, refs.imageDestinations, libpod, opts, post)
					return
				}
				if isOwnerCheckedVolumeWrite(r.Method, normPath) {
					// The executor takes the name lock after this check, so
					// it runs the check again once it holds the lock.
					method := r.Method
					r = r.WithContext(withVolumeWriteRecheck(r.Context(), func(ctx context.Context) (ownershipVerdict, string, error) {
						return allowPathOwnershipRequest(ctx, method, normPath, routePath, opts, inspectResource, inspectExec, refs)
					}))
				}
				serveOwnershipAllowed(logger, next, w, r, normPath, opts, inspectResource)
				return
			}

			meta := logging.MetaForRequest(w, r)
			if meta.AllowsPassThrough() {
				logging.SetWouldDenyWithCode(w, r, reasonCodeOwnerPolicyDeniedAccess, reason, nil)
				next.ServeHTTP(w, r)
				return
			}
			logging.SetDeniedWithCode(w, r, reasonCodeOwnerPolicyDeniedAccess, reason, nil)
			message := reason
			if _, containerRoute := containerIdentifier(r.Method, normPath); verdict == verdictDenyMissing && containerRoute {
				// Docker clients such as Woodpecker recognize an already-removed
				// container by this message when retrying teardown.
				message = "No such container"
			}
			_ = httpjson.Write(w, verdict.denialStatus(), httpjson.ErrorResponse{Message: message, ReasonCode: logging.ReasonCodeForRequest(w, r)})
		})
	}
}

func (o Options) normalized() Options {
	if o.LabelKey == "" {
		o.LabelKey = DefaultLabelKey
	}
	o.implicitVolumeNameMatchers = compileImplicitVolumeNames(o.ImplicitVolumeNames)
	return o
}

// defaultBodyReadTimeout bounds how long the ownership layer waits on a client
// for a request body it has to read before forwarding (a create body, a commit
// config, a membership change). It mirrors the filter's inspection deadline,
// which is cleared before this layer runs, so without it a client that stalls
// mid-body holds its admission slot for as long as it likes.
const defaultBodyReadTimeout = 30 * time.Second

// mutateOwnershipRequestBounded runs mutateOwnershipRequest under a connection
// read deadline, cleared again before the request is forwarded so a streaming
// upstream exchange isn't cut short. A stalled read surfaces as an error
// wrapping os.ErrDeadlineExceeded, which denyOwnershipMutation answers with 408.
// A writer that can't set deadlines (tests, wrapped transports) runs unbounded
// as before.
func mutateOwnershipRequestBounded(logger *slog.Logger, w http.ResponseWriter, r *http.Request, normPath string, opts Options) (*ownershipRequestReferences, error) {
	timeout := opts.BodyReadTimeout
	if timeout <= 0 {
		timeout = defaultBodyReadTimeout
	}
	rc := http.NewResponseController(w)
	if err := rc.SetReadDeadline(time.Now().Add(timeout)); err == nil {
		defer func() {
			if err := rc.SetReadDeadline(time.Time{}); err != nil && logger != nil {
				logger.Error("ownership: failed to clear body read deadline", "error", err)
			}
		}()
	}
	return mutateOwnershipRequest(r, normPath, opts)
}

// mutateOwnershipRequest injects the owner label and extracts every resource
// identifier embedded in container/service create or update and network
// membership bodies during the same bounded decode pass. Authorization must
// cover those identifiers as well as the resource named by the URL; otherwise
// a permitted request could still consume or modify another owner's resource.
func mutateOwnershipRequest(r *http.Request, normPath string, opts Options) (*ownershipRequestReferences, error) {
	switch {
	case isImageBatchOwnershipPath(r.Method, normPath):
		batch, err := parseImageBatchOwnershipReferences(r, normPath)
		if err != nil {
			return nil, err
		}
		return &ownershipRequestReferences{imageBatch: batch}, nil
	case r.Method == http.MethodPost && normPath == "/containers/create":
		refs, err := mutateContainerCreateOwnershipBodyWith(r, opts.LabelKey, opts.Owner, opts.UpstreamFlavor, opts.implicitVolumesOn())
		if refs != nil {
			refs.addNameQueryLockNames(r, dockerresource.KindContainer)
		}
		return refs, err
	case r.Method == http.MethodPost && isNetworkMembershipChangePath(normPath):
		return extractNetworkMembershipOwnershipReferences(r)
	case r.Method == http.MethodPost && normPath == "/secrets/create":
		return mutateCompatSecretCreateOwnershipRequest(r, opts)
	case r.Method == http.MethodPost && normPath == "/volumes/create":
		return mutateVolumeCreateOwnershipBody(r, opts.LabelKey, opts.Owner, "Labels")
	case r.Method == http.MethodPost && normPath == "/networks/create":
		return mutateNamedCreateBody(r, opts.LabelKey, opts.Owner, dockerresource.KindNetwork)
	case r.Method == http.MethodPost && normPath == "/configs/create":
		return mutateNamedCreateBody(r, opts.LabelKey, opts.Owner, dockerresource.KindConfig)
	case r.Method == http.MethodPost && (normPath == "/services/create" || isServiceUpdatePath(normPath)):
		return mutateServiceOwnershipBody(r, opts.LabelKey, opts.Owner)
	case r.Method == http.MethodPost && (isNodeUpdatePath(normPath) || isSwarmUpdatePath(normPath)):
		return nil, addOwnerLabelToBody(r, opts.LabelKey, opts.Owner)
	case r.Method == http.MethodPost && isSecretOrConfigUpdatePath(normPath):
		// The update replaces the stored labels with the body's, and every
		// later ownership decision reads the stored owner label back. The
		// target was already authorized as this owner's, so re-stamping the
		// same value keeps a client from omitting or rewriting it while other
		// labels still change. An admin scope (AllOwners) updates objects of
		// any owner and must not take them over, so its body goes through
		// unchanged.
		if opts.AllOwners {
			return nil, nil
		}
		return nil, addOwnerLabelToBody(r, opts.LabelKey, opts.Owner)
	case r.Method == http.MethodPost && isImagePushRoutePath(r.Method, normPath):
		return imagePushOwnershipReferences(r, normPath), nil
	case isImageTagRoutePath(r.Method, normPath):
		return imageTagOwnershipReferences(r, normPath, opts.UpstreamFlavor), nil
	case isImageCreateRoutePath(r.Method, normPath):
		return mutateImageCreateOwnershipRequest(r, normPath, opts)
	case isImageLoadRoutePath(r.Method, normPath):
		return imageLoadOwnershipReferences(r, normPath, opts), nil
	case r.Method == http.MethodPost && isCommitPath(normPath):
		return mutateCommitOwnershipRequest(r, normPath, opts)
	case r.Method == http.MethodPost && (normPath == "/build" || normPath == libpodPrefix+"build"):
		return mutateBuildOwnershipRequest(r, normPath, opts)
	case r.Method == http.MethodPost && normPath == libpodContainerCreatePath:
		return mutateLibpodContainerCreateOwnershipBodyWith(r, opts.LabelKey, opts.Owner, opts.implicitVolumesOn())
	case r.Method == http.MethodPost && isLibpodContainerRestorePath(normPath):
		return libpodContainerRestoreOwnershipReferences(r.URL.Query()), nil
	case r.Method == http.MethodPost && normPath == libpodPodCreatePath:
		return mutateLibpodPodCreateOwnershipBodyWith(r, opts.LabelKey, opts.Owner, opts.implicitVolumesOn())
	case r.Method == http.MethodPost && normPath == libpodNetworkCreatePath:
		return mutateLibpodNetworkCreateOwnershipBody(r, opts.LabelKey, opts.Owner)
	case r.Method == http.MethodPost && normPath == libpodVolumeCreatePath:
		return mutateVolumeCreateOwnershipBody(r, opts.LabelKey, opts.Owner, "Labels")
	case r.Method == http.MethodPost && normPath == libpodSecretCreatePath:
		return mutateLibpodSecretCreateOwnershipRequest(r, opts)
	case volumeWriteSpansNamespaces(r, normPath, opts.UpstreamFlavor):
		return &ownershipRequestReferences{volumeNamespaces: true}, nil
	case needsOwnerFilter(r.Method, normPath), libpodNeedsOwnerFilter(r.Method, normPath):
		if opts.AllOwners {
			return nil, nil
		}
		return nil, addOwnerLabelFilter(r, normPath, opts.LabelKey, opts.Owner, opts.UpstreamFlavor == upstreamflavor.Podman)
	default:
		return nil, nil
	}
}

// denyOwnershipMutation writes the 400 for a request body the ownership layer
// could not rewrite.
func denyOwnershipMutation(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		const message = "request body read timed out"
		logging.SetDeniedWithCode(w, r, reasonCodeOwnerRequestBodyTimeout, message, nil)
		_ = httpjson.Write(w, http.StatusRequestTimeout, httpjson.ErrorResponse{Message: message, ReasonCode: logging.ReasonCodeForRequest(w, r)})
		return
	}
	reasonCode := reasonCodeOwnerRequestInvalid
	var ambiguous *ambiguousBodyKeyError
	if errors.As(err, &ambiguous) {
		reasonCode = filter.ReasonCodeRequestBodyAmbiguous
	}
	logging.SetDeniedWithCode(w, r, reasonCode, err.Error(), nil)
	_ = httpjson.Write(w, http.StatusBadRequest, httpjson.ErrorResponse{Message: err.Error(), ReasonCode: logging.ReasonCodeForRequest(w, r)})
}

func extractNetworkMembershipOwnershipReferences(r *http.Request) (*ownershipRequestReferences, error) {
	refs := &ownershipRequestReferences{}
	err := inspectJSONBody(r, func(decoded map[string]any) error {
		for _, identifier := range filter.FoldedStrings(decoded, "Container") {
			appendEmbeddedOwnershipReference(&refs.embeddedResources, dockerresource.KindContainer, identifier, "network membership Container")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return refs, nil
}

// allowOwnershipRequest is allowOwnershipRequestUnprefixed with the "libpod "
// deny-reason prefix convention (#148 design doc item 5, matching the
// human-readable-reason style internal/filter's libpod_*.go inspectors
// already use) applied once, for every libpod-family request path, rather
// than threading the prefix decision through each individual check
// function.
func allowOwnershipRequest(
	ctx context.Context,
	method string,
	normPath string,
	opts Options,
	inspectResource func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error),
	inspectExec func(context.Context, string) (string, bool, error),
	refs *ownershipRequestReferences,
) (ownershipVerdict, string, error) {
	return allowOwnershipRequestWithRoutePath(ctx, method, normPath, normPath, opts, inspectResource, inspectExec, refs)
}

func allowOwnershipRequestWithRoutePath(
	ctx context.Context,
	method string,
	normPath string,
	routePath string,
	opts Options,
	inspectResource func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error),
	inspectExec func(context.Context, string) (string, bool, error),
	refs *ownershipRequestReferences,
) (ownershipVerdict, string, error) {
	verdict, reason, err := allowOwnershipRequestUnprefixed(ctx, method, normPath, routePath, opts, inspectResource, inspectExec, refs)
	if verdict.denied() && isLibpodOwnershipPath(normPath) {
		reason = "libpod " + reason
	}
	return verdict, reason, err
}

func allowOwnershipRequestUnprefixed(
	ctx context.Context,
	method string,
	normPath string,
	routePath string,
	opts Options,
	inspectResource func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error),
	inspectExec func(context.Context, string) (string, bool, error),
	refs *ownershipRequestReferences,
) (ownershipVerdict, string, error) {
	strictest := verdictPassThrough
	if refs != nil {
		if refs.denyReason != "" {
			return verdictDeny, refs.denyReason, nil
		}
		verdict, reason, err := checkImageBatchOwnershipReferences(ctx, inspectResource, refs.imageBatch, opts)
		if err != nil || verdict.denied() {
			return verdict, reason, err
		}
		if verdict == verdictAllow {
			strictest = verdictAllow
		}

		if !opts.AllowCrossOwnerNamespaceSharing && len(refs.namespaceContainers) > 0 {
			verdict, reason, err := checkContainerNamespaceSharingRefs(ctx, inspectResource, refs.namespaceContainers, opts)
			if err != nil || verdict.denied() {
				return verdict, reason, err
			}
			if verdict == verdictAllow {
				strictest = verdictAllow
			}
		}

		verdict, reason, err = checkEmbeddedOwnershipReferences(ctx, inspectResource, refs.embeddedResources, opts)
		if err != nil || verdict.denied() {
			return verdict, reason, err
		}
		if verdict == verdictAllow {
			strictest = verdictAllow
		}

		verdict, reason, err = checkExistingOwnershipReferences(ctx, inspectResource, refs.existingResources, false, opts)
		if err != nil || verdict.denied() {
			return verdict, reason, err
		}
		if verdict == verdictAllow {
			strictest = verdictAllow
		}

		verdict, reason, err = checkExistingOwnershipReferences(ctx, inspectResource, refs.existingSharedResources, true, opts)
		if err != nil || verdict.denied() {
			return verdict, reason, err
		}
		if verdict == verdictAllow {
			strictest = verdictAllow
		}

		verdict, reason, err = checkLibpodCreateReferences(ctx, inspectResource, refs.libpodCreate, opts)
		if err != nil || verdict.denied() {
			return verdict, reason, err
		}
		if verdict == verdictAllow {
			strictest = verdictAllow
		}

		// After the embedded references, so a request that also names a
		// source keeps the missing and foreign answers it had: a commit's
		// container is checked before the name the commit assigns.
		verdict, reason, err = checkImageDestinations(ctx, inspectResource, refs.imageDestinations, opts)
		if err != nil || verdict.denied() {
			return verdict, reason, err
		}
		if verdict == verdictAllow {
			strictest = verdictAllow
		}
	}

	verdict, reason, err := allowPathOwnershipRequest(ctx, method, normPath, routePath, opts, inspectResource, inspectExec, refs)
	if err != nil || verdict.denied() {
		return verdict, reason, err
	}
	if verdict == verdictAllow || strictest == verdictAllow {
		return verdictAllow, "", nil
	}
	return verdictPassThrough, "", nil
}

func allowPathOwnershipRequest(
	ctx context.Context,
	method string,
	normPath string,
	routePath string,
	opts Options,
	inspectResource func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error),
	inspectExec func(context.Context, string) (string, bool, error),
	refs *ownershipRequestReferences,
) (ownershipVerdict, string, error) {
	if reason, deny := imageEffectDenial(method, normPath); deny {
		return verdictDeny, reason, nil
	}
	if identifier, ok := containerIdentifier(method, normPath); ok {
		return checkOwnedResource(ctx, inspectResource, dockerresource.KindContainer, identifier, opts, false)
	}
	if execID, ok := execIdentifier(normPath); ok {
		containerID, found, err := inspectExec(ctx, execID)
		if err != nil {
			return verdictPassThrough, "", err
		}
		if !found {
			return verdictDenyMissing, "owner policy could not resolve exec session", nil
		}
		return checkOwnedResource(ctx, inspectResource, dockerresource.KindContainer, containerID, opts, false)
	}
	if identifier, ok := networkIdentifier(method, normPath); ok {
		if opts.UpstreamFlavor == upstreamflavor.Podman && method == http.MethodDelete {
			ctx = withNetworkDeleteName(ctx)
		}
		return checkOwnedResource(ctx, inspectResource, dockerresource.KindNetwork, identifier, opts, false)
	}
	if identifier, ok := volumeIdentifier(method, normPath); ok {
		if refs != nil && refs.volumeNamespaces {
			ctx = withVolumeNamespaces(ctx, opts.LabelKey)
		}
		return checkOwnedResource(ctx, inspectResource, dockerresource.KindVolume, identifier, opts, false)
	}
	if identifier, ok := imageIdentifier(method, normPath); ok {
		identifier, ok := imagePushIdentifier(identifier, refs, method, normPath)
		if !ok {
			return verdictDeny, imagePushDenyNoTag, nil
		}
		return checkOwnedImageRoute(ctx, inspectResource, identifier, opts, refs, method, normPath)
	}
	if identifier, ok := serviceIdentifier(method, normPath); ok {
		return checkOwnedResource(ctx, inspectResource, dockerresource.KindService, identifier, opts, false)
	}
	if identifier, ok := taskIdentifier(normPath); ok {
		return checkOwnedResource(ctx, inspectResource, dockerresource.KindTask, identifier, opts, false)
	}
	if identifier, ok := secretIdentifier(method, normPath); ok {
		if reason := refuseShadowableSecretName(identifier, opts); reason != "" {
			return verdictDeny, reason, nil
		}
		return checkOwnedResource(ctx, inspectResource, dockerresource.KindSecret, identifier, opts, false)
	}
	if identifier, ok := configIdentifier(method, normPath); ok {
		return checkOwnedResource(ctx, inspectResource, dockerresource.KindConfig, identifier, opts, false)
	}
	if identifier, ok := nodeIdentifier(normPath); ok {
		return checkOwnedResource(ctx, inspectResource, dockerresource.KindNode, identifier, opts, isNodeUpdatePath(normPath))
	}
	if isSwarmPath(normPath) || isSwarmUpdatePath(normPath) {
		return checkOwnedResource(ctx, inspectResource, dockerresource.KindSwarm, "", opts, isSwarmUpdatePath(normPath))
	}
	// libpod route family (#148 PR5): mirrors the Docker-compat dispatch
	// above resource-for-resource so a client cannot evade ownership
	// enforcement by switching from the Docker-compat API to Podman's
	// native one for actions on an already-existing resource. Containers,
	// networks, volumes, images and secrets are checked against their
	// Docker-compat inspect path (dockerresource.KindContainer/KindNetwork/
	// KindVolume/KindImage/KindSecret) since Podman's compat API is a
	// translation layer over the same underlying resource store for those
	// kinds; pods have no Docker-compat equivalent and use
	// dockerresource.KindLibpodPod.
	if identifier, ok := libpodContainerIdentifier(method, normPath); ok {
		return checkOwnedResource(ctx, inspectResource, dockerresource.KindContainer, identifier, opts, false)
	}
	if execID, ok := libpodExecIdentifier(normPath); ok {
		containerID, found, err := inspectExec(ctx, execID)
		if err != nil {
			return verdictPassThrough, "", err
		}
		if !found {
			return verdictDenyMissing, "owner policy could not resolve exec session", nil
		}
		return checkOwnedResource(ctx, inspectResource, dockerresource.KindContainer, containerID, opts, false)
	}
	if identifier, ok := libpodPodIdentifier(method, normPath); ok {
		return checkOwnedResource(ctx, inspectResource, dockerresource.KindLibpodPod, identifier, opts, false)
	}
	if identifier, ok := libpodNetworkIdentifier(method, normPath); ok {
		if method == http.MethodDelete {
			ctx = withNetworkDeleteName(ctx)
		}
		return checkOwnedResource(ctx, inspectResource, dockerresource.KindNetwork, identifier, opts, false)
	}
	if identifier, ok := libpodVolumeIdentifier(method, normPath); ok {
		return checkOwnedResource(ctx, inspectResource, dockerresource.KindVolume, identifier, opts, false)
	}
	if identifier, remote, ok := libpodImageScpSource(method, routePath); ok {
		switch {
		case remote:
			return verdictDeny, "owner policy denied access to remote image source", nil
		case identifier == "":
			// 403, not the 404 an unresolvable target gets: nothing was
			// looked up. The source is malformed, so there is no image name
			// to ask the daemon about, and "could not resolve" is reserved
			// for a lookup that ran and came back empty.
			return verdictDeny, "owner policy denied access to malformed local image source", nil
		default:
			return checkOwnedResource(ctx, inspectResource, dockerresource.KindImage, identifier, opts, opts.AllowUnownedImages)
		}
	}
	if identifier, ok := libpodImageIdentifierForRoute(method, normPath, routePath); ok {
		return checkOwnedImageRoute(ctx, inspectResource, identifier, opts, refs, method, normPath)
	}
	if identifier, ok := libpodSecretIdentifier(method, normPath); ok {
		if reason := refuseShadowableSecretName(identifier, opts); reason != "" {
			return verdictDeny, reason, nil
		}
		return checkOwnedResource(ctx, inspectResource, dockerresource.KindSecret, identifier, opts, false)
	}
	return verdictPassThrough, "", nil
}

func checkEmbeddedOwnershipReferences(
	ctx context.Context,
	inspectResource func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error),
	refs []embeddedOwnershipReference,
	opts Options,
) (ownershipVerdict, string, error) {
	strictest := verdictPassThrough
	for _, ref := range refs {
		kind, lookupCtx := ref.kind, ctx
		switch kind {
		case kindClusterVolume:
			// Swarm binds the cluster volume of this name, which the
			// local-first inspect can hide behind a local volume of the same
			// name. See volume_namespaces.go.
			kind, lookupCtx = dockerresource.KindVolume, withVolumeNamespaces(ctx, opts.LabelKey)
		case dockerresource.KindVolume:
			// A mount binds the local volume of this name. See
			// volume_local_store.go.
			lookupCtx = withLocalVolumeOnly(ctx)
		}
		labels, found, err := inspectResource(lookupCtx, kind, ref.identifier)
		if err != nil {
			return verdictPassThrough, "", err
		}
		if !found {
			return verdictDenyMissing, fmt.Sprintf(
				"owner policy could not resolve %s %q referenced by %s",
				singularResource(kind),
				ref.identifier,
				ref.source,
			), nil
		}

		allowUnowned := kind == dockerresource.KindImage && opts.AllowUnownedImages
		if !ownerMatches(labels, opts.LabelKey, opts.Owner, allowUnowned) {
			return verdictDeny, fmt.Sprintf(
				"owner policy denied access to %s %q referenced by %s",
				singularResource(kind),
				ref.identifier,
				ref.source,
			), nil
		}
		strictest = verdictAllow
	}
	return strictest, "", nil
}

// checkExistingOwnershipReferences authorizes the resources a request takes
// over or returns when they already exist. A reference the daemon can't
// resolve passes, because the request then creates it and takes nothing from
// anyone. One that resolves has to carry the caller's owner label, the same
// test checkOwnedResource applies to a resource the path names, and a failed
// lookup fails closed. Like every preflight inspect, this can't close the
// window between the inspect and the daemon's write.
func checkExistingOwnershipReferences(
	ctx context.Context,
	inspectResource func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error),
	refs []embeddedOwnershipReference,
	allowUnowned bool,
	opts Options,
) (ownershipVerdict, string, error) {
	strictest := verdictPassThrough
	for _, ref := range refs {
		lookupCtx := ctx
		if ref.kind == dockerresource.KindSecret {
			// A create acts on a secret only if Store matches it, and Store
			// matches an exact name or ID, never the ID prefix the inspect
			// falls back to.
			lookupCtx = withExactSecretLookup(ctx)
		}
		labels, found, err := inspectResource(lookupCtx, ref.kind, ref.identifier)
		if err != nil {
			return verdictPassThrough, "", err
		}
		if !found {
			continue
		}
		if !ownerMatches(labels, opts.LabelKey, opts.Owner, allowUnowned) {
			return verdictDeny, fmt.Sprintf(
				"owner policy denied access to %s %q referenced by %s",
				singularResource(ref.kind),
				ref.identifier,
				ref.source,
			), nil
		}
		strictest = verdictAllow
	}
	return strictest, "", nil
}

// checkOwnedResource authorizes one resource named by the request.
//
// The two failures it can report are deliberately different verdicts, not one
// denial with two wordings. A resource the daemon could not resolve is
// verdictDenyMissing ("could not resolve"), which enforce mode answers with a
// 404; a resolved resource whose labels do not satisfy the policy is
// verdictDeny ("denied access to"), which stays a 403. Both fail closed: the
// requested upstream path is never contacted either way. See denialStatus.
func checkOwnedResource(ctx context.Context, inspectResource func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error), kind dockerresource.Kind, identifier string, opts Options, allowUnowned bool) (ownershipVerdict, string, error) {
	labels, found, err := inspectResource(ctx, kind, identifier)
	if err != nil {
		return verdictPassThrough, "", err
	}
	if !found {
		return verdictDenyMissing, fmt.Sprintf("owner policy could not resolve %s", singularResource(kind)), nil
	}
	if ownerMatches(labels, opts.LabelKey, opts.Owner, allowUnowned) {
		return verdictAllow, "", nil
	}
	return verdictDeny, fmt.Sprintf("owner policy denied access to %s", singularResource(kind)), nil
}

// checkContainerNamespaceSharingRefs denies POST /containers/create when any
// namespace-sharing container: target is missing or does not belong to
// opts.Owner. allowUnowned is false for each check — same as every other
// container-targeting ownership check — so an unlabeled target is treated
// as a cross-owner risk rather than implicitly trusted. Returns the first
// denial encountered; otherwise verdictAllow when at least one target was
// checked, or verdictPassThrough when there are no targets.
func checkContainerNamespaceSharingRefs(
	ctx context.Context,
	inspectResource func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error),
	refs []string,
	opts Options,
) (ownershipVerdict, string, error) {
	strictest := verdictPassThrough
	for _, ref := range refs {
		verdict, _, err := checkOwnedResource(ctx, inspectResource, dockerresource.KindContainer, ref, opts, false)
		if err != nil {
			return verdictPassThrough, "", err
		}
		switch verdict {
		case verdictDenyMissing:
			return verdictDenyMissing, fmt.Sprintf("owner policy could not resolve namespace-sharing target container %q", ref), nil
		case verdictDeny:
			return verdictDeny, fmt.Sprintf("owner policy denied access to namespace-sharing target container %q", ref), nil
		case verdictAllow:
			strictest = verdictAllow
		}
	}
	return strictest, "", nil
}

func ownerMatches(labels map[string]string, labelKey, owner string, allowUnowned bool) bool {
	if labels == nil {
		return allowUnowned
	}
	value, ok := labels[labelKey]
	if !ok || value == "" {
		return allowUnowned
	}
	return value == owner
}

func singularResource(kind dockerresource.Kind) string {
	switch kind {
	case dockerresource.KindContainer:
		return "container"
	case dockerresource.KindImage:
		return "image"
	case dockerresource.KindNetwork:
		return "network"
	case dockerresource.KindVolume:
		return "volume"
	case dockerresource.KindService:
		return "service"
	case dockerresource.KindTask:
		return "task"
	case dockerresource.KindSecret:
		return "secret"
	case dockerresource.KindConfig:
		return "config"
	case dockerresource.KindNode:
		return "node"
	case dockerresource.KindSwarm:
		return "swarm"
	case dockerresource.KindLibpodPod:
		return "pod"
	default:
		return string(kind)
	}
}

// mutateNamedCreateBody stamps the owner label on a create whose body names the
// resource in a Name field, and records the name for the create locks.
func mutateNamedCreateBody(r *http.Request, labelKey, owner string, kind dockerresource.Kind) (*ownershipRequestReferences, error) {
	refs := &ownershipRequestReferences{}
	err := mutateJSONBody(r, func(decoded map[string]any) error {
		labels, err := filter.NestedObject(decoded, "Labels")
		if err != nil {
			return err
		}
		labels[labelKey] = owner
		for _, name := range filter.FoldedStrings(decoded, "Name") {
			refs.addLockName(kind, name)
		}
		return nil
	})
	return refs, err
}

// addNameQueryLockNames records every `name` query value, whatever its case,
// as a name the request creates.
func (refs *ownershipRequestReferences) addNameQueryLockNames(r *http.Request, kind dockerresource.Kind) {
	for key, values := range r.URL.Query() {
		if !strings.EqualFold(key, "name") {
			continue
		}
		for _, value := range values {
			refs.addLockName(kind, value)
		}
	}
}

func addOwnerLabelToBody(r *http.Request, labelKey, owner string) error {
	return mutateJSONBody(r, func(decoded map[string]any) error {
		labels, err := filter.NestedObject(decoded, "Labels")
		if err != nil {
			return err
		}
		labels[labelKey] = owner
		return nil
	})
}

// addOwnerLabelToContainerCreateBody is retained for focused mutation tests.
// Production uses mutateContainerCreateOwnershipBody so the same decode also
// returns non-namespace Docker resource references for authorization.
func addOwnerLabelToContainerCreateBody(r *http.Request, labelKey, owner string) ([]string, error) {
	refs, err := mutateContainerCreateOwnershipBody(r, labelKey, owner, upstreamflavor.Docker)
	if refs == nil {
		return nil, err
	}
	return refs.namespaceContainers, err
}

func mutateContainerCreateOwnershipBody(r *http.Request, labelKey, owner string, flavor upstreamflavor.Flavor) (*ownershipRequestReferences, error) {
	return mutateContainerCreateOwnershipBodyWith(r, labelKey, owner, flavor, false)
}

// mutateContainerCreateOwnershipBodyWith also collects the named volumes for
// Options.ImplicitVolumes when implicit is set.
func mutateContainerCreateOwnershipBodyWith(r *http.Request, labelKey, owner string, flavor upstreamflavor.Flavor, implicit bool) (*ownershipRequestReferences, error) {
	refs := &ownershipRequestReferences{}
	err := mutateJSONBody(r, func(decoded map[string]any) error {
		labels, err := filter.NestedObject(decoded, "Labels")
		if err != nil {
			return err
		}
		labels[labelKey] = owner
		for _, hostConfig := range filter.FoldedObjects(decoded, "HostConfig") {
			stampMountVolumeLabels(hostConfig, labelKey, owner)
		}
		refs.namespaceContainers = containerCreateNamespaceRefs(decoded)
		if implicit {
			cands := collectCompatImplicitVolumeCandidates(decoded)
			if flavor == upstreamflavor.Podman {
				for _, src := range podmanTopLevelVolumeSources(decoded) {
					if cands.add(src.name, nil, "") && src.noCreate {
						cands.markNoCreate(src.name)
					}
				}
			}
			if len(cands.names) > 0 {
				refs.implicitVolumes = cands
			}
		}
		var overflow bool
		var hasImageMount bool
		refs.embeddedResources, overflow, hasImageMount = collectContainerCreateEmbeddedReferencesForFlavor(decoded, flavor)
		switch {
		case overflow:
			refs.denyReason = fmt.Sprintf(embeddedReferencesDenyTooMany, "container create")
		case hasImageMount && flavor != upstreamflavor.Docker:
			// Podman, or an upstream not positively identified as Docker, may
			// resolve an image mount through a mutable name the preflight
			// lookup cannot pin, so it is refused outright.
			refs.denyReason = "owner policy denied image mounts on an upstream not identified as Docker"
		}
		if flavor == upstreamflavor.Podman {
			refs.existingSharedResources = containerCreatePodmanNetworkNameReferences(decoded)
		}
		return nil
	})
	return refs, err
}

// stampMountVolumeLabels rewrites the owner label in the VolumeOptions.Labels
// of every mount in parent's Mounts to the caller's own value. The daemon
// creates a volume a mount names but doesn't find, and an anonymous volume
// (Type=volume with no Source), with exactly those labels, so a client could
// otherwise attribute a volume to another owner. Docker label keys are
// case-sensitive, so only the exact key is an owner label and a case variant
// is left alone. A mount whose labels don't carry the key is left as sent.
// Every mount is rewritten whatever its Type: only a volume mount's options
// are read, but the body keys are matched case-insensitively and a mutation
// that tracks the daemon's type parsing is one a spelling can slip past.
func stampMountVolumeLabels(parent map[string]any, labelKey, owner string) {
	for _, mounts := range filter.FoldedArrays(parent, "Mounts") {
		for _, value := range mounts {
			mount, ok := value.(map[string]any)
			if !ok {
				continue
			}
			for _, options := range filter.FoldedObjects(mount, "VolumeOptions") {
				for _, labels := range filter.FoldedObjects(options, "Labels") {
					if _, ok := labels[labelKey]; ok {
						labels[labelKey] = owner
					}
				}
			}
		}
	}
}

// podmanSwarmNetworkNames are the names isCustomNetworkMode leaves alone
// because dockerd reads them as Swarm's own networks. Podman has no such
// networks: a HostConfig.NetworkMode it doesn't know as one of its modes is a
// network name, and so is every NetworkingConfig.EndpointsConfig key, so
// ingress and docker_gwbridge are ordinary names anyone can create there.
//
// bridge, host, none and default are never looked up. Podman's compat layer
// maps the name "bridge" to the default network ("podman"), which carries no
// owner label, and the Docker CLI sends a "bridge" endpoint key on every
// default-mode create, so a lookup would refuse them all (Podman 5.8.1 and
// 6.1.1 pkg/api/handlers/compat/networks.go and containers_create.go).
var podmanSwarmNetworkNames = [...]string{"ingress", "docker_gwbridge"}

// containerCreatePodmanNetworkNameReferences returns the networks a
// Docker-compatible create names as ingress or docker_gwbridge. They are
// existing, shared resources rather than embedded references, and an unlabeled one
// passes: a name nothing holds is no denial, and an unlabeled network is not
// another owner's. Only a network labeled for a different owner is refused.
func containerCreatePodmanNetworkNameReferences(decoded map[string]any) []embeddedOwnershipReference {
	var refs []embeddedOwnershipReference
	add := func(name, source string) {
		appendEmbeddedOwnershipReference(&refs, dockerresource.KindNetwork, name, source)
	}
	for _, hostConfig := range filter.FoldedObjects(decoded, "HostConfig") {
		for _, mode := range filter.FoldedStrings(hostConfig, "NetworkMode") {
			if name := strings.TrimSpace(mode); slices.Contains(podmanSwarmNetworkNames[:], name) {
				add(name, "container HostConfig.NetworkMode")
			}
		}
	}
	for _, networkingConfig := range filter.FoldedObjects(decoded, "NetworkingConfig") {
		for _, endpoints := range filter.FoldedObjects(networkingConfig, "EndpointsConfig") {
			for _, name := range slices.Sorted(maps.Keys(endpoints)) {
				if slices.Contains(podmanSwarmNetworkNames[:], name) {
					add(name, "container NetworkingConfig.EndpointsConfig")
				}
			}
		}
	}
	return refs
}

func containerCreateEmbeddedOwnershipReferences(decoded map[string]any) []embeddedOwnershipReference {
	refs, _ := collectContainerCreateEmbeddedReferences(decoded)
	return refs
}

func collectContainerCreateEmbeddedReferences(decoded map[string]any) ([]embeddedOwnershipReference, bool) {
	list, overflow, _ := collectContainerCreateEmbeddedReferencesWithImageMounts(decoded)
	return list, overflow
}

// collectContainerCreateEmbeddedReferencesWithImageMounts also reports whether
// the body carries a Type=image mount, which only a Docker upstream can have
// authorized through the image references collected here.
func collectContainerCreateEmbeddedReferencesWithImageMounts(decoded map[string]any) ([]embeddedOwnershipReference, bool, bool) {
	return collectContainerCreateEmbeddedReferencesForFlavor(decoded, upstreamflavor.Docker)
}

// collectContainerCreateEmbeddedReferencesForFlavor adds the named volumes a
// Podman upstream reads from the top-level Volumes keys (see
// podmanTopLevelVolumeSources) when flavor is Podman.
func collectContainerCreateEmbeddedReferencesForFlavor(decoded map[string]any, flavor upstreamflavor.Flavor) ([]embeddedOwnershipReference, bool, bool) {
	refs := &embeddedRefCollector{}
	hasImageMount := false
	for _, image := range filter.FoldedStrings(decoded, "Image") {
		refs.add(dockerresource.KindImage, image, "container Image")
	}

	for _, hostConfig := range filter.FoldedObjects(decoded, "HostConfig") {
		appendContainerBindOwnershipReferences(refs, hostConfig)
		if appendContainerMountOwnershipReferences(refs, hostConfig) {
			hasImageMount = true
		}
		appendContainerLinkOwnershipReferences(refs, hostConfig)
		appendContainerVolumesFromOwnershipReferences(refs, hostConfig)

		for _, mode := range filter.FoldedStrings(hostConfig, "NetworkMode") {
			if !isCustomNetworkMode(mode) {
				continue
			}
			refs.add(dockerresource.KindNetwork, mode, "container HostConfig.NetworkMode")
		}
	}

	if flavor == upstreamflavor.Podman {
		for _, src := range podmanTopLevelVolumeSources(decoded) {
			refs.add(dockerresource.KindVolume, src.name, "container Volumes")
		}
	}

	appendContainerNetworkEndpointReferences(refs, decoded)
	return refs.list, refs.overflow, hasImageMount
}

// podmanVolumeSource is a named volume source from a top-level Volumes key and
// whether its mode carries nocreate.
type podmanVolumeSource struct {
	name     string
	noCreate bool
}

// podmanTopLevelVolumeSources returns the named volumes a Podman compat
// container create reads from the keys of the top-level Volumes map. Docker
// takes those keys as anonymous volume destinations, but Podman hands each key
// to the same "[SOURCE-VOLUME|HOST-DIR:]CONTAINER-DIR[:OPTIONS]" parser as a
// HostConfig.Binds entry (pkg/api/handlers/compat/containers_create.go feeds
// them to cliOpts.Volume; pkg/specgen/volumes.go GenVolumeMounts), so
// "name:/dst" mounts the named volume "name" without it appearing in Binds or
// Mounts. A source that starts with "/" or "." is a host path, and a key with
// no ":" is an anonymous volume, so neither is a named source.
func podmanTopLevelVolumeSources(decoded map[string]any) []podmanVolumeSource {
	var sources []podmanVolumeSource
	index := map[string]int{}
	for k, v := range decoded {
		if !strings.EqualFold(k, "Volumes") {
			continue
		}
		volumes, ok := v.(map[string]any)
		if !ok {
			continue
		}
		for _, key := range slices.Sorted(maps.Keys(volumes)) {
			source, rest, ok := strings.Cut(key, ":")
			if !ok || source == "" || strings.HasPrefix(source, "/") || strings.HasPrefix(source, ".") {
				continue
			}
			noCreate := bindModeNoCreate(rest)
			if i, dup := index[source]; dup {
				sources[i].noCreate = sources[i].noCreate || noCreate
				continue
			}
			index[source] = len(sources)
			sources = append(sources, podmanVolumeSource{name: source, noCreate: noCreate})
		}
	}
	return sources
}

func appendContainerBindOwnershipReferences(refs *embeddedRefCollector, hostConfig map[string]any) {
	for _, binds := range filter.FoldedArrays(hostConfig, "Binds") {
		for _, value := range binds {
			bind, ok := value.(string)
			if !ok {
				continue
			}
			// The source is the exact bytes Docker will see, not trimmed.
			source, _, ok := strings.Cut(bind, ":")
			if !ok || source == "" || strings.HasPrefix(source, "/") {
				continue
			}
			refs.add(dockerresource.KindVolume, source, "container HostConfig.Binds")
		}
	}
}

// appendContainerLinkOwnershipReferences collects the source container of each
// legacy HostConfig.Links entry ("name" or "name:alias"). dockerd resolves the
// source at create and registers "/<this container>/<alias>" as a name the
// source answers to, so the link reads another container's environment and
// lets every slash-bearing container route address it. The source is authorized
// like any other container reference. dockerd resolves a leading "/" the same
// as none and takes everything before the first ":" as the name.
func appendContainerLinkOwnershipReferences(refs *embeddedRefCollector, hostConfig map[string]any) {
	for _, links := range filter.FoldedArrays(hostConfig, "Links") {
		for _, value := range links {
			link, ok := value.(string)
			if !ok {
				continue
			}
			source, _, _ := strings.Cut(link, ":")
			refs.add(dockerresource.KindContainer, strings.TrimPrefix(strings.TrimSpace(source), "/"), "container HostConfig.Links")
		}
	}
}

// appendContainerVolumesFromOwnershipReferences collects the source container
// of each HostConfig.VolumesFrom entry ("name", "name:ro" or "name:rw").
// dockerd copies every mount of the source container into the new one, so the
// source is authorized like any other container reference. The filter denies
// VolumesFrom outright today, so this holds only if that gate is ever relaxed.
// The name is everything before the first ":", with a leading "/" read the
// same as none, as for Links.
func appendContainerVolumesFromOwnershipReferences(refs *embeddedRefCollector, hostConfig map[string]any) {
	for _, entries := range filter.FoldedArrays(hostConfig, "VolumesFrom") {
		for _, value := range entries {
			entry, ok := value.(string)
			if !ok {
				continue
			}
			source, _, _ := strings.Cut(entry, ":")
			refs.add(dockerresource.KindContainer, strings.TrimPrefix(strings.TrimSpace(source), "/"), "container HostConfig.VolumesFrom")
		}
	}
}

// appendContainerMountOwnershipReferences collects volume mount sources as
// volume references and image mount sources (Docker API 1.48+ Type=image) as
// image references, and reports whether it saw an image mount. An image mount
// exposes another image's filesystem read-only, so it needs the same owner
// check as the container's own Image.
func appendContainerMountOwnershipReferences(refs *embeddedRefCollector, hostConfig map[string]any) bool {
	hasImageMount := false
	for _, mounts := range filter.FoldedArrays(hostConfig, "Mounts") {
		for _, value := range mounts {
			mount, ok := value.(map[string]any)
			if !ok {
				continue
			}
			switch {
			case filter.FoldedStringEquals(mount, "Type", "volume"):
				for _, source := range filter.FoldedStrings(mount, "Source") {
					refs.add(dockerresource.KindVolume, source, "container HostConfig.Mounts")
				}
			case filter.FoldedStringEquals(mount, "Type", "image"):
				hasImageMount = true
				for _, source := range filter.FoldedStrings(mount, "Source") {
					refs.add(dockerresource.KindImage, source, "container HostConfig.Mounts image source")
				}
			}
		}
	}
	return hasImageMount
}

func appendContainerNetworkEndpointReferences(refs *embeddedRefCollector, decoded map[string]any) {
	for _, networkingConfig := range filter.FoldedObjects(decoded, "NetworkingConfig") {
		for _, endpoints := range filter.FoldedObjects(networkingConfig, "EndpointsConfig") {
			appendContainerEndpointMapReferences(refs, endpoints)
		}
	}
}

func appendContainerEndpointMapReferences(refs *embeddedRefCollector, endpoints map[string]any) {
	names := make([]string, 0, len(endpoints))
	for name := range endpoints {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if isCustomNetworkMode(name) {
			refs.add(dockerresource.KindNetwork, name, "container NetworkingConfig.EndpointsConfig")
		}
		endpoint, ok := endpoints[name].(map[string]any)
		if !ok {
			continue
		}
		for _, networkID := range filter.FoldedStrings(endpoint, "NetworkID") {
			refs.add(dockerresource.KindNetwork, networkID, "container NetworkingConfig.EndpointsConfig.NetworkID")
		}
	}
}

// namespaceModeFields are the HostConfig fields whose "container:<ref>" form
// joins another container's namespace. NetworkMode/PidMode/IpcMode/UTSMode all
// document the container: form; UsernsMode is included defensively (stock
// Docker's support there is unconfirmed, and matching a non-container: value
// never yields a ref, so a spurious entry costs nothing).
//
// CgroupnsMode is here for a Podman upstream. dockerd takes only "private",
// "host" and "" and refuses anything else (moby 28.5.1
// api/types/container/hostconfig.go:42-44, daemon/daemon_unix.go:726-727).
// Podman's compat create hands the value to the parser its CLI flags use,
// which reads "container:<ref>" as a join, and the new container then shares
// that container's cgroup namespace (Podman 5.8.6
// pkg/api/handlers/compat/containers_create.go:485,
// pkg/specgenutil/specgen.go:218-223, pkg/specgen/namespaces.go:238-260 and
// pkg/specgen/generate/namespaces.go:299-310). The native create's `cgroupns`
// is the same join; see libpodNamespaceSharingFields.
var namespaceModeFields = [...]string{"NetworkMode", "PidMode", "IpcMode", "UTSMode", "UsernsMode", "CgroupnsMode"}

// containerCreateNamespaceRefs extracts every distinct "container:<ref>"
// namespace-sharing target from a decoded /containers/create body's
// HostConfig.{NetworkMode,PidMode,IpcMode,UTSMode,UsernsMode,CgroupnsMode}
// fields. Malformed or absent HostConfig, and non-string field values, are
// treated as "no refs" rather than an error — filter's container_create.go is
// the layer responsible for rejecting malformed bodies; ownership only needs
// to know which (if any) foreign containers a well-formed create would join.
//
// Key matching is case-INSENSITIVE and iterates every case-variant of
// HostConfig and each mode field, because Docker decodes these keys
// case-insensitively: an exact-case lookup would let a client smuggle the
// namespace join past the cross-owner check with a lowercase "hostconfig"/
// "networkmode" key that Docker still honors.
func containerCreateNamespaceRefs(decoded map[string]any) []string {
	hostConfigs := filter.FoldedObjects(decoded, "HostConfig")
	var refs []string
	// Iterate the mode fields in fixed order for deterministic ref ordering,
	// scanning every case-variant key inside each HostConfig so a duplicate
	// lowercase mode key cannot smuggle an unchecked ref past the loop.
	for _, field := range namespaceModeFields {
		for _, hostConfig := range hostConfigs {
			for key, value := range hostConfig {
				if !strings.EqualFold(key, field) {
					continue
				}
				mode, ok := value.(string)
				if !ok {
					continue
				}
				ref, ok := filter.ContainerNamespaceRef(mode)
				if !ok || slices.Contains(refs, ref) {
					continue
				}
				refs = append(refs, ref)
			}
		}
	}
	return refs
}

// embeddedIdentifier is the identifier a reference is looked up under. A
// volume name is the exact bytes the daemon will see: Docker doesn't trim one,
// so a padded name is a different name, fails the name grammar and takes the
// normal 404 path rather than being authorized as its trimmed spelling. The
// other kinds are trimmed. A blank identifier names nothing.
func embeddedIdentifier(kind dockerresource.Kind, identifier string) (string, bool) {
	if strings.TrimSpace(identifier) == "" {
		return "", false
	}
	if kind == dockerresource.KindVolume || kind == kindClusterVolume {
		return identifier, true
	}
	return strings.TrimSpace(identifier), true
}

func appendEmbeddedOwnershipReference(refs *[]embeddedOwnershipReference, kind dockerresource.Kind, identifier, source string) {
	identifier, named := embeddedIdentifier(kind, identifier)
	if !named || slices.ContainsFunc(*refs, func(ref embeddedOwnershipReference) bool {
		return ref.kind == kind && ref.identifier == identifier
	}) {
		return
	}
	*refs = append(*refs, embeddedOwnershipReference{kind: kind, identifier: identifier, source: source})
}

// embeddedReferencesMax bounds the resources one compat container create or
// service spec is checked for. Each costs an inspect and the body is the
// client's to fill, the same bound libpod creates and builds have.
const embeddedReferencesMax = libpodCreateMaxReferences

const embeddedReferencesDenyTooMany = "owner policy denied %s that names more resources than it can authorize"

type embeddedRefKey struct {
	kind       dockerresource.Kind
	identifier string
}

// embeddedRefCollector gathers a body's embedded references in first-seen
// order, deduplicated through a map, and stops growing at
// embeddedReferencesMax distinct entries. overflow reports that a further
// distinct reference was dropped, so the caller refuses the request instead of
// authorizing a prefix of it.
type embeddedRefCollector struct {
	list     []embeddedOwnershipReference
	seen     map[embeddedRefKey]struct{}
	overflow bool
	// templated is the source of the first service value holding a SwarmKit
	// template. SwarmKit expands "{{...}}" in volume sources after the
	// request is authorized, so the literal text says nothing about which
	// volume or network the service ends up on.
	templated string
	// clusterGroup is the source of the first service cluster mount that
	// names a volume group. A group resolves to whichever volumes carry that
	// group when the task is scheduled, so no volume exists to authorize.
	clusterGroup string
}

// refuseTemplated records source when value holds a SwarmKit template.
func (c *embeddedRefCollector) refuseTemplated(value, source string) {
	if c.templated == "" && strings.Contains(value, "{{") {
		c.templated = source
	}
}

// refuseClusterGroup records source when value is a cluster volume group
// reference. Swarm reads the "group:" prefix of a cluster mount's source as a
// group name.
func (c *embeddedRefCollector) refuseClusterGroup(value, source string) {
	const prefix = "group:"
	trimmed := strings.TrimSpace(value)
	if c.clusterGroup == "" && len(trimmed) >= len(prefix) && strings.EqualFold(trimmed[:len(prefix)], prefix) {
		c.clusterGroup = source
	}
}

func (c *embeddedRefCollector) add(kind dockerresource.Kind, identifier, source string) {
	identifier, named := embeddedIdentifier(kind, identifier)
	if !named {
		return
	}
	key := embeddedRefKey{kind: kind, identifier: identifier}
	if _, dup := c.seen[key]; dup {
		return
	}
	if len(c.list) >= embeddedReferencesMax {
		c.overflow = true
		return
	}
	if c.seen == nil {
		c.seen = make(map[embeddedRefKey]struct{})
	}
	c.seen[key] = struct{}{}
	c.list = append(c.list, embeddedOwnershipReference{kind: kind, identifier: identifier, source: source})
}

// isCustomNetworkMode reports whether a container create's NetworkMode, or an
// EndpointsConfig key, can name a user-defined network the owner check has to
// cover. dockerd compares the built-in modes (default, bridge, host, none, and
// the container: prefix) with exact, case-sensitive string tests and resolves
// every other value as a network name by exact lookup, so "Host" or "BRIDGE"
// is an ordinary name that may belong to another owner. Only the exact
// spellings are exempt; ingress and docker_gwbridge are the built-in swarm
// networks, which carry no owner label.
//
// The "container:" and "ns:" prefixes are namespace joins only in their
// lowercase form. A "Container:x" mode is a network name for dockerd, and it
// is still collected as a namespace target separately, so both checks run.
func isCustomNetworkMode(raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	switch raw {
	case "default", "bridge", "host", "none", "ingress", "docker_gwbridge":
		return false
	}
	if strings.HasPrefix(raw, "container:") {
		if _, ok := filter.ContainerNamespaceRef(raw); ok {
			return false
		}
	}
	if strings.HasPrefix(raw, "ns:") {
		return false
	}
	return true
}

func addOwnerLabelToServiceBody(r *http.Request, labelKey, owner string) error {
	_, err := mutateServiceOwnershipBody(r, labelKey, owner)
	return err
}

func mutateServiceOwnershipBody(r *http.Request, labelKey, owner string) (*ownershipRequestReferences, error) {
	refs := &ownershipRequestReferences{}
	err := mutateJSONBody(r, func(decoded map[string]any) error {
		serviceLabels, err := filter.NestedObject(decoded, "Labels")
		if err != nil {
			return err
		}
		serviceLabels[labelKey] = owner
		for _, name := range filter.FoldedStrings(decoded, "Name") {
			refs.addLockName(dockerresource.KindService, name)
		}

		containerLabels, err := filter.NestedObjectPath(decoded, "TaskTemplate", "ContainerSpec", "Labels")
		if err != nil {
			return err
		}
		containerLabels[labelKey] = owner
		for _, taskTemplate := range filter.FoldedObjects(decoded, "TaskTemplate") {
			for _, containerSpec := range filter.FoldedObjects(taskTemplate, "ContainerSpec") {
				stampMountVolumeLabels(containerSpec, labelKey, owner)
			}
		}
		var overflow bool
		var templated, group string
		refs.embeddedResources, overflow, templated, group = collectServiceEmbeddedReferencesWithTemplates(decoded)
		switch {
		case overflow:
			refs.denyReason = fmt.Sprintf(embeddedReferencesDenyTooMany, "service spec")
		case templated != "":
			refs.denyReason = fmt.Sprintf("owner policy denied SwarmKit template in %s: templates expand after authorization", templated)
		case group != "":
			refs.denyReason = fmt.Sprintf("owner policy denied cluster volume group in %s: a group resolves to volumes that can't be authorized before scheduling", group)
		}
		return nil
	})
	return refs, err
}

func collectServiceEmbeddedReferences(decoded map[string]any) ([]embeddedOwnershipReference, bool) {
	list, overflow, _, _ := collectServiceEmbeddedReferencesWithTemplates(decoded)
	return list, overflow
}

// collectServiceEmbeddedReferencesWithTemplates also returns where a templated
// volume source or network target was found, and where a cluster volume group
// source was, or "" for each.
func collectServiceEmbeddedReferencesWithTemplates(decoded map[string]any) ([]embeddedOwnershipReference, bool, string, string) {
	refs := &embeddedRefCollector{}
	for _, taskTemplate := range filter.FoldedObjects(decoded, "TaskTemplate") {
		for _, containerSpec := range filter.FoldedObjects(taskTemplate, "ContainerSpec") {
			for _, image := range filter.FoldedStrings(containerSpec, "Image") {
				refs.add(dockerresource.KindImage, image, "service TaskTemplate.ContainerSpec.Image")
			}

			for _, mounts := range filter.FoldedArrays(containerSpec, "Mounts") {
				for _, value := range mounts {
					mount, ok := value.(map[string]any)
					if !ok {
						continue
					}
					// A cluster mount binds the Swarm cluster volume of that
					// name, which a local volume of the same name can shadow
					// in the generic inspect. It is authorized against every
					// volume the source can address. See volume_namespaces.go.
					kind := dockerresource.KindVolume
					switch {
					case filter.FoldedStringEquals(mount, "Type", "volume"):
					case filter.FoldedStringEquals(mount, "Type", "cluster"):
						kind = kindClusterVolume
					default:
						continue
					}
					for _, source := range filter.FoldedStrings(mount, "Source") {
						refs.refuseTemplated(source, "service TaskTemplate.ContainerSpec.Mounts")
						if kind == kindClusterVolume {
							refs.refuseClusterGroup(source, "service TaskTemplate.ContainerSpec.Mounts")
						}
						refs.add(kind, source, "service TaskTemplate.ContainerSpec.Mounts")
					}
				}
			}

			appendServiceObjectReferences(refs, containerSpec, "Secrets", "SecretID", "SecretName", dockerresource.KindSecret)
			appendServiceObjectReferences(refs, containerSpec, "Configs", "ConfigID", "ConfigName", dockerresource.KindConfig)
		}
	}

	appendServiceNetworkReferences(refs, decoded, "service Networks.Target")
	for _, taskTemplate := range filter.FoldedObjects(decoded, "TaskTemplate") {
		// Docker prefers TaskTemplate.Networks over the deprecated top-level
		// Networks and resolves its targets before scheduling, so an overlay
		// named only here is attached the same way.
		appendServiceNetworkReferences(refs, taskTemplate, "service TaskTemplate.Networks.Target")
	}
	return refs.list, refs.overflow, refs.templated, refs.clusterGroup
}

// isServiceNetworkReference reports whether a service network Target names a
// resource that needs an ownership check. Swarm resolves service targets by
// exact name, so "Default", "None", "INGRESS" and "docker_gwbridge" are
// ordinary (creatable) overlays, not the built-ins container modes exempt by
// case-insensitive match. Only the exact, lowercase "host" and "bridge" are
// skipped; every other non-empty target is a network reference.
func isServiceNetworkReference(target string) bool {
	if strings.TrimSpace(target) == "" {
		return false
	}
	return target != "host" && target != "bridge"
}

func appendServiceNetworkReferences(refs *embeddedRefCollector, parent map[string]any, source string) {
	for _, networks := range filter.FoldedArrays(parent, "Networks") {
		for _, value := range networks {
			network, ok := value.(map[string]any)
			if !ok {
				continue
			}
			for _, target := range filter.FoldedStrings(network, "Target") {
				refs.refuseTemplated(target, source)
				if isServiceNetworkReference(target) {
					refs.add(dockerresource.KindNetwork, target, source)
				}
			}
		}
	}
}

func appendServiceObjectReferences(
	refs *embeddedRefCollector,
	containerSpec map[string]any,
	arrayKey, idKey, nameKey string,
	kind dockerresource.Kind,
) {
	for _, values := range filter.FoldedArrays(containerSpec, arrayKey) {
		for _, value := range values {
			object, ok := value.(map[string]any)
			if !ok {
				continue
			}
			identifiers := filter.FoldedStrings(object, idKey)
			if !slices.ContainsFunc(identifiers, func(identifier string) bool {
				return strings.TrimSpace(identifier) != ""
			}) {
				identifiers = filter.FoldedStrings(object, nameKey)
			}
			for _, identifier := range identifiers {
				refs.add(kind, identifier, "service TaskTemplate.ContainerSpec."+arrayKey)
			}
		}
	}
}

// mutateBuildOwnershipRequest stamps the owner label into the build query and
// returns the image names the request has to be authorized for.
//
// The names are read from the query as it arrived, and the stamp is written
// whether or not they can be: a warn or audit rollout forwards the request it
// would have denied, and a name this layer cannot read is no reason for the
// image to arrive without its owner label.
func mutateBuildOwnershipRequest(r *http.Request, normPath string, opts Options) (*ownershipRequestReferences, error) {
	destinations, denyReason := buildImageDestinations(r.URL.RawQuery, normPath, opts.UpstreamFlavor)
	if err := addOwnerLabelToBuildQuery(r, opts.LabelKey, opts.Owner); err != nil {
		return nil, err
	}
	return &ownershipRequestReferences{imageDestinations: destinations, denyReason: denyReason}, nil
}

func addOwnerLabelToBuildQuery(r *http.Request, labelKey, owner string) error {
	query := r.URL.Query()

	// Refuse a build that unsets the owner label. Podman's builder applies
	// `unsetlabel` AFTER the `labels` it set, so `unsetlabel=<owner key>`
	// strips the stamp this function writes and commits an image with no
	// owner (buildah 1.43.2 imagebuildah commit(): the unsetLabels loop runs
	// after the config-label loop). Podman folds the key's case through
	// gorilla/schema, so every spelling is checked; the value is matched
	// exactly because buildah's UnsetLabel deletes by exact key. dockerd has
	// no `unsetlabel` parameter, so a dockerd upstream never trips this.
	for key, values := range query {
		if !strings.EqualFold(key, "unsetlabel") {
			continue
		}
		if slices.Contains(values, labelKey) {
			return fmt.Errorf("build unsets the owner label %q", labelKey)
		}
	}

	// Read the client's `labels` under any spelling and collapse it to the
	// one canonical lowercase key. Podman decodes `labels` case-insensitively
	// and keeps the last value, while dockerd reads the exact lowercase key,
	// so a `Labels=` left beside the stamped `labels` could win on a Podman
	// upstream and drop the owner. A legitimate client sends the parameter
	// once, so more than one occurrence across every spelling and repeat is
	// ambiguous and refused rather than guessed at. Every case variant is
	// removed before the canonical key is written, so none survives the stamp.
	var encoded string
	occurrences := 0
	for key, values := range query {
		if !strings.EqualFold(key, "labels") {
			continue
		}
		occurrences += len(values)
		if len(values) > 0 {
			encoded = values[len(values)-1]
		}
		delete(query, key)
	}
	if occurrences > 1 {
		return fmt.Errorf("build labels parameter is ambiguous across case-variant or repeated keys")
	}

	labels := make(map[string]string)
	if encoded != "" {
		if err := json.NewDecoder(strings.NewReader(encoded)).Decode(&labels); err != nil {
			return fmt.Errorf("decode build labels: %w", err)
		}
	}
	if labels == nil {
		labels = make(map[string]string)
	}
	labels[labelKey] = owner
	marshaled, err := json.Marshal(labels)
	if err != nil {
		return fmt.Errorf("encode build labels: %w", err)
	}
	query.Set("labels", string(marshaled))
	r.URL.RawQuery = query.Encode()
	return nil
}

func addOwnerLabelFilter(r *http.Request, normPath, labelKey, owner string, podmanUpstream bool) error {
	query := r.URL.Query()
	filters, err := dockerfilters.Decode(query.Get("filters"))
	if err != nil {
		return err
	}
	filterKey := ownerFilterKey(normPath)
	label := labelKey + "=" + owner
	// Which client-supplied values under this key survive:
	//
	//   - List and prune endpoints keep every client selector whose label key
	//     is not an enforced key. Both engines AND repeated `label` values
	//     (Docker filters.Args.MatchKVList, Podman MatchLabelFilters and
	//     libimage), so an extra client selector can only narrow the result.
	//     Docker Compose finds a service's container through such selectors
	//     (project, service, oneoff), so dropping them made `compose exec`
	//     land in the wrong container.
	//   - A client value whose key equals an enforced key (the owner label key
	//     or the key of a selector sockguard injected) is dropped. Swarm's
	//     control-plane lists fold `label` into a map[string]string keyed by
	//     label key over a randomly-ordered Args.Get, so a same-key client
	//     value can displace the proxy-enforced one. Values with other keys
	//     fold to different entries and still AND.
	//   - Event paths and /libpod/images/prune keep only the enforced
	//     selectors (see enforcedSelectorsOnlyPath). Podman ORs repeated
	//     `label` values on its event filter, so a kept client selector would
	//     widen the stream to other owners' events, and its image prune reads
	//     only the first value. This holds whatever the upstream flavor, which
	//     may be misdetected.
	//   - Negated client values (`k!=v`) are dropped on every path, and values
	//     containing `!=` after the first `=` are dropped on Podman image
	//     lists only, because libimage rejects both with a 500.
	//
	// Selectors sockguard itself injected earlier in the chain always survive.
	// The visibility middleware runs first and writes the same key, and
	// replacing its selectors left the request owner-scoped but not
	// visibility-scoped. See internal/dockerfilters/injected.go for the
	// daemon-side matchers that make the AND true.
	injected := dockerfilters.InjectedSelectors(r, filterKey)
	values := make([]string, 0, len(injected)+1)
	seen := make(map[string]struct{}, len(injected)+1)
	values = append(values, label)
	seen[label] = struct{}{}
	for _, selector := range injected {
		if _, dup := seen[selector]; !dup {
			seen[selector] = struct{}{}
			values = append(values, selector)
		}
	}
	if !enforcedSelectorsOnlyPath(normPath) {
		enforced := map[string]struct{}{selectorLabelKey(label): {}}
		for _, selector := range injected {
			enforced[selectorLabelKey(selector)] = struct{}{}
		}
		podmanImageList := podmanUpstream && (normPath == "/images/json" || normPath == libpodPrefix+"images/json")
		for _, clientValue := range filters[filterKey] {
			if clientValue == "" {
				continue
			}
			// `key!=value` is negation. Negation belongs under the separate
			// `label!` filter key, and libimage rejects it under `label`, so
			// it is dropped on every path. A `!=` that only appears after the
			// first `=` is an equality filter on a value containing `!=`
			// (Docker reads `note=hello!=world` as label note), so it is kept.
			if isNegatedSelector(clientValue) {
				continue
			}
			// libimage (Podman image filters) splits on `!=` before `=`, so
			// even an equality value containing `!=` makes Podman image lists
			// answer 500 ("invalid image filter"). Drop it on those paths.
			if podmanImageList && strings.Contains(clientValue, "!=") {
				continue
			}
			if _, collides := enforced[selectorLabelKey(clientValue)]; collides {
				continue
			}
			if _, dup := seen[clientValue]; !dup {
				seen[clientValue] = struct{}{}
				values = append(values, clientValue)
			}
		}
	}
	filters[filterKey] = values
	encoded, err := json.Marshal(filters)
	if err != nil {
		return fmt.Errorf("encode filters: %w", err)
	}
	query.Set("filters", string(encoded))
	r.URL.RawQuery = query.Encode()
	return nil
}

// selectorLabelKey returns the label key a `label` filter value targets: the
// text before the first `=` (the whole value when there is none), trimmed, with
// one trailing `!` removed so `key!=value` maps to `key`.
func selectorLabelKey(selector string) string {
	key, _, _ := strings.Cut(selector, "=")
	key = strings.TrimSpace(key)
	return strings.TrimSuffix(key, "!")
}

// isNegatedSelector reports whether a `label` filter value is `key!=value`:
// the text before the first `=`, trimmed, ends with `!`.
func isNegatedSelector(selector string) bool {
	key, _, _ := strings.Cut(selector, "=")
	return strings.HasSuffix(strings.TrimSpace(key), "!")
}

// mutateJSONBody decodes the request body, runs mutate on the decoded object,
// and replaces the body with the re-marshaled result.
func mutateJSONBody(r *http.Request, mutate func(map[string]any) error) error {
	_, decoded, err := decodeOwnershipJSONBody(r)
	if err != nil {
		return err
	}
	if err := mutate(decoded); err != nil {
		return err
	}

	encoded, err := json.Marshal(decoded)
	if err != nil {
		return fmt.Errorf("encode request body: %w", err)
	}
	r.ContentLength = int64(len(encoded))
	r.Body = io.NopCloser(bytes.NewReader(encoded))
	return nil
}

// inspectJSONBody runs the same read, decode and ambiguity checks as
// mutateJSONBody for a read-only callback, then restores the original bytes
// so the daemon receives the body exactly as the client sent it.
func inspectJSONBody(r *http.Request, inspect func(map[string]any) error) error {
	body, decoded, err := decodeOwnershipJSONBody(r)
	if err != nil {
		return err
	}
	if err := inspect(decoded); err != nil {
		return err
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	return nil
}

// decodeOwnershipJSONBody reads the bounded request body and decodes it into
// an object, refusing ambiguous keys. It returns the raw bytes alongside the
// decoded tree.
func decodeOwnershipJSONBody(r *http.Request) ([]byte, map[string]any, error) {
	if r.Body == nil {
		return nil, nil, fmt.Errorf("request body is required")
	}
	// Read one byte past the limit so we can distinguish at-limit from
	// over-limit without giving the client room to OOM the proxy.
	body, err := io.ReadAll(io.LimitReader(r.Body, maxOwnershipBodyBytes+1))
	if closeErr := r.Body.Close(); err == nil && closeErr != nil {
		err = closeErr
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read request body: %w", err)
	}
	if int64(len(body)) > maxOwnershipBodyBytes {
		return nil, nil, fmt.Errorf("request body exceeds %d byte limit", maxOwnershipBodyBytes)
	}
	if len(body) == 0 {
		return nil, nil, fmt.Errorf("request body is required")
	}
	// UseNumber preserves JSON numbers as json.Number (underlying string)
	// instead of coercing them to float64. That matters because the default
	// map[string]any decode path silently truncates any Docker container
	// create field with a 53-bit-or-larger integer — memory limits, pid
	// caps, CPU shares — on the re-encode pass. json.Number round-trips
	// exact digits whether we touch the field or not.
	var decoded map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&decoded); err != nil {
		return nil, nil, fmt.Errorf("decode request body: %w", err)
	}
	// json.Decode into map[string]any does not error on a JSON null literal —
	// it simply leaves the map as nil. Reject it explicitly: a null body is
	// not a valid Docker API payload, and passing nil to the mutate callback
	// would panic when it tries to write into the map.
	if decoded == nil {
		return nil, nil, fmt.Errorf("decode request body: JSON null is not a valid object")
	}
	// Owner-label stamping re-marshals the whole body through a map, and
	// json.Marshal re-sorts the keys — so a duplicate case-variant key (e.g.
	// "hostconfig" beside the filter-inspected "HostConfig") could be reordered
	// into the last position the daemon honors, smuggling a value the filter
	// already cleared past its check. Reject such a body fail-closed before we
	// touch it. See filter.RejectDuplicateCaseVariantJSONKeys.
	//
	// Scan the original bytes because decoding into a map collapses identical
	// repeated keys. Keep the decoded-tree check for decoder-divergent key
	// diagnostics, preserving their ordering and rollout behavior.
	if repeated := filter.RejectRepeatedJSONKeys(body); repeated != nil {
		return nil, nil, fmt.Errorf("ambiguous request body: %w", repeated)
	}
	repeated, divergent := filter.InspectJSONValueKeys(decoded)
	if repeated != nil {
		return nil, nil, fmt.Errorf("ambiguous request body: %w", repeated)
	}
	// The same walk finds a key holding a character the engines' JSON
	// decoders match to a field name differently. Stamping doesn't make such
	// a key safe, since the re-marshal keeps an unknown key exactly as the
	// client spelled it, so enforce refuses the body the way the inspectors
	// do.
	//
	// Warn and audit forward what enforce refuses, and the body goes on to be
	// stamped like any other. That is sound for two reasons. The key and its
	// value go out exactly as they came in, and with no repeated key in the
	// tree the sort changes no decoder's reading of anything else. And
	// filter.NestedObject writes the owner label under the exact label key
	// whatever spelling the client used, so every decoder binds the stamp.
	// No decoder binds a second key to those labels: that would take a key
	// that lowers to the label key's name without folding to it, which only
	// U+0130 standing in for an "i" does, and the one label key with an "i"
	// in its path is a service's TaskTemplate.ContainerSpec.Labels, on a
	// route only dockerd serves.
	if divergent != nil {
		refusal := &ambiguousBodyKeyError{reason: filter.AmbiguousRequestBodyReason(divergent)}
		// The filter middleware leaves the request's meta on its context,
		// which is where imageLoadOwnershipReferences reads it too.
		meta := logging.Meta(r.Context())
		if !meta.AllowsPassThrough() {
			return nil, nil, refusal
		}
		meta.Decision = logging.DecisionWouldDeny
		meta.ReasonCode = filter.ReasonCodeRequestBodyAmbiguous
		meta.Reason = refusal.reason
	}
	return body, decoded, nil
}

// ambiguousBodyKeyError is the refusal of a body for a key holding a
// character the engines' JSON decoders match differently. It is its own type
// so the middleware reports it under the inspectors' reason code and not as
// owner_request_invalid, which a body nothing can stamp keeps.
type ambiguousBodyKeyError struct {
	reason string
}

func (e *ambiguousBodyKeyError) Error() string {
	return e.reason
}

func (u upstreamInspector) inspectResource(ctx context.Context, kind dockerresource.Kind, identifier string) (map[string]string, bool, error) {
	target, ok := dockerresource.InspectPath(kind, identifier)
	if !ok {
		return nil, false, fmt.Errorf("unsupported resource kind %q", kind)
	}
	volumeLabelKey, bothNamespaces := volumeNamespacesLabelKey(ctx)
	bothNamespaces = bothNamespaces && kind == dockerresource.KindVolume
	if bothNamespaces {
		target = volumeNamespacesListPath(identifier)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+target, nil) // #nosec G704 -- InspectPath accepts only a validated engine resource identifier.
	if err != nil {
		return nil, false, fmt.Errorf("build inspect %s request: %w", kind, err)
	}
	resp, err := u.client.Do(req) // #nosec G704 -- the inspector client targets the local container-engine socket, not the URL host.
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()

	exact := kind == dockerresource.KindSecret && exactSecretLookup(ctx)
	canonicalNetwork := kind == dockerresource.KindNetwork && networkDeleteName(ctx)
	exactImage := kind == dockerresource.KindImage && imageVolumeID(ctx)
	limit := filter.ResponseBodyLimit()
	if exact {
		limit = min(limit, secretLookupMaxBody)
	}
	if canonicalNetwork || exactImage || bothNamespaces {
		limit = min(limit, maxOwnershipBodyBytes)
	}

	if resp.StatusCode == http.StatusNotFound {
		if kind == dockerresource.KindContainer || kind == dockerresource.KindImage {
			logging.Meta(ctx).RecordInspectedIdentity(string(kind), identifier, "", false)
		}
		return nil, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		if exact {
			body, err := httpjson.ReadResponseBody(resp, limit)
			if err != nil {
				return nil, false, fmt.Errorf("inspect %s %q: %w", kind, identifier, err)
			}
			if secretLookupAmbiguousPrefix(body) {
				return nil, false, nil
			}
		}
		return nil, false, fmt.Errorf("inspect %s %q: upstream returned %s", kind, identifier, resp.Status)
	}

	body, err := httpjson.ReadResponseBody(resp, limit)
	if err != nil {
		return nil, false, fmt.Errorf("inspect %s %q: %w", kind, identifier, err)
	}
	reader := bytes.NewReader(body)
	if kind == dockerresource.KindVolume && !bothNamespaces && localVolumeOnly(ctx) && isClusterVolumeInspect(body) {
		return nil, false, nil
	}
	if bothNamespaces {
		return decodeVolumeNamespaces(reader, identifier, volumeLabelKey)
	}
	if exact {
		return decodeExactSecret(reader, identifier)
	}
	if canonicalNetwork {
		return decodeNetworkDeleteName(reader, identifier)
	}
	if exactImage {
		return decodeImageVolumeID(reader, identifier)
	}
	labels, err := dockerresource.DecodeLabels(reader, kind)
	if err != nil {
		return nil, false, err
	}
	recordResolvedIdentity(ctx, kind, identifier, body)
	if sink := imageBatchInspectsFrom(ctx); sink != nil && kind == dockerresource.KindImage {
		sink.record(identifier, body)
	}
	recordMemberAttributes(ctx, kind, identifier, body)
	return labels, true, nil
}

// recordResolvedIdentity leaves the immutable ID an inspect resolved identifier
// to on the request, for the identity pin that runs after authorization. Only
// containers and images are pinned. An inspect body without a usable ID is
// recorded as found with an empty ID, which the pin treats as a refusal.
func recordResolvedIdentity(ctx context.Context, kind dockerresource.Kind, identifier string, body []byte) {
	if kind != dockerresource.KindContainer && kind != dockerresource.KindImage {
		return
	}
	id, err := dockerresource.DecodeID(bytes.NewReader(body), kind)
	if err != nil || !dockerresource.ValidID(id) {
		id = ""
	}
	logging.Meta(ctx).RecordInspectedIdentity(string(kind), identifier, id, true)
}

func (u upstreamInspector) inspectExec(ctx context.Context, identifier string) (string, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/exec/"+url.PathEscape(identifier)+"/json", nil) // #nosec G704 -- the fixed local-engine URL contains only a path-escaped identifier.
	if err != nil {
		return "", false, fmt.Errorf("build inspect exec request: %w", err)
	}
	resp, err := u.client.Do(req) // #nosec G704 -- the inspector client targets the local container-engine socket, not the URL host.
	if err != nil {
		return "", false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return "", false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", false, fmt.Errorf("inspect exec %q: upstream returned %s", identifier, resp.Status)
	}

	body, err := httpjson.ReadResponseBody(resp, filter.ResponseBodyLimit())
	if err != nil {
		return "", false, fmt.Errorf("inspect exec %q: %w", identifier, err)
	}
	var payload struct {
		ContainerID string `json:"ContainerID"`
	}
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&payload); err != nil {
		return "", false, err
	}
	if payload.ContainerID == "" {
		return "", false, fmt.Errorf("inspect exec %q: empty container id", identifier)
	}
	return payload.ContainerID, true, nil
}
