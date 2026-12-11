package filter

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/queryparam"
)

// network_internal.go holds require_internal_networks, the opt-in gate for
// sandboxing a client: every network a Docker container create or network
// connect puts a container on has to be one created with internal: true, which
// has no external egress. A Docker build is held to the same rule through its
// networkmode query parameter, and the BuildKit tunnel through
// buildkitproxy.SolvePolicy.RequireInternalNetworks.
//
// It runs in ResourceLimitGuard, after ownership, next to the allowed_networks
// gate it shares the network lookup with. Whether a network is internal is the
// daemon's answer, so each reference is resolved with GET /networks/{ref} and
// the reference is passed through as written: the daemon resolves a name, an
// ID or an ID prefix, and this file doesn't reimplement that.

const reasonCodeNetworkNotInternal = "network_not_internal"

// requireInternalNetworks reports whether either spelling of the option is on:
// container_create.require_internal_networks or network.require_internal_networks.
// Either one turns on both the Docker create check and the connect check.
func (p PolicyConfig) requireInternalNetworks() bool {
	return p.ContainerCreate.NetworkExposure.RequireInternalNetworks || p.Network.RequireInternalNetworks
}

// buildOptions is Build with the profile's require_internal_networks copied in,
// so the build inspector can inspect for a syntax frontend while it is on.
func (p PolicyConfig) buildOptions() BuildOptions {
	opts := p.Build
	opts.requireInternalNetworks = p.requireInternalNetworks()
	return opts
}

// uncoveredInternalRouteSubject names a route that can put a container on a
// network but that require_internal_networks has no check for, or "" for any
// other route. With the option on these are refused outright.
func uncoveredInternalRouteSubject(normalizedPath string) string {
	switch {
	case isLibpodContainerCreatePath(normalizedPath):
		return "libpod container create"
	case isLibpodNetworkConnectPath(normalizedPath):
		return "libpod network connect"
	case isLibpodPodCreatePath(normalizedPath):
		return "libpod pod create"
	case isLibpodPlayKubeCreatePath(normalizedPath):
		return "libpod play kube"
	case isLibpodContainerRestorePath(normalizedPath):
		return "libpod container restore"
	case isLibpodQuadletInstallPath(normalizedPath):
		return "libpod quadlet install"
	case isLibpodBuildPath(normalizedPath):
		return "libpod build"
	case isServiceWritePath(normalizedPath):
		return "service write"
	default:
		return ""
	}
}

// refuseUncoveredInternalRoute refuses the routes require_internal_networks
// doesn't cover while it is on, instead of leaving them as a way around it. It
// returns false when a response was written. In warn and audit profiles the
// refusal is logged as would_deny and the request carries on.
func (g *resourceLimitGuard) refuseUncoveredInternalRoute(w http.ResponseWriter, r *http.Request, normalizedPath string, policy PolicyConfig) bool {
	if !policy.requireInternalNetworks() {
		return true
	}
	subject := uncoveredInternalRouteSubject(normalizedPath)
	if subject == "" {
		return true
	}
	return !g.exposureDeny(w, r, http.StatusForbidden, reasonCodeNetworkNotInternal,
		subject+" denied: require_internal_networks does not cover this route, so it is refused while the option is set", policy.DenyResponseVerbosity)
}

// internalNetworkModeRefs classifies HostConfig.NetworkMode for
// require_internal_networks. "none" has no networking and passes. The default
// bridge ("", "default", "bridge") and "host" are never internal. A mode that
// joins a namespace that already exists (container:<id>, ns:<path>,
// slirp4netns, pasta, service:<name>) would need more lookups to verify, so it
// is refused. Anything else names a network and is resolved.
//
// An empty mode is refused even with endpoints. Whether dockerd takes the first
// endpoint's network as the mode, or keeps the default bridge and attaches the
// endpoints beside it, is not something sockguard verifies, so the client has
// to set NetworkMode to the internal network.
// The reserved spellings match exactly, the way dockerd compares them, so
// "Host" or "None" is the name of a network and goes through the lookup. The
// namespace-joining refusals stay case-insensitive, since refusing a lookalike
// is the safe side.
func internalNetworkModeRefs(mode string, into *networkRefs) {
	lower := strings.ToLower(strings.TrimSpace(mode))
	switch {
	case mode == "none":
	case mode == "":
		into.setRefusal("an empty NetworkMode is not allowed, so set NetworkMode to the internal network")
	case mode == "default":
		into.setRefusal(fmt.Sprintf("network mode %+q is the default bridge network, which is not internal", echoRefusedKey(mode)))
	case mode == "bridge", mode == "host":
		into.setRefusal(fmt.Sprintf("network mode %+q is not an internal network", echoRefusedKey(mode)))
	case strings.HasPrefix(lower, "container:"), strings.HasPrefix(lower, "ns:"),
		lower == "slirp4netns", lower == "pasta", strings.HasPrefix(lower, "service:"):
		into.setRefusal(fmt.Sprintf("network mode %+q joins a namespace that require_internal_networks can't verify", echoRefusedKey(mode)))
	default:
		into.add(mode)
	}
}

func (n *networkRefs) setRefusal(reason string) {
	if n.refusal == "" {
		n.refusal = reason
	}
}

// buildInternalNetworks reads the network a Docker POST /build runs its RUN
// steps on, from the networkmode query parameter. A build with no networkmode
// (or an empty one) uses the default network, which has egress for both the
// classic builder and BuildKit, so it is refused and only "none" or an internal
// network passes. The parameter is read through queryparam like every other
// build parameter, so a repeated or oddly spelled networkmode is refused rather
// than guessed at: dockerd and Podman don't agree on which copy they read.
func buildInternalNetworks(query url.Values) networkRefs {
	var refs networkRefs
	mode, _, ok := queryparam.Scalar(query, "networkmode")
	switch {
	case !ok:
		refs.setRefusal(fmt.Sprintf("ambiguous networkmode query parameter (repeated, or not spelled %q)", "networkmode"))
	case mode == "":
		refs.setRefusal("a build without networkmode=none runs on the default network, which is not internal, so pass networkmode=none (docker build --network none)")
	default:
		internalNetworkModeRefs(mode, &refs)
	}
	return refs
}

// guardBuildInternalNetworks holds POST /build to require_internal_networks.
// It returns false when a response was written.
func (g *resourceLimitGuard) guardBuildInternalNetworks(w http.ResponseWriter, r *http.Request, policy PolicyConfig) bool {
	if !policy.requireInternalNetworks() {
		return true
	}
	return g.enforceInternalNetworks(w, r, "build", buildInternalNetworks(logging.RequestQuery(r)), policy.DenyResponseVerbosity)
}

// internalNetworks reads the networks a Docker container create joins: the
// mode and every EndpointsConfig key, each with the NetworkID sent beside it.
func (req exposureDockerCreate) internalNetworks() networkRefs {
	var refs networkRefs
	internalNetworkModeRefs(req.HostConfig.NetworkMode, &refs)
	keys := make([]string, 0, len(req.NetworkingConfig.EndpointsConfig))
	for key := range req.NetworkingConfig.EndpointsConfig {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		if key == "" {
			refs.setRefusal("an endpoint config has an empty network name, so it can't be shown to be internal")
			continue
		}
		refs.add(key)
		var endpoint struct {
			NetworkID string `json:"NetworkID"`
		}
		if err := json.Unmarshal(req.NetworkingConfig.EndpointsConfig[key], &endpoint); err != nil {
			refs.setRefusal(fmt.Sprintf("endpoint config for %+q could not be decoded", echoRefusedKey(key)))
			continue
		}
		refs.bind(key, endpoint.NetworkID)
	}
	return refs
}

// networkLookup is one resolved reference, kept for the rest of the request.
type networkLookup struct {
	network NetworkInspectResult
	found   bool
}

// enforceInternalNetworks requires every reference, and every endpoint
// NetworkID sent beside one (dockerd prefers it to the key), to resolve to an
// internal network. Each distinct reference is looked up once. A reference the
// daemon doesn't know is a 403 and a failed lookup is a 502, never a pass. It
// returns false when a response was written.
func (g *resourceLimitGuard) enforceInternalNetworks(w http.ResponseWriter, r *http.Request, subject string, refs networkRefs, verbosity DenyResponseVerbosity) bool {
	if refs.refusal != "" {
		if g.exposureDeny(w, r, http.StatusForbidden, reasonCodeNetworkNotInternal,
			fmt.Sprintf("%s denied: %s", subject, refs.refusal), verbosity) {
			return false
		}
	}
	resolved := make(map[string]networkLookup, len(refs.refs))
	for _, ref := range refs.refs {
		if !g.requireInternalRef(w, r, subject, ref, resolved, verbosity) {
			return false
		}
		if bound := refs.bound[ref]; bound != "" && bound != ref {
			if !g.requireInternalRef(w, r, subject, bound, resolved, verbosity) {
				return false
			}
		}
	}
	return true
}

// requireInternalRef checks one reference. It returns false when a response
// was written.
func (g *resourceLimitGuard) requireInternalRef(w http.ResponseWriter, r *http.Request, subject, ref string, resolved map[string]networkLookup, verbosity DenyResponseVerbosity) bool {
	lookup, seen := resolved[ref]
	if !seen {
		if g.inspectNetwork == nil {
			g.exposureDeny(w, r, http.StatusBadGateway, reasonCodeRequestBodyInspectionFailed,
				subject+" denied: network verification unavailable", verbosity)
			return false
		}
		network, found, err := g.inspectNetwork(r.Context(), ref)
		if err != nil {
			logRequestError(g.logger, r, slog.LevelError, "failed to inspect network for require_internal_networks", err)
			g.exposureDeny(w, r, http.StatusBadGateway, reasonCodeRequestBodyInspectionFailed,
				subject+" denied: network verification unavailable", verbosity)
			return false
		}
		lookup = networkLookup{network: network, found: found}
		resolved[ref] = lookup
	}
	if !lookup.found {
		return !g.exposureDeny(w, r, http.StatusForbidden, reasonCodeNetworkNotInternal,
			fmt.Sprintf("%s denied: network %+q does not exist, so it can't be shown to be internal", subject, echoRefusedKey(ref)), verbosity)
	}
	if !lookup.network.Internal {
		return !g.exposureDeny(w, r, http.StatusForbidden, reasonCodeNetworkNotInternal,
			fmt.Sprintf("%s denied: network %+q is not internal, and require_internal_networks is set", subject, echoRefusedKey(ref)), verbosity)
	}
	return true
}

// guardBuildNetworkMode holds POST /build's networkmode to the create-side
// network gates of the same profile. A classic build copies networkmode into
// the HostConfig of each RUN container, so a mode a container create would be
// refused (another container's namespace, a network outside allowed_networks)
// has to be refused here too. It returns false when a response was written.
func (g *resourceLimitGuard) guardBuildNetworkMode(w http.ResponseWriter, r *http.Request, policy PolicyConfig) bool {
	cc := policy.ContainerCreate
	allowed := cc.NetworkExposure.AllowedNetworks
	if !cc.RestrictNamespaceSharing && len(allowed) == 0 {
		return true
	}
	mode, _, ok := queryparam.Scalar(logging.RequestQuery(r), "networkmode")
	if !ok {
		return !g.exposureDeny(w, r, http.StatusForbidden, reasonCodeRequestBodyPolicyDenied,
			ambiguousQueryReason("build", "networkmode"), policy.DenyResponseVerbosity)
	}
	if cc.RestrictNamespaceSharing {
		if reason := buildNamespaceSharingReason(mode, cc.AllowedNamespaceSharingContainers); reason != "" {
			return !g.exposureDeny(w, r, http.StatusForbidden, reasonCodeRequestBodyPolicyDenied, reason, policy.DenyResponseVerbosity)
		}
	}
	var refs networkRefs
	dockerNetworkModeRefs(mode, &refs)
	return g.enforceNetworkRefs(w, r, "build", refs, allowed, policy.Build.AllowHostNetwork, policy.DenyResponseVerbosity)
}

// buildNamespaceSharingReason is restrict_namespace_sharing applied to a
// build's networkmode, with the same allowlist a container create uses.
func buildNamespaceSharingReason(mode string, allowedContainers []string) string {
	if isNamespacePathMode(mode) {
		return "build denied: network namespace joined by path is not allowed while namespace sharing is restricted"
	}
	ref, ok := ContainerNamespaceRef(mode)
	if !ok {
		return ""
	}
	if len(allowedContainers) == 0 {
		return "build denied: network namespace sharing with another container is not allowed"
	}
	if !slices.Contains(normalizeStringList(allowedContainers), ref) {
		return fmt.Sprintf("build denied: namespace-sharing target %q is not in the allowed list", echoRefusedKey(ref))
	}
	return ""
}
