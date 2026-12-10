package filter

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
)

// network_internal.go holds require_internal_networks, the opt-in gate for
// sandboxing a client: every network a Docker container create or network
// connect puts a container on has to be one created with internal: true, which
// has no external egress.
//
// It runs in ResourceLimitGuard, after ownership, next to the allowed_networks
// gate it shares the network lookup with. Whether a network is internal is the
// daemon's answer, so each reference is resolved with GET /networks/{ref} and
// the reference is passed through as written: the daemon resolves a name, an
// ID or an ID prefix, and this file doesn't reimplement that.

const reasonCodeNetworkNotInternal = "network_not_internal"

// internalNetworkModeRefs classifies HostConfig.NetworkMode for
// require_internal_networks. "none" has no networking and passes. The default
// bridge ("", "default", "bridge") and "host" are never internal. A mode that
// joins a namespace that already exists (container:<id>, ns:<path>,
// slirp4netns, pasta, service:<name>) would need more lookups to verify, so it
// is refused. Anything else names a network and is resolved.
//
// An empty mode with endpoints is not the default bridge: dockerd takes the
// first endpoint's network as the mode, and every endpoint is checked anyway.
// The reserved spellings match exactly, the way dockerd compares them, so
// "Host" or "None" is the name of a network and goes through the lookup. The
// namespace-joining refusals stay case-insensitive, since refusing a lookalike
// is the safe side.
func internalNetworkModeRefs(mode string, hasEndpoints bool, into *networkRefs) {
	lower := strings.ToLower(strings.TrimSpace(mode))
	switch {
	case mode == "none":
	case mode == "" && hasEndpoints:
	case mode == "", mode == "default":
		into.setRefusal("the container would join the default bridge network, which is not internal")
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

// internalNetworks reads the networks a Docker container create joins: the
// mode and every EndpointsConfig key, each with the NetworkID sent beside it.
func (req exposureDockerCreate) internalNetworks() networkRefs {
	var refs networkRefs
	internalNetworkModeRefs(req.HostConfig.NetworkMode, len(req.NetworkingConfig.EndpointsConfig) > 0, &refs)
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
