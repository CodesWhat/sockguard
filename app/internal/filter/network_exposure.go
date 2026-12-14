package filter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// network_exposure.go holds the opt-in gates on what a create publishes and
// which networks it joins: deny_published_ports, allowed_port_host_ips and
// allowed_networks, on Docker container create, libpod container create,
// service create and update, and network connect.
//
// They sit in ResourceLimitGuard instead of the body inspectors because
// allowed_networks needs the daemon: a caller can name a network by ID or ID
// prefix, so the listed names are compared with the Name the daemon resolves
// each reference to, never with the reference itself. The guard runs after the
// inspectors, ownership and visibility, with the same per-profile policy.
//
// Undecodable bodies are forwarded without a verdict here. The inspectors
// ahead of the guard already refused them under enforce, and the daemon's own
// decoder refuses them again.

// NetworkExposureOptions are the three gates one surface carries. The zero
// value enforces nothing.
type NetworkExposureOptions struct {
	// DenyPublishedPorts refuses any published port.
	DenyPublishedPorts bool
	// AllowedPortHostIPs, when non-empty and ports are published, requires
	// every binding's host IP to be listed. An empty host IP binds every
	// interface and counts as 0.0.0.0.
	AllowedPortHostIPs []string
	// AllowedNetworks, when non-empty, requires every network joined to
	// resolve to a listed network name.
	AllowedNetworks []string
	// RequireInternalNetworks requires every network a Docker container create
	// or network connect joins to resolve, through the daemon, to a network
	// created with internal: true. Docker-compat routes only: the routes it
	// doesn't cover are refused while it is set (see
	// uncoveredInternalRouteSubject). NetworkOptions.RequireInternalNetworks
	// turns on the same checks.
	RequireInternalNetworks bool
}

func (o NetworkExposureOptions) portsActive() bool {
	return o.DenyPublishedPorts || len(o.AllowedPortHostIPs) > 0
}

func (o NetworkExposureOptions) active() bool {
	return o.portsActive() || len(o.AllowedNetworks) > 0 || o.RequireInternalNetworks
}

// publishedBinding is one published port reduced to what the host IP gate
// reads. An empty hostIP means every interface.
type publishedBinding struct {
	hostIP string
}

// allIfacesHostIP is what an empty host IP, and a published port with no
// host IP field at all, binds.
const allIfacesHostIP = "0.0.0.0"

// normalizeHostIP parses a bind address the way the engines do (net.ParseIP:
// no padding, brackets or zone) and unmaps 4in6 so 127.0.0.1 and ::ffff:127.0.0.1
// compare equal. An empty address is the all-interfaces literal.
func normalizeHostIP(raw string) (netip.Addr, bool) {
	if raw == "" {
		raw = allIfacesHostIP
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// allowedHostIPSet normalizes the configured list. Entries that don't parse
// are skipped; config validation refuses them before they get here.
func allowedHostIPSet(entries []string) []netip.Addr {
	out := make([]netip.Addr, 0, len(entries))
	for _, entry := range entries {
		if addr, ok := normalizeHostIP(entry); ok {
			out = append(out, addr)
		}
	}
	return out
}

// denyPublishedPortsReason returns the refusal for a set of published
// bindings, or "" when they pass. published is false when the request
// publishes nothing, which always passes.
func (o NetworkExposureOptions) denyPublishedPortsReason(subject string, published bool, bindings []publishedBinding) string {
	if !published {
		return ""
	}
	if o.DenyPublishedPorts {
		return subject + " denied: published ports are not allowed"
	}
	if len(o.AllowedPortHostIPs) == 0 {
		return ""
	}
	allowed := allowedHostIPSet(o.AllowedPortHostIPs)
	for _, binding := range bindings {
		addr, ok := normalizeHostIP(binding.hostIP)
		if !ok {
			return fmt.Sprintf("%s denied: port binding host IP %q is not a valid IP address", subject, binding.hostIP)
		}
		if !slices.Contains(allowed, addr) {
			return fmt.Sprintf("%s denied: port binding host IP %q is not in allowed_port_host_ips", subject, addr.String())
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// Network references
// ---------------------------------------------------------------------------

// networkRefs is the networks one request joins, ready for resolution.
type networkRefs struct {
	// refs are names, IDs or ID prefixes the daemon resolves. They are
	// compared by resolved name, never as written.
	refs []string
	// refusal is a mode that can't be shown to stay on a listed network, such
	// as joining another container's namespace. It is refused outright.
	refusal string
	// bound maps a ref to the EndpointConfig.NetworkID sent beside it. The
	// daemon prefers that ID to the key, so it has to resolve to the same
	// network as the key.
	bound map[string]string
}

// bind records the NetworkID an endpoint carries beside its key.
func (n *networkRefs) bind(ref, networkID string) {
	networkID = strings.TrimSpace(networkID)
	if ref == "" || networkID == "" {
		return
	}
	if n.bound == nil {
		n.bound = map[string]string{}
	}
	n.bound[ref] = networkID
}

func (n *networkRefs) add(ref string) {
	if ref != "" && !slices.Contains(n.refs, ref) {
		n.refs = append(n.refs, ref)
	}
}

// dockerNetworkModeRefs classifies HostConfig.NetworkMode. "" and "default"
// are the default bridge, "none" joins nothing, "host" is the host gate's
// (see enforceNetworkRefs) and anything else names a network.
//
// The reserved spellings match exactly. dockerd compares them verbatim, so
// "Host", "NONE" and " default" are ordinary network names it resolves, and
// folding their case here would skip the lookup (or swap in the built-in
// network) for a network the allowlist never saw.
//
// container:<id> and ns:<path> join a namespace that already exists, on
// whatever network the engine put it, which the allowlist can't vouch for.
// slirp4netns and pasta are Podman's host-stack modes, no named network. Those
// refusals stay case-insensitive since refusing a lookalike is the safe side.
func dockerNetworkModeRefs(mode string, into *networkRefs) {
	lower := strings.ToLower(strings.TrimSpace(mode))
	switch {
	case mode == "" || mode == "default":
		into.add("bridge")
	case mode == "none":
	case mode == "host":
		into.add("host")
	case strings.HasPrefix(lower, "container:"), strings.HasPrefix(lower, "ns:"),
		lower == "slirp4netns", lower == "pasta", strings.HasPrefix(lower, "service:"):
		if into.refusal == "" {
			into.refusal = fmt.Sprintf("network mode %q joins a namespace allowed_networks can't verify", mode)
		}
	default:
		into.add(mode)
	}
}

// ---------------------------------------------------------------------------
// Port entries
// ---------------------------------------------------------------------------

// exposurePortBinding and exposurePortMapping read the host IP of one
// published port and record a key beyond the real fields. Podman decodes with
// jsoniter, which for a struct of ten or fewer fields compares a 64-bit hash
// of each key, so a key this decoder treats as unknown could still bind to the
// host IP in Podman and hide a different address from the gate (see
// libpodNamespace.UnmarshalJSON). The allowed keys are the fields of Docker's
// PortBinding and Podman's PortMapping. The key is recorded rather than
// returned as an error so the decode succeeds and the network check still
// runs; the guards refuse it while a port gate is set.
type exposurePortBinding struct {
	HostIP     string
	unknownKey string
}

type exposurePortMapping struct {
	HostIP     string
	unknownKey string
}

var (
	portBindingKeys = []string{"HostIp", "HostPort"}
	portMappingKeys = []string{"container_port", "host_ip", "host_port", "protocol", "range"}
)

func (b *exposurePortBinding) UnmarshalJSON(data []byte) error {
	var err error
	b.HostIP, b.unknownKey, err = decodePortEntryHostIP(data, portBindingKeys, "HostIp")
	return err
}

func (m *exposurePortMapping) UnmarshalJSON(data []byte) error {
	var err error
	m.HostIP, m.unknownKey, err = decodePortEntryHostIP(data, portMappingKeys, "host_ip")
	return err
}

// decodePortEntryHostIP returns the host IP and the first key (sorted) not in
// allowed, or "" when there is none.
func decodePortEntryHostIP(data []byte, allowed []string, hostIPKey string) (ip, unknownKey string, err error) {
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return "", "", nil
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(data, &keys); err != nil {
		return "", "", fmt.Errorf("port entry: %w", err)
	}
	names := make([]string, 0, len(keys))
	for key := range keys {
		names = append(names, key)
	}
	slices.Sort(names)
	for _, key := range names {
		if !slices.ContainsFunc(allowed, func(a string) bool { return strings.EqualFold(a, key) }) {
			if unknownKey == "" {
				unknownKey = key
			}
			continue
		}
		if strings.EqualFold(key, hostIPKey) {
			if err := json.Unmarshal(keys[key], &ip); err != nil {
				return "", "", fmt.Errorf("port entry: %w", err)
			}
		}
	}
	return ip, unknownKey, nil
}

// denyUnknownPortKey refuses a port entry with an unknown key while a port
// gate is set, and reports whether the request can carry on. With no port gate
// the key is harmless and the network check runs as usual.
func (g *resourceLimitGuard) denyUnknownPortKey(w http.ResponseWriter, r *http.Request, subject string, opts NetworkExposureOptions, key string, verbosity DenyResponseVerbosity) bool {
	if key == "" || !opts.portsActive() {
		return true
	}
	return !g.exposureDeny(w, r, http.StatusForbidden, reasonCodeRequestBodyPolicyDenied,
		fmt.Sprintf("%s denied: port entry has unknown key %q, so its host IP can't be read reliably", subject, key), verbosity)
}

// denyUndecodable refuses a body this guard can't decode while any exposure
// gate is set. Forwarding it would skip the network check, and a decoder that
// disagrees with the daemon's is exactly how one could be slipped past it.
// It reports whether the request can carry on.
func (g *resourceLimitGuard) denyUndecodable(w http.ResponseWriter, r *http.Request, subject string, err error, verbosity DenyResponseVerbosity) bool {
	logRequestError(g.logger, r, slog.LevelDebug, "network exposure body undecodable", err)
	return !g.exposureDeny(w, r, http.StatusForbidden, reasonCodeRequestBodyPolicyDenied,
		subject+" denied: the request body could not be decoded, so it can't be held to the network exposure gates", verbosity)
}

// ---------------------------------------------------------------------------
// Services
// ---------------------------------------------------------------------------

type exposureServiceSpec struct {
	serviceNetworkTargets
	EndpointSpec *struct {
		Ports []json.RawMessage `json:"Ports"`
	} `json:"EndpointSpec"`
}

func (req exposureServiceSpec) published() int {
	if req.EndpointSpec == nil {
		return 0
	}
	return len(req.EndpointSpec.Ports)
}

// servicePortBindings has no host IP to read: an ingress port binds every
// interface on every node, and so does a host-mode port.
func servicePortBindings(count int) (bool, []publishedBinding) {
	if count == 0 {
		return false, nil
	}
	return true, []publishedBinding{{}}
}

func serviceNetworkRefs(targets []string) networkRefs {
	var refs networkRefs
	for _, target := range targets {
		refs.add(target)
	}
	return refs
}

// ---------------------------------------------------------------------------
// Guard
// ---------------------------------------------------------------------------

// exposureDeny writes a denial. A 403 honors the profile's warn and audit
// pass-through like the inspectors do; it reports whether a response was
// written, so false means the request carries on.
func (g *resourceLimitGuard) exposureDeny(w http.ResponseWriter, r *http.Request, status int, reasonCode, reason string, verbosity DenyResponseVerbosity) bool {
	return g.denyServiceGuard(w, r, status, reasonCode, reason, verbosity)
}

// enforceNetworkRefs checks every reference against allowed. It returns false
// when a response was written.
//
// The host network never counts as allowed here. With allow_host_network off
// it is refused, however it was named, which also closes naming it by ID.
// With the host gate on, the operator opted in and the host network isn't
// held to the list.
func (g *resourceLimitGuard) enforceNetworkRefs(w http.ResponseWriter, r *http.Request, subject string, refs networkRefs, allowed []string, allowHost bool, verbosity DenyResponseVerbosity) bool {
	if len(allowed) == 0 {
		return true
	}
	if refs.refusal != "" {
		return !g.exposureDeny(w, r, http.StatusForbidden, reasonCodeRequestBodyPolicyDenied,
			fmt.Sprintf("%s denied: %s", subject, refs.refusal), verbosity)
	}
	for _, ref := range refs.refs {
		bound := refs.bound[ref]
		// Only the exact reserved name is the host network. dockerd resolves
		// "Host" as an ordinary network name, so it goes through the lookup.
		if ref == "host" {
			if allowHost {
				if !g.requireSameNetwork(w, r, subject, ref, bound, NetworkInspectResult{Name: "host", Driver: "host"}, verbosity) {
					return false
				}
				continue
			}
			if g.exposureDeny(w, r, http.StatusForbidden, reasonCodeRequestBodyPolicyDenied,
				subject+" denied: host network is not allowed", verbosity) {
				return false
			}
			continue
		}
		if g.inspectNetwork == nil {
			g.exposureDeny(w, r, http.StatusBadGateway, reasonCodeRequestBodyInspectionFailed,
				subject+" denied: network verification unavailable", verbosity)
			return false
		}
		network, found, err := g.inspectNetwork(r.Context(), ref)
		if err != nil {
			logRequestError(g.logger, r, slog.LevelError, "failed to inspect network for allowed_networks", err)
			g.exposureDeny(w, r, http.StatusBadGateway, reasonCodeRequestBodyInspectionFailed,
				subject+" denied: network verification unavailable", verbosity)
			return false
		}
		if !found {
			if g.exposureDeny(w, r, http.StatusForbidden, reasonCodeRequestBodyPolicyDenied,
				fmt.Sprintf("%s denied: network %q does not exist, so it can't be shown to be in allowed_networks", subject, ref), verbosity) {
				return false
			}
			continue
		}
		if network.Driver == "host" || network.Name == "host" {
			if allowHost {
				if !g.requireSameNetwork(w, r, subject, ref, bound, network, verbosity) {
					return false
				}
				continue
			}
			if g.exposureDeny(w, r, http.StatusForbidden, reasonCodeRequestBodyPolicyDenied,
				subject+" denied: host network is not allowed", verbosity) {
				return false
			}
			continue
		}
		if !slices.Contains(allowed, network.Name) {
			if g.exposureDeny(w, r, http.StatusForbidden, reasonCodeRequestBodyPolicyDenied,
				fmt.Sprintf("%s denied: network %q is not in allowed_networks", subject, network.Name), verbosity) {
				return false
			}
			continue
		}
		if !g.requireSameNetwork(w, r, subject, ref, bound, network, verbosity) {
			return false
		}
	}
	return true
}

// requireSameNetwork checks an endpoint's NetworkID against the network its
// key resolved to. dockerd prefers EndpointConfig.NetworkID to the key, so a
// NetworkID that resolves elsewhere would join a network the key's check never
// saw. An empty NetworkID passes, and so does one that resolves to the same
// network, which is what recreate tools replay from an inspect. It returns
// false when a response was written.
func (g *resourceLimitGuard) requireSameNetwork(w http.ResponseWriter, r *http.Request, subject, key, networkID string, resolvedKey NetworkInspectResult, verbosity DenyResponseVerbosity) bool {
	if networkID == "" || networkID == key {
		return true
	}
	if g.inspectNetwork == nil {
		g.exposureDeny(w, r, http.StatusBadGateway, reasonCodeRequestBodyInspectionFailed,
			subject+" denied: network verification unavailable", verbosity)
		return false
	}
	network, found, err := g.inspectNetwork(r.Context(), networkID)
	if err != nil {
		logRequestError(g.logger, r, slog.LevelError, "failed to inspect endpoint NetworkID for allowed_networks", err)
		g.exposureDeny(w, r, http.StatusBadGateway, reasonCodeRequestBodyInspectionFailed,
			subject+" denied: network verification unavailable", verbosity)
		return false
	}
	if found && sameNetwork(resolvedKey, network) {
		return true
	}
	return !g.exposureDeny(w, r, http.StatusForbidden, reasonCodeRequestBodyPolicyDenied,
		fmt.Sprintf("%s denied: endpoint NetworkID %q does not resolve to network %q", subject, networkID, key), verbosity)
}

func sameNetwork(a, b NetworkInspectResult) bool {
	if a.ID != "" && b.ID != "" {
		return a.ID == b.ID
	}
	return a.Name == b.Name
}

// denyHostStackOptions refuses pasta and slirp4netns options while a port
// gate is set. It returns false when a response was written.
func (g *resourceLimitGuard) denyHostStackOptions(w http.ResponseWriter, r *http.Request, subject string, opts NetworkExposureOptions, reason string, verbosity DenyResponseVerbosity) bool {
	if reason == "" || !opts.portsActive() {
		return true
	}
	return !g.exposureDeny(w, r, http.StatusForbidden, reasonCodeRequestBodyPolicyDenied,
		fmt.Sprintf("%s denied: %s", subject, reason), verbosity)
}

// enforceExposure runs the port gates and then the network gate.
func (g *resourceLimitGuard) enforceExposure(w http.ResponseWriter, r *http.Request, subject string, opts NetworkExposureOptions, published bool, bindings []publishedBinding, refs networkRefs, allowHost bool, verbosity DenyResponseVerbosity) bool {
	if opts.portsActive() {
		if reason := opts.denyPublishedPortsReason(subject, published, bindings); reason != "" {
			if g.exposureDeny(w, r, http.StatusForbidden, reasonCodeRequestBodyPolicyDenied, reason, verbosity) {
				return false
			}
		}
	}
	return g.enforceNetworkRefs(w, r, subject, refs, opts.AllowedNetworks, allowHost, verbosity)
}

// guardContainerCreateExposure covers POST /containers/create and
// POST /libpod/containers/create. It returns false when a response was written.
func (g *resourceLimitGuard) guardContainerCreateExposure(w http.ResponseWriter, r *http.Request, policy PolicyConfig, libpod bool) bool {
	opts := policy.ContainerCreate.NetworkExposure
	if libpod {
		opts = policy.LibpodContainerCreate.NetworkExposure
	}
	// Either spelling of require_internal_networks checks a Docker create and a
	// libpod create.
	requireInternal := policy.requireInternalNetworks()
	if !opts.active() && !requireInternal {
		return true
	}
	body, err := readBoundedBodyUnchecked(r, maxContainerCreateBodyBytes)
	if err != nil {
		if isBodyTooLargeError(err) {
			g.exposureDeny(w, r, http.StatusRequestEntityTooLarge, reasonCodeRequestBodyTooLarge,
				fmt.Sprintf("container create denied: request body exceeds %d byte limit", maxContainerCreateBodyBytes), policy.DenyResponseVerbosity)
			return false
		}
		g.exposureDeny(w, r, http.StatusBadRequest, reasonCodeRequestBodyInspectionFailed,
			"container create denied: request body could not be read", policy.DenyResponseVerbosity)
		return false
	}
	if libpod {
		return g.guardLibpodContainerCreateExposure(w, r, body, opts, requireInternal, policy)
	}
	req := acquireContainerCreateRequest()
	defer releaseContainerCreateRequest(req)
	if err := json.Unmarshal(body, req); err != nil {
		return g.denyUndecodable(w, r, "container create", err, policy.DenyResponseVerbosity)
	}
	it := acquireCreateIntent()
	defer releaseCreateIntent(it)
	lowerCompatExposure(req, it)
	if it.DecodeErr != nil {
		return g.denyUndecodable(w, r, "container create", it.DecodeErr, policy.DenyResponseVerbosity)
	}
	if !g.denyUnknownPortKey(w, r, "container create", opts, it.unknownPortKey(), policy.DenyResponseVerbosity) {
		return false
	}
	if !g.denyHostStackOptions(w, r, "container create", opts, it.HostStackReason, policy.DenyResponseVerbosity) {
		return false
	}
	published, bindings := it.exposureBindings()
	if !g.enforceExposure(w, r, "container create", opts, published, bindings, compatNetworkRefs(it),
		policy.ContainerCreate.AllowHostNetwork, policy.DenyResponseVerbosity) {
		return false
	}
	if !requireInternal {
		return true
	}
	return g.enforceInternalNetworks(w, r, "container create", compatInternalRefs(it), policy.DenyResponseVerbosity)
}

// guardLibpodContainerCreateExposure holds a libpod container create body to
// the exposure gates. It returns false when a response was written.
func (g *resourceLimitGuard) guardLibpodContainerCreateExposure(w http.ResponseWriter, r *http.Request, body []byte, opts NetworkExposureOptions, requireInternal bool, policy PolicyConfig) bool {
	const subject = "libpod container create"
	var req libpodContainerCreateRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return g.denyUndecodable(w, r, subject, err, policy.DenyResponseVerbosity)
	}
	cni, err := decodeCNINetworks(body)
	if err != nil {
		return g.denyUndecodable(w, r, subject, err, policy.DenyResponseVerbosity)
	}
	it := acquireCreateIntent()
	defer releaseCreateIntent(it)
	it.Shape = createShapeLibpod
	lowerLibpodExposure(&req, it)
	it.NetCNI = cni
	if !g.holdLibpodExposure(w, r, subject, it, opts, policy.LibpodContainerCreate.AllowHostNetwork, policy.DenyResponseVerbosity) {
		return false
	}
	if !requireInternal {
		return true
	}
	return g.enforceInternalNetworks(w, r, subject, libpodInternalRefs(it), policy.DenyResponseVerbosity)
}

// decodeCNINetworks reads cni_networks, which the typed libpod create request
// doesn't carry: naming it there would make it a known root field.
func decodeCNINetworks(body []byte) ([]string, error) {
	var req struct {
		CNINetworks []string `json:"cni_networks"`
	}
	err := json.Unmarshal(body, &req)
	return req.CNINetworks, err
}

// holdLibpodExposure runs the exposure gates over a lowered libpod container or
// pod create. It returns false when a response was written.
func (g *resourceLimitGuard) holdLibpodExposure(w http.ResponseWriter, r *http.Request, subject string, it *createIntent, opts NetworkExposureOptions, allowHost bool, verbosity DenyResponseVerbosity) bool {
	if it.DecodeErr != nil {
		return g.denyUndecodable(w, r, subject, it.DecodeErr, verbosity)
	}
	if !g.denyUnknownPortKey(w, r, subject, opts, it.unknownPortKey(), verbosity) {
		return false
	}
	if !g.denyHostStackOptions(w, r, subject, opts, it.HostStackReason, verbosity) {
		return false
	}
	published, bindings := it.exposureBindings()
	return g.enforceExposure(w, r, subject, opts, published, bindings, libpodNetworkRefs(it), allowHost, verbosity)
}

// networkConnectTarget extracts the network reference from a Docker-compat or
// libpod network connect path.
func networkConnectTarget(normalizedPath string) (target string, libpod bool, ok bool) {
	if isLibpodNetworkConnectPath(normalizedPath) {
		rest := strings.TrimPrefix(normalizedPath, libpodPathPrefix+"networks/")
		id, _, _ := strings.Cut(rest, "/")
		return id, true, id != ""
	}
	if isNetworkActionPath(normalizedPath, "connect") {
		rest := strings.TrimPrefix(normalizedPath, "/networks/")
		return strings.TrimSuffix(rest, "/connect"), false, true
	}
	return "", false, false
}

// guardNetworkConnectExposure holds POST /networks/{id}/connect and
// POST /libpod/networks/{name}/connect to the create-side allowed_networks of
// the same family, since a connect after create would otherwise put the
// container on any network. The target is in the path, but a Docker connect's EndpointConfig.NetworkID
// overrides it, so that body is read too.
func (g *resourceLimitGuard) guardNetworkConnectExposure(w http.ResponseWriter, r *http.Request, normalizedPath string, policy PolicyConfig) bool {
	target, libpod, ok := networkConnectTarget(normalizedPath)
	if !ok {
		return true
	}
	opts, allowHost := policy.ContainerCreate.NetworkExposure, policy.ContainerCreate.AllowHostNetwork
	// Either spelling of require_internal_networks holds a connect: a
	// sandboxed profile can set it on container_create or on network, and the
	// connect route has to honor both or a connect after create would undo it.
	// The libpod connect route is refused earlier, by refuseUncoveredInternalRoute.
	requireInternal := !libpod && policy.requireInternalNetworks()
	if libpod {
		opts, allowHost = policy.LibpodContainerCreate.NetworkExposure, policy.LibpodContainerCreate.AllowHostNetwork
	}
	if len(opts.AllowedNetworks) == 0 && !requireInternal {
		return true
	}
	var refs networkRefs
	refs.add(target)
	if !libpod {
		// The daemon prefers EndpointConfig.NetworkID to the path's network.
		body, err := readBoundedBodyUnchecked(r, maxNetworkBodyBytes)
		if err != nil {
			if isBodyTooLargeError(err) {
				g.exposureDeny(w, r, http.StatusRequestEntityTooLarge, reasonCodeRequestBodyTooLarge,
					fmt.Sprintf("network connect denied: request body exceeds %d byte limit", maxNetworkBodyBytes), policy.DenyResponseVerbosity)
				return false
			}
			g.exposureDeny(w, r, http.StatusBadRequest, reasonCodeRequestBodyInspectionFailed,
				"network connect denied: request body could not be read", policy.DenyResponseVerbosity)
			return false
		}
		var req struct {
			EndpointConfig struct {
				NetworkID string `json:"NetworkID"`
			} `json:"EndpointConfig"`
		}
		if len(bytes.TrimSpace(body)) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				return g.denyUndecodable(w, r, "network connect", err, policy.DenyResponseVerbosity)
			}
			refs.bind(target, req.EndpointConfig.NetworkID)
		}
	}
	if !g.enforceNetworkRefs(w, r, "network connect", refs, opts.AllowedNetworks, allowHost, policy.DenyResponseVerbosity) {
		return false
	}
	if !requireInternal {
		return true
	}
	return g.enforceInternalNetworks(w, r, "network connect", refs, policy.DenyResponseVerbosity)
}

// guardServiceExposure covers service create and update. An update replaces
// the whole spec, so the body is judged as the new state. A manual rollback
// ignores the body and re-applies the stored PreviousSpec, and a failed update
// with FailureAction=rollback re-applies the current Spec, so those two are
// resolved from the daemon's copy, pinned to the version the caller sent.
// It returns false when a response was written.
func (g *resourceLimitGuard) guardServiceExposure(w http.ResponseWriter, r *http.Request, normalizedPath string, policy PolicyConfig) bool {
	opts := policy.Service.NetworkExposure
	if !opts.active() {
		return true
	}
	verbosity := policy.DenyResponseVerbosity
	const subject = "service"
	id, isUpdate := serviceUpdateIdentifier(normalizedPath)
	if isUpdate {
		manual, valid := serviceManualRollbackQuery(r)
		if !valid {
			g.exposureDeny(w, r, http.StatusBadRequest, reasonCodeResourceLimitRequestInvalid,
				"service update denied: rollback query parameter must have exactly one value", verbosity)
			return false
		}
		if manual {
			if _, ok := serviceVersionQuery(r); !ok {
				g.exposureDeny(w, r, http.StatusBadRequest, reasonCodeResourceLimitRequestInvalid,
					"service update denied: a single numeric version query parameter is required", verbosity)
				return false
			}
			current, ok := g.inspectServiceForRollbackNetworks(w, r, id, policy, "manual")
			if !ok {
				return false
			}
			if current == nil || !current.HasPreviousSpec {
				return true
			}
			published, bindings := servicePortBindings(current.PreviousSpecPublishedPorts)
			return g.enforceExposure(w, r, subject, opts, published, bindings,
				serviceNetworkRefs(current.PreviousSpecNetworkTargets), policy.Service.AllowHostNetwork, verbosity)
		}
	}
	body, err := readBoundedBodyUnchecked(r, maxServiceBodyBytes)
	if err != nil {
		if isBodyTooLargeError(err) {
			g.exposureDeny(w, r, http.StatusRequestEntityTooLarge, reasonCodeRequestBodyTooLarge,
				fmt.Sprintf("service denied: request body exceeds %d byte limit", maxServiceBodyBytes), verbosity)
			return false
		}
		g.exposureDeny(w, r, http.StatusBadRequest, reasonCodeRequestBodyInspectionFailed,
			"service denied: request body could not be read", verbosity)
		return false
	}
	var req exposureServiceSpec
	if len(strings.TrimSpace(string(body))) == 0 {
		return true
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return g.denyUndecodable(w, r, subject, err, verbosity)
	}
	published, bindings := servicePortBindings(req.published())
	if !g.enforceExposure(w, r, subject, opts, published, bindings, serviceNetworkRefs(req.targets()), policy.Service.AllowHostNetwork, verbosity) {
		return false
	}
	if !isUpdate || !req.failureActionIsRollback() {
		return true
	}
	if _, ok := serviceVersionQuery(r); !ok {
		g.exposureDeny(w, r, http.StatusBadRequest, reasonCodeResourceLimitRequestInvalid,
			"service update denied: a single numeric version query parameter is required", verbosity)
		return false
	}
	current, ok := g.inspectServiceForRollbackNetworks(w, r, id, policy, "automatic")
	if !ok {
		return false
	}
	if current == nil {
		return true
	}
	published, bindings = servicePortBindings(current.SpecPublishedPorts)
	return g.enforceExposure(w, r, subject, opts, published, bindings,
		serviceNetworkRefs(current.SpecNetworkTargets), policy.Service.AllowHostNetwork, verbosity)
}

// guardPodCreateExposure holds POST /libpod/pods/create to the
// libpod_container_create gates. A pod publishes ports and owns the network
// namespace its member containers join, so leaving it out would let a caller
// publish through the pod and then join a container to it. PodSpecGenerator
// flattens the same portmappings, netns and networks keys a container spec
// has, so the container decode reads it. The pod's own allow_host_network
// answers for the host network. It returns false when a response was written.
func (g *resourceLimitGuard) guardPodCreateExposure(w http.ResponseWriter, r *http.Request, policy PolicyConfig) bool {
	opts := policy.LibpodContainerCreate.NetworkExposure
	if !opts.active() {
		return true
	}
	body, err := readBoundedBodyUnchecked(r, maxContainerCreateBodyBytes)
	if err != nil {
		if isBodyTooLargeError(err) {
			g.exposureDeny(w, r, http.StatusRequestEntityTooLarge, reasonCodeRequestBodyTooLarge,
				fmt.Sprintf("libpod pod create denied: request body exceeds %d byte limit", maxContainerCreateBodyBytes), policy.DenyResponseVerbosity)
			return false
		}
		g.exposureDeny(w, r, http.StatusBadRequest, reasonCodeRequestBodyInspectionFailed,
			"libpod pod create denied: request body could not be read", policy.DenyResponseVerbosity)
		return false
	}
	var req libpodPodCreateRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return g.denyUndecodable(w, r, "libpod pod create", err, policy.DenyResponseVerbosity)
	}
	cni, err := decodeCNINetworks(body)
	if err != nil {
		return g.denyUndecodable(w, r, "libpod pod create", err, policy.DenyResponseVerbosity)
	}
	it := acquireCreateIntent()
	defer releaseCreateIntent(it)
	lowerLibpodPodExposure(&req, it)
	it.NetCNI = cni
	return g.holdLibpodExposure(w, r, "libpod pod create", it, opts, policy.LibpodPodCreate.AllowHostNetwork, policy.DenyResponseVerbosity)
}

// guardPlayKubeExposure refuses POST /libpod/play/kube and its
// /libpod/kube/play alias while any libpod port or network gate is set. The
// pods and containers a kube YAML creates carry their own ports and networks,
// and sockguard doesn't parse the YAML. The route is already behind
// insecure_allow_body_blind_writes, so this only matters once an operator has
// opened it. It returns false when a response was written.
func (g *resourceLimitGuard) guardPlayKubeExposure(w http.ResponseWriter, r *http.Request, policy PolicyConfig) bool {
	if !policy.LibpodContainerCreate.NetworkExposure.active() {
		return true
	}
	return !g.exposureDeny(w, r, http.StatusForbidden, reasonCodeRequestBodyPolicyDenied,
		"libpod play kube denied: the YAML body is not inspected, so it can't be held to the libpod port and network gates", policy.DenyResponseVerbosity)
}

// guardRestoreExposure refuses POST /libpod/containers/{name}/restore while
// any libpod port or network gate is set. A restore with import creates a
// container from a checkpoint archive that carries its own ports and
// networks, and publishPorts publishes ports on any restore, none of which
// sockguard reads. It returns false when a response was written.
func (g *resourceLimitGuard) guardRestoreExposure(w http.ResponseWriter, r *http.Request, policy PolicyConfig) bool {
	if !policy.LibpodContainerCreate.NetworkExposure.active() {
		return true
	}
	return !g.exposureDeny(w, r, http.StatusForbidden, reasonCodeRequestBodyPolicyDenied,
		"libpod container restore denied: a checkpoint archive and publishPorts carry their own ports and networks, so a restore can't be held to the libpod port and network gates", policy.DenyResponseVerbosity)
}

// guardQuadletExposure refuses POST /libpod/quadlets while any libpod port or
// network gate is set. The unit files it installs can carry PublishPort= and
// Network=, and the containers they start are created by systemd, outside any
// create sockguard sees. It returns false when a response was written.
func (g *resourceLimitGuard) guardQuadletExposure(w http.ResponseWriter, r *http.Request, policy PolicyConfig) bool {
	if !policy.LibpodContainerCreate.NetworkExposure.active() {
		return true
	}
	return !g.exposureDeny(w, r, http.StatusForbidden, reasonCodeRequestBodyPolicyDenied,
		"libpod quadlet install denied: a unit file can carry PublishPort= and Network=, so it can't be held to the libpod port and network gates", policy.DenyResponseVerbosity)
}
