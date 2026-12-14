package filter

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// create_exposure.go lowers what the network exposure gates read: the
// published ports, the networks a create joins and the options that can
// forward ports the others don't list. The guard decodes the body it is about
// to forward with the same request types the inspectors use, lowers it, and
// reads the result from the intent.

// lowerCompatExposure lowers a Docker container create for the exposure gates:
// the networks, then the ports and the options that can forward more.
func lowerCompatExposure(req *containerCreateRequest, it *createIntent) {
	lowerCompatNetworks(req, it)
	lowerCompatPorts(&req.HostConfig, it)
	lowerCompatHostStack(req.HostConfig.NetworkMode, it)
}

// lowerLibpodExposure lowers a libpod container create for the exposure gates:
// the networks, then the ports and the options that can forward more. The
// gates read only the network names, so it skips the endpoints.
func lowerLibpodExposure(req *libpodContainerCreateRequest, it *createIntent) {
	lowerLibpodNetworkMode(req, it)
	it.Nets = append(it.Nets, slices.Sorted(mapKeys(req.Networks))...)
	lowerLibpodPorts(req.PortMappings, req.PublishImagePorts, it)
	lowerLibpodHostStack(req.NetNS, req.NetworkOptions, it)
}

// lowerCompatPorts lowers HostConfig.PortBindings and PublishAllPorts. The
// bindings come in port order, so the first refusal doesn't depend on map
// order, and publish-all counts as one more binding on the default address.
func lowerCompatPorts(h *containerCreateHostConfig, it *createIntent) {
	if len(h.PortBindings) > 0 {
		var bindings map[string][]exposurePortBinding
		if err := json.Unmarshal(h.PortBindings, &bindings); err != nil {
			it.setDecodeErr(err)
		}
		for _, port := range slices.Sorted(mapKeys(bindings)) {
			for _, b := range bindings[port] {
				it.Ports = append(it.Ports, portIntent{HostIP: b.HostIP, UnknownKey: b.unknownKey})
			}
		}
	}
	if publishAll, err := rawBool(h.PublishAllPorts); err != nil {
		it.setDecodeErr(err)
	} else if publishAll {
		it.Ports = append(it.Ports, portIntent{})
	}
}

// lowerCompatHostStack records a NetworkMode that carries options for Podman's
// pasta or slirp4netns, such as "pasta:-t,0.0.0.0/8080:80". The options include
// port forwards that never appear in PortBindings, so the port gates can't see
// them. The bare modes carry no options and publish only through
// PortBindings, which are already read.
func lowerCompatHostStack(mode string, it *createIntent) {
	lower := strings.ToLower(strings.TrimSpace(mode))
	if strings.HasPrefix(lower, "pasta:") || strings.HasPrefix(lower, "slirp4netns:") {
		it.HostStackReason = fmt.Sprintf("network mode %q carries pasta or slirp4netns options that can publish ports the port gates can't read", mode)
	}
}

// lowerLibpodPorts lowers portmappings and publish_image_ports. Publishing the
// image's ports counts as one binding on the default address.
func lowerLibpodPorts(portMappings, publishImagePorts json.RawMessage, it *createIntent) {
	if len(portMappings) > 0 {
		var mappings []exposurePortMapping
		if err := json.Unmarshal(portMappings, &mappings); err != nil {
			it.setDecodeErr(err)
		}
		for _, m := range mappings {
			it.Ports = append(it.Ports, portIntent{HostIP: m.HostIP, UnknownKey: m.unknownKey})
		}
	}
	if publish, err := rawBool(publishImagePorts); err != nil {
		it.setDecodeErr(err)
	} else if publish {
		it.Ports = append(it.Ports, portIntent{})
	}
}

// lowerLibpodHostStack records options handed to Podman's pasta or
// slirp4netns, which can forward host ports (pasta -t 0.0.0.0/8080:80) that
// portmappings never lists. It reads network_options for either key, in any
// letter case, and a non-empty netns value for either mode. A bare pasta or
// slirp4netns publishes only through portmappings, which are already read.
func lowerLibpodHostStack(netns libpodNamespace, networkOptions json.RawMessage, it *createIntent) {
	if len(networkOptions) > 0 {
		var options map[string]json.RawMessage
		if err := json.Unmarshal(networkOptions, &options); err != nil {
			it.setDecodeErr(err)
		}
		// The smallest key wins so the reason doesn't depend on map order.
		found := ""
		for key, raw := range options {
			if !isHostStackMode(key) || (found != "" && key >= found) {
				continue
			}
			if trimmed := strings.TrimSpace(string(raw)); trimmed != "null" && trimmed != "[]" {
				found = key
			}
		}
		if found != "" {
			it.HostStackReason = fmt.Sprintf("network_options for %q can forward host ports the port gates can't read", found)
			return
		}
	}
	if isHostStackMode(netns.NSMode) && strings.TrimSpace(netns.Value) != "" {
		it.HostStackReason = fmt.Sprintf("netns %q with a value can forward host ports the port gates can't read", netns.NSMode)
	}
}

func isHostStackMode(mode string) bool {
	lower := strings.ToLower(strings.TrimSpace(mode))
	return lower == "pasta" || lower == "slirp4netns"
}

// lowerLibpodPodExposure lowers the fields a libpod pod create shares with a
// container create for the exposure gates: the network namespace, the pod
// join, the ports and the networks. The pod's own request holds the last few
// raw.
func lowerLibpodPodExposure(req *libpodPodCreateRequest, it *createIntent) {
	it.Shape = createShapeLibpod
	it.NS[createNSNet] = lowerLibpodNS(libpodNetNS, req.NetNS)
	if len(req.Pod) > 0 {
		var pod string
		if err := json.Unmarshal(req.Pod, &pod); err != nil {
			it.setDecodeErr(err)
		}
		it.PodJoin = pod
	}
	if len(req.Networks) > 0 {
		var networks map[string]json.RawMessage
		if err := json.Unmarshal(req.Networks, &networks); err != nil {
			it.setDecodeErr(err)
		}
		it.Nets = append(it.Nets, slices.Sorted(mapKeys(networks))...)
	}
	lowerLibpodPorts(req.PortMappings, req.PublishImagePorts, it)
	lowerLibpodHostStack(req.NetNS, req.NetworkOptions, it)
}

// setDecodeErr keeps the first error reading a raw field.
func (it *createIntent) setDecodeErr(err error) {
	if it.DecodeErr == nil {
		it.DecodeErr = err
	}
}

// rawBool reads a raw JSON boolean. An absent or null field is false.
func rawBool(raw json.RawMessage) (bool, error) {
	if len(raw) == 0 {
		return false, nil
	}
	var value bool
	err := json.Unmarshal(raw, &value)
	return value, err
}

func mapKeys[V any](m map[string]V) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		for key := range m {
			if !yield(key) {
				return
			}
		}
	}
}

// exposureBindings is the published ports as the port gates take them.
func (it *createIntent) exposureBindings() (bool, []publishedBinding) {
	bindings := make([]publishedBinding, len(it.Ports))
	for i, port := range it.Ports {
		bindings[i] = publishedBinding{hostIP: port.HostIP}
	}
	return len(bindings) > 0, bindings
}

// unknownPortKey is the first port entry key the host IP decoder didn't know.
func (it *createIntent) unknownPortKey() string {
	for _, port := range it.Ports {
		if port.UnknownKey != "" {
			return port.UnknownKey
		}
	}
	return ""
}

// compatNetworkRefs is the networks a Docker container create joins: the one
// NetworkMode names, then every EndpointsConfig key in order, each with the
// NetworkID sent beside it.
func compatNetworkRefs(it *createIntent) networkRefs {
	var refs networkRefs
	dockerNetworkModeRefs(it.NS[createNSNet].Raw, &refs)
	for _, name := range it.Nets {
		refs.add(name)
	}
	for i := range it.Endpoints {
		ep := &it.Endpoints[i]
		switch {
		case ep.Legacy:
		case ep.Undecodable || ep.NetworkIDNotString:
			refs.setRefusal(fmt.Sprintf("endpoint config for %q could not be decoded", ep.Network))
		default:
			refs.bind(ep.Network, ep.NetworkID)
		}
	}
	return refs
}

// compatInternalRefs is compatNetworkRefs for require_internal_networks, which
// also refuses an endpoint with no name.
func compatInternalRefs(it *createIntent) networkRefs {
	var refs networkRefs
	internalNetworkModeRefs(it.NS[createNSNet].Raw, &refs)
	for i := range it.Endpoints {
		ep := &it.Endpoints[i]
		if ep.Legacy {
			continue
		}
		if ep.Network == "" {
			refs.setRefusal("an endpoint config has an empty network name, so it can't be shown to be internal")
			continue
		}
		refs.add(ep.Network)
		if ep.Undecodable || ep.NetworkIDNotString {
			refs.setRefusal(fmt.Sprintf("endpoint config for %+q could not be decoded", echoRefusedKey(ep.Network)))
			continue
		}
		refs.bind(ep.Network, ep.NetworkID)
	}
	return refs
}

// libpodInternalRefs is libpodNetworkRefs for require_internal_networks. Only
// netns "none" is exempt, and the modes that join the default network or a
// namespace that already exists are refused, since neither can be shown to be
// internal. The mode is matched as spelled, as Podman matches it, so another
// spelling of bridge is refused rather than guessed at. cni_networks never
// counts: Podman 6.x has no such field, so a create naming only it joins the
// default network, and 5.x reads it only when Networks is empty. The Networks
// key "default" is refused too, because Podman rewrites it to its configured
// default network and the proxy can't tell which network that is.
func libpodInternalRefs(it *createIntent) networkRefs {
	var refs networkRefs
	netns := it.NS[createNSNet].Raw
	switch netns {
	case "none":
		return refs
	case "", "default", "private", "bridge":
	default:
		refs.setRefusal(fmt.Sprintf("network mode %+q is not an internal network, or joins a namespace that require_internal_networks can't verify", echoRefusedKey(netns)))
		return refs
	}
	if strings.TrimSpace(it.PodJoin) != "" {
		refs.setRefusal("joining a pod shares the pod's network namespace, which require_internal_networks can't verify")
		return refs
	}
	if len(it.NetCNI) > 0 {
		refs.setRefusal("cni_networks is a legacy field whose meaning depends on the Podman version, so it can't be shown to be internal; name the networks in Networks instead")
	}
	for _, name := range it.Nets {
		switch name {
		case "":
			refs.setRefusal("a network name is empty, so it can't be shown to be internal")
			continue
		case "default":
			refs.setRefusal("the Networks key \"default\" is rewritten by Podman to its configured default network, which is not internal, so name the internal network by its real name")
			continue
		}
		refs.add(name)
	}
	if len(refs.refs) == 0 && refs.refusal == "" {
		refs.setRefusal("a create with no networks joins Podman's default network, which is not internal, so name an internal network in networks")
	}
	return refs
}

// libpodNetworkRefs reads the networks a libpod create joins. netns bridge
// (and the empty, default and private spellings Podman maps to it) joins the
// keys of networks and cni_networks, or Podman's default network when there
// are none. A pod's network namespace is the pod's, which this create doesn't
// set.
func libpodNetworkRefs(it *createIntent) networkRefs {
	var refs networkRefs
	netns := it.NS[createNSNet].Raw
	switch strings.ToLower(strings.TrimSpace(netns)) {
	case "none":
		return refs
	case "host":
		refs.add("host")
		return refs
	case "", "default", "private", "bridge":
	default:
		refs.refusal = fmt.Sprintf("network mode %q joins a namespace allowed_networks can't verify", netns)
		return refs
	}
	if strings.TrimSpace(it.PodJoin) != "" {
		refs.refusal = "joining a pod shares the pod's network namespace, which allowed_networks can't verify"
		return refs
	}
	for _, name := range it.Nets {
		refs.add(name)
	}
	for _, name := range it.NetCNI {
		refs.add(name)
	}
	if len(refs.refs) == 0 {
		refs.add("podman")
	}
	return refs
}
