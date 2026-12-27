package filter

// container_names.go holds every request that can set a name a container
// answers to on a shared network to request_body.container_names.allowed.
//
// dockerd resolves a container on a user network by its name, its endpoint
// aliases, its short ID and its hostname (moby 29.10.2,
// daemon/container_operations.go buildEndpointDNSNames), and netavark is given
// the same four (Podman 6.2.1, libpod/networking_common.go). A check on any one
// of them is got around with another, so one list covers them all.
//
// The check lives in the resource-limit guard so that it judges the request
// that is forwarded, after any mutation rule has rewritten it.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/queryparam"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

const containerNamesSetting = "request_body.container_names.allowed"

// ContainerNameOptions limits the names a client's containers answer to.
type ContainerNameOptions struct {
	// Allowed lists globs, each covering a whole name. A "*" matches any run of
	// characters inside one dot-separated label, and letter case is ignored.
	// Empty changes nothing.
	Allowed []string
}

type nameKind string

const (
	nameKindName     nameKind = "name"
	nameKindHostname nameKind = "hostname"
	nameKindAlias    nameKind = "alias"
	nameKindDNS      nameKind = "DNS name"
)

type requestedName struct {
	kind  nameKind
	value string
}

// refusal is the reason for the first name the list doesn't allow, or "". An
// empty value sets nothing: the engine picks its own name.
func (o ContainerNameOptions) refusal(subject string, names []requestedName) string {
	for _, name := range names {
		if name.value == "" {
			continue
		}
		candidate := name.value
		if name.kind == nameKindName {
			// Both engines drop one leading "/" from a container name.
			candidate = strings.TrimPrefix(candidate, "/")
		}
		if !o.allows(candidate) {
			return fmt.Sprintf("%s denied: %s %+q is not allowed by %s", subject, name.kind, echoRefusedKey(name.value), containerNamesSetting)
		}
	}
	return ""
}

// allows reports whether a pattern covers the whole name. The resolvers ignore
// letter case, so both sides are lowered. A name that isn't plain ASCII labels
// is refused whatever the list says: an empty label hides a trailing dot, and
// netavark's name file splits on commas and spaces.
func (o ContainerNameOptions) allows(name string) bool {
	if !validNameLabels(name, false) {
		return false
	}
	name = strings.ToLower(name)
	return slices.ContainsFunc(o.Allowed, func(pattern string) bool {
		return matchNameLabels(strings.ToLower(pattern), name)
	})
}

// matchNameLabels matches label by label, so a "*" never crosses a dot and a
// pattern such as "app-*" can't admit a name shaped like a host outside the
// network.
func matchNameLabels(pattern, name string) bool {
	for {
		patternLabel, patternRest, patternMore := strings.Cut(pattern, ".")
		label, rest, more := strings.Cut(name, ".")
		if patternMore != more || !matchGlobSegment(patternLabel, label) {
			return false
		}
		if !more {
			return true
		}
		pattern, name = patternRest, rest
	}
}

// ValidContainerNamePattern reports whether pattern can match a name at all.
func ValidContainerNamePattern(pattern string) bool { return validNameLabels(pattern, true) }

// validNameLabels reports whether name is dot-separated labels of ASCII
// letters, digits, "_" and "-", none of them empty. wildcard also admits "*".
func validNameLabels(name string, wildcard bool) bool {
	label := 0
	for i := range len(name) {
		switch c := name[i]; {
		case c == '.':
			if label == 0 {
				return false
			}
			label = 0
			continue
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-':
		case c == '*' && wildcard:
		default:
			return false
		}
		label++
	}
	return label > 0
}

// requestNames lists the names a request sets, or gives the reason it can't be
// held to the list.
type requestNames func(query url.Values, body []byte) ([]requestedName, string, error)

// guardContainerNames holds the request to container_names.allowed. It returns
// false when a response was written.
func (g *resourceLimitGuard) guardContainerNames(w http.ResponseWriter, r *http.Request, normPath string, policy PolicyConfig) bool {
	if len(policy.ContainerNames.Allowed) == 0 {
		return true
	}
	_, isRename := containerSubresourcePath(normPath, "rename")
	switch {
	case hookOf(http.MethodPost, normPath) == route.HookContainerCreate:
		return g.holdNames(w, r, "container create", policy, maxContainerCreateBodyBytes, dockerCreateNames)
	case isLibpodContainerCreatePath(normPath):
		return g.holdNames(w, r, "libpod container create", policy, maxContainerCreateBodyBytes, libpodCreateNames)
	case isLibpodPodCreatePath(normPath):
		return g.holdNames(w, r, "libpod pod create", policy, maxContainerCreateBodyBytes, libpodPodNames)
	case isRename:
		return g.holdNames(w, r, "container rename", policy, 0, renameNames)
	case isNetworkActionPath(normPath, "connect"):
		return g.holdNames(w, r, "network connect", policy, maxNetworkBodyBytes, dockerConnectNames)
	case isLibpodNetworkConnectPath(normPath):
		return g.holdNames(w, r, "network connect", policy, maxNetworkBodyBytes, libpodConnectNames)
	case isServiceWritePath(normPath):
		return g.guardServiceNames(w, r, normPath, policy)
	case isCompatBuildPath(normPath):
		return g.holdNames(w, r, "build", policy, 0, compatBuildNames)
	case isLibpodBuildPath(normPath):
		return g.holdNames(w, r, "build", policy, 0, libpodBuildNames)
	case isLibpodContainerRestorePath(normPath):
		return g.denyNames(w, r, "libpod container restore denied: a checkpoint archive carries its own names, so a restore can't be held to "+containerNamesSetting, policy)
	case isLibpodQuadletInstallPath(normPath):
		return g.denyNames(w, r, "libpod quadlet install denied: a unit file can name its containers, so it can't be held to "+containerNamesSetting, policy)
	case isLibpodPlayKubeCreatePath(normPath):
		return g.denyNames(w, r, "libpod play kube denied: the YAML body is not inspected, so its names can't be held to "+containerNamesSetting, policy)
	default:
		return true
	}
}

func (g *resourceLimitGuard) denyNames(w http.ResponseWriter, r *http.Request, reason string, policy PolicyConfig) bool {
	return !g.exposureDeny(w, r, http.StatusForbidden, reasonCodeRequestBodyPolicyDenied, reason, policy.DenyResponseVerbosity)
}

// holdNames reads a request's names and holds them to the list. maxBody is 0
// for a route whose names are all in the query. It returns false when a
// response was written.
func (g *resourceLimitGuard) holdNames(w http.ResponseWriter, r *http.Request, subject string, policy PolicyConfig, maxBody int64, read requestNames) bool {
	var body []byte
	if maxBody > 0 {
		var ok bool
		if body, ok = g.readNamesBody(w, r, subject, policy, maxBody); !ok {
			return false
		}
	}
	names, reason, err := read(logging.RequestQuery(r), body)
	if err != nil {
		logRequestError(g.logger, r, slog.LevelDebug, "container name body undecodable", err)
		reason = subject + " denied: the request body could not be decoded, so its names can't be checked"
	}
	if reason == "" {
		reason = policy.ContainerNames.refusal(subject, names)
	}
	if reason == "" {
		return true
	}
	return g.denyNames(w, r, reason, policy)
}

// readNamesBody reads the body and refuses one whose keys the engine could
// bind differently. It returns false when a response was written.
func (g *resourceLimitGuard) readNamesBody(w http.ResponseWriter, r *http.Request, subject string, policy PolicyConfig, maxBody int64) ([]byte, bool) {
	body, err := readBoundedBodyUnchecked(r, maxBody)
	if err != nil {
		if isBodyTooLargeError(err) {
			g.exposureDeny(w, r, http.StatusRequestEntityTooLarge, reasonCodeRequestBodyTooLarge,
				fmt.Sprintf("%s denied: request body exceeds %d byte limit", subject, maxBody), policy.DenyResponseVerbosity)
			return nil, false
		}
		g.exposureDeny(w, r, http.StatusBadRequest, reasonCodeRequestBodyInspectionFailed,
			subject+" denied: request body could not be read", policy.DenyResponseVerbosity)
		return nil, false
	}
	if rejectAmbiguousBodyKeys(body) != nil {
		reason := ambiguousRequestBodyStaticReason(subject)
		if !logging.MetaForRequest(w, r).AllowsPassThrough() {
			g.exposureDeny(w, r, http.StatusBadRequest, reasonCodeRequestBodyAmbiguous, reason, policy.DenyResponseVerbosity)
			return nil, false
		}
		logging.SetWouldDenyWithCode(w, r, reasonCodeRequestBodyAmbiguous, reason, nil)
	}
	return body, true
}

// decodeNames decodes a request body. An empty body sets nothing.
func decodeNames(body []byte, into any) error {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	return json.Unmarshal(body, into)
}

// queryName is the `name` query parameter of a create or a rename.
func queryName(query url.Values, subject string) (requestedName, string) {
	value, _, ok := queryparam.Scalar(query, "name")
	if !ok {
		return requestedName{}, ambiguousQueryReason(subject, "name")
	}
	return requestedName{nameKindName, value}, ""
}

func renameNames(query url.Values, _ []byte) ([]requestedName, string, error) {
	name, reason := queryName(query, "container rename")
	return []requestedName{name}, reason, nil
}

// endpointNames are the names a Docker EndpointSettings sets. DNSNames is
// part of the same wire type, so it is held like Aliases.
type endpointNames struct {
	Aliases  []string `json:"Aliases"`
	DNSNames []string `json:"DNSNames"`
}

func (e *endpointNames) names() []requestedName {
	if e == nil {
		return nil
	}
	names := appendNames(nil, nameKindAlias, e.Aliases)
	return appendNames(names, nameKindDNS, e.DNSNames)
}

func appendNames(names []requestedName, kind nameKind, values []string) []requestedName {
	for _, value := range values {
		names = append(names, requestedName{kind, value})
	}
	return names
}

func dockerCreateNames(query url.Values, body []byte) ([]requestedName, string, error) {
	const subject = "container create"
	name, reason := queryName(query, subject)
	if reason != "" {
		return nil, reason, nil
	}
	var req struct {
		Hostname   string `json:"Hostname"`
		HostConfig struct {
			NetworkMode string `json:"NetworkMode"`
			UTSMode     string `json:"UTSMode"`
		} `json:"HostConfig"`
		NetworkingConfig struct {
			EndpointsConfig map[string]*endpointNames `json:"EndpointsConfig"`
		} `json:"NetworkingConfig"`
	}
	if err := decodeNames(body, &req); err != nil {
		return nil, "", err
	}
	if inheritsHostname(req.HostConfig.UTSMode) {
		return nil, inheritedHostnameReason(subject), nil
	}
	names := []requestedName{name, {nameKindHostname, req.Hostname}}
	endpoints := req.NetworkingConfig.EndpointsConfig
	for _, network := range slices.Sorted(maps.Keys(endpoints)) {
		names = append(names, endpoints[network].names()...)
	}
	return appendNames(names, nameKindAlias, networkModeAliases(req.HostConfig.NetworkMode)), "", nil
}

// networkModeAliases lists the aliases in a NetworkMode such as
// "net:alias=db", which Podman's compat create parses. A Docker
// network name can't hold a ":".
func networkModeAliases(mode string) []string {
	if strings.HasPrefix(mode, "container:") || strings.HasPrefix(mode, "ns:") {
		return nil
	}
	_, options, _ := strings.Cut(mode, ":")
	var aliases []string
	for option := range strings.SplitSeq(options, ",") {
		if key, value, _ := strings.Cut(option, "="); key == "alias" {
			aliases = append(aliases, value)
		}
	}
	return aliases
}

// inheritsHostname reports a UTS mode that hands the new container another
// container's hostname, which Podman then registers as a DNS name. A hostname
// in the request doesn't change that: Podman clears it when it is also a pod's
// name (6.2.1, pkg/specgen/generate/container_create.go MakeContainer) and
// refuses the create otherwise.
func inheritsHostname(utsMode string) bool {
	return strings.HasPrefix(strings.ToLower(utsMode), "container")
}

func inheritedHostnameReason(subject string) string {
	return subject + " denied: joining another container's UTS namespace takes its hostname, which can't be held to " + containerNamesSetting
}

// networkOptionNames reads a libpod PerNetworkOptions object. It has few enough
// fields that Podman 6 matches its keys by hash (see
// libpodNamespace.UnmarshalJSON), so a key that isn't one of them is refused.
func networkOptionNames(subject string, options map[string]json.RawMessage) ([]requestedName, string, error) {
	var names []requestedName
	for _, key := range slices.Sorted(maps.Keys(options)) {
		switch strings.ToLower(key) {
		case "aliases":
			var aliases []string
			if err := json.Unmarshal(options[key], &aliases); err != nil {
				return nil, "", err
			}
			names = appendNames(names, nameKindAlias, aliases)
		case "static_ips", "static_mac", "interface_name", "options":
		default:
			return nil, fmt.Sprintf("%s denied: unknown network option %+q, so its aliases can't be checked", subject, echoRefusedKey(key)), nil
		}
	}
	return names, "", nil
}

func libpodNetworkNames(subject string, names []requestedName, networks map[string]map[string]json.RawMessage) ([]requestedName, string, error) {
	for _, network := range slices.Sorted(maps.Keys(networks)) {
		aliases, reason, err := networkOptionNames(subject, networks[network])
		if reason != "" || err != nil {
			return nil, reason, err
		}
		names = append(names, aliases...)
	}
	return names, "", nil
}

func libpodCreateNames(_ url.Values, body []byte) ([]requestedName, string, error) {
	const subject = "libpod container create"
	var req struct {
		Name     string                                `json:"name"`
		Hostname string                                `json:"hostname"`
		Pod      string                                `json:"pod"`
		NetNS    libpodNamespace                       `json:"netns"`
		UtsNS    libpodNamespace                       `json:"utsns"`
		Networks map[string]map[string]json.RawMessage `json:"networks"`
	}
	if err := decodeNames(body, &req); err != nil {
		return nil, "", err
	}
	if inheritsHostname(req.UtsNS.NSMode) {
		return nil, inheritedHostnameReason(subject), nil
	}
	// A pod's members take its hostname unless their UTS namespace is private.
	// One that shares the pod's network registers no name of its own, but one
	// with its own network does.
	ownNetwork := len(req.Networks) > 0 || req.NetNS.NSMode == "bridge" || req.NetNS.NSMode == "private"
	if req.Pod != "" && ownNetwork && req.UtsNS.NSMode != "private" {
		return nil, subject + " denied: a pod member with its own network takes the pod's hostname, which can't be held to " + containerNamesSetting + ", so set utsns to private", nil
	}
	names := []requestedName{{nameKindName, req.Name}, {nameKindHostname, req.Hostname}}
	return libpodNetworkNames(subject, names, req.Networks)
}

func libpodPodNames(_ url.Values, body []byte) ([]requestedName, string, error) {
	var req struct {
		Name      string                                `json:"name"`
		Hostname  string                                `json:"hostname"`
		InfraName string                                `json:"infra_name"`
		Networks  map[string]map[string]json.RawMessage `json:"networks"`
	}
	if err := decodeNames(body, &req); err != nil {
		return nil, "", err
	}
	names := []requestedName{{nameKindName, req.Name}, {nameKindHostname, req.Hostname}, {nameKindName, req.InfraName}}
	return libpodNetworkNames("libpod pod create", names, req.Networks)
}

func dockerConnectNames(_ url.Values, body []byte) ([]requestedName, string, error) {
	var req struct {
		EndpointConfig *endpointNames `json:"EndpointConfig"`
	}
	if err := decodeNames(body, &req); err != nil {
		return nil, "", err
	}
	return req.EndpointConfig.names(), "", nil
}

// libpodConnectNames reads entities.NetworkConnectOptions, which is the
// container plus PerNetworkOptions inlined.
func libpodConnectNames(_ url.Values, body []byte) ([]requestedName, string, error) {
	var options map[string]json.RawMessage
	if err := decodeNames(body, &options); err != nil {
		return nil, "", err
	}
	maps.DeleteFunc(options, func(key string, _ json.RawMessage) bool { return strings.EqualFold(key, "container") })
	return networkOptionNames("network connect", options)
}

// A build's RUN containers answer to the hostname in the base image, which
// sockguard can't check, so a build can't join a network where names resolve.
const namedNetworkBuildReason = "build denied: RUN containers on a named network answer to the base image's hostname, so this build can't be held to " + containerNamesSetting

// compatBuildNames holds POST /build. A Docker classic build runs each RUN
// container on networkmode.
func compatBuildNames(query url.Values, body []byte) ([]requestedName, string, error) {
	mode, _, ok := queryparam.Scalar(query, "networkmode")
	if !ok {
		return nil, ambiguousQueryReason("build", "networkmode"), nil
	}
	switch {
	case mode == "", mode == "default", mode == "bridge", mode == "none", mode == "host", strings.HasPrefix(mode, "container:"):
		return libpodBuildNames(query, body)
	default:
		return nil, namedNetworkBuildReason, nil
	}
}

// libpodBuildNames holds Podman's build routes, where a network is named in
// nsoptions. Their networkmode is a network policy, not a name.
func libpodBuildNames(query url.Values, _ []byte) ([]requestedName, string, error) {
	raw, _, ok := queryparam.Scalar(query, "nsoptions")
	if !ok {
		return nil, ambiguousQueryReason("build", "nsoptions"), nil
	}
	if raw == "" {
		return nil, "", nil
	}
	var namespaces []podmanBuildNamespace
	if json.Unmarshal([]byte(raw), &namespaces) != nil {
		return nil, "build denied: malformed nsoptions", nil
	}
	for _, namespace := range namespaces {
		if strings.EqualFold(namespace.Name, "network") && !namespace.Host && namespace.Path != "" {
			return nil, namedNetworkBuildReason, nil
		}
	}
	return nil, "", nil
}

// serviceSpecNames are the names in a swarm ServiceSpec. The top-level
// Networks is the deprecated form dockerd still reads when
// TaskTemplate.Networks is empty.
type serviceSpecNames struct {
	Name         string `json:"Name"`
	TaskTemplate struct {
		ContainerSpec *struct {
			Hostname string `json:"Hostname"`
		} `json:"ContainerSpec"`
		Networks []endpointNames `json:"Networks"`
	} `json:"TaskTemplate"`
	Networks []endpointNames `json:"Networks"`
}

func (s serviceSpecNames) names() []requestedName {
	names := []requestedName{{nameKindName, s.Name}}
	if s.TaskTemplate.ContainerSpec != nil {
		names = append(names, requestedName{nameKindHostname, s.TaskTemplate.ContainerSpec.Hostname})
	}
	for _, network := range slices.Concat(s.TaskTemplate.Networks, s.Networks) {
		names = appendNames(names, nameKindAlias, network.Aliases)
	}
	return names
}

// guardServiceNames holds service create and update, including the stored spec
// a rollback re-applies, the way guardServiceExposure does. It returns false
// when a response was written.
func (g *resourceLimitGuard) guardServiceNames(w http.ResponseWriter, r *http.Request, normPath string, policy PolicyConfig) bool {
	const subject = "service"
	id, isUpdate := serviceUpdateIdentifier(normPath)
	if isUpdate {
		manual, valid := serviceManualRollbackQuery(r)
		if !valid {
			g.exposureDeny(w, r, http.StatusBadRequest, reasonCodeResourceLimitRequestInvalid,
				"service update denied: rollback query parameter must have exactly one value", policy.DenyResponseVerbosity)
			return false
		}
		if manual {
			return g.guardStoredServiceNames(w, r, id, policy, "manual")
		}
	}
	body, ok := g.readNamesBody(w, r, subject, policy, maxServiceBodyBytes)
	if !ok {
		return false
	}
	var req struct {
		serviceSpecNames
		serviceUpdateIntent
	}
	if err := decodeNames(body, &req); err != nil {
		logRequestError(g.logger, r, slog.LevelDebug, "container name body undecodable", err)
		return g.denyNames(w, r, subject+" denied: the request body could not be decoded, so its names can't be checked", policy)
	}
	if reason := policy.ContainerNames.refusal(subject, req.names()); reason != "" && !g.denyNames(w, r, reason, policy) {
		return false
	}
	if !isUpdate || !req.failureActionIsRollback() {
		return true
	}
	return g.guardStoredServiceNames(w, r, id, policy, "automatic")
}

// guardStoredServiceNames holds the names a rollback re-applies: PreviousSpec
// for a manual one, the current Spec for an automatic one.
func (g *resourceLimitGuard) guardStoredServiceNames(w http.ResponseWriter, r *http.Request, id string, policy PolicyConfig, kind string) bool {
	if _, ok := serviceVersionQuery(r); !ok {
		g.exposureDeny(w, r, http.StatusBadRequest, reasonCodeResourceLimitRequestInvalid,
			"service update denied: a single numeric version query parameter is required", policy.DenyResponseVerbosity)
		return false
	}
	current, ok := g.inspectServiceForRollbackNetworks(w, r, id, policy, kind)
	if !ok {
		return false
	}
	if current == nil {
		return true
	}
	names := current.specNames
	if kind == "manual" {
		names = current.previousSpecNames
	}
	if reason := policy.ContainerNames.refusal("service", names); reason != "" {
		return g.denyNames(w, r, reason, policy)
	}
	return true
}
