package filter

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

const maxSwarmBodyBytes = 256 << 10 // 256 KiB

// SwarmOptions configures request-body inspection for swarm writes.
type SwarmOptions struct {
	AllowForceNewCluster          bool
	AllowExternalCA               bool
	AllowedJoinRemoteAddrs        []string
	AllowTokenRotation            bool
	AllowManagerUnlockKeyRotation bool
	AllowAutoLockManagers         bool
	AllowSigningCAUpdate          bool
	AllowUnlock                   bool
	AllowDefaultAddrPool          bool
	// The addresses an init or join may choose. An empty list restricts
	// nothing, unlike AllowedJoinRemoteAddrs.
	AllowedListenAddrs    []string
	AllowedAdvertiseAddrs []string
	AllowedDataPathAddrs  []string
	AllowedDataPathPorts  []int
}

type swarmPolicy struct {
	allowForceNewCluster          bool
	allowExternalCA               bool
	allowedJoinRemoteAddrs        []string
	allowTokenRotation            bool
	allowManagerUnlockKeyRotation bool
	allowAutoLockManagers         bool
	allowSigningCAUpdate          bool
	allowUnlock                   bool
	allowDefaultAddrPool          bool
	allowedListenAddrs            swarmAddrAllowlist
	allowedAdvertiseAddrs         swarmAddrAllowlist
	allowedDataPathAddrs          swarmAddrAllowlist
	allowedDataPathPorts          []int
}

type swarmInitRequest struct {
	ListenAddr      string `json:"ListenAddr"`
	AdvertiseAddr   string `json:"AdvertiseAddr"`
	DataPathAddr    string `json:"DataPathAddr"`
	DataPathPort    uint32 `json:"DataPathPort"`
	ForceNewCluster bool   `json:"ForceNewCluster"`
	// AutoLockManagers is init's own field, separate from the spec's
	// EncryptionConfig. The daemon honors either one when it creates the
	// cluster.
	AutoLockManagers bool            `json:"AutoLockManagers"`
	Spec             swarmSpecConfig `json:"Spec"`
	// DefaultAddrPool and SubnetSize pick where every later overlay network
	// draws its subnet from. Only init takes them.
	DefaultAddrPool []string `json:"DefaultAddrPool"`
	SubnetSize      uint32   `json:"SubnetSize"`
}

type swarmJoinRequest struct {
	ListenAddr    string   `json:"ListenAddr"`
	AdvertiseAddr string   `json:"AdvertiseAddr"`
	DataPathAddr  string   `json:"DataPathAddr"`
	RemoteAddrs   []string `json:"RemoteAddrs"`
	JoinToken     string   `json:"JoinToken"`
}

type swarmUpdateRequest struct {
	CAConfig         swarmCAConfig `json:"CAConfig"`
	EncryptionConfig struct {
		AutoLockManagers bool `json:"AutoLockManagers"`
	} `json:"EncryptionConfig"`
}

type swarmUnlockRequest struct {
	UnlockKey string `json:"UnlockKey"`
}

type swarmSpecConfig struct {
	CAConfig         swarmCAConfig `json:"CAConfig"`
	EncryptionConfig struct {
		AutoLockManagers bool `json:"AutoLockManagers"`
	} `json:"EncryptionConfig"`
}

type swarmCAConfig struct {
	ExternalCAs   []json.RawMessage `json:"ExternalCAs"`
	SigningCACert string            `json:"SigningCACert"`
	SigningCAKey  string            `json:"SigningCAKey"`
	ForceRotate   uint64            `json:"ForceRotate"`
}

func newSwarmPolicy(opts SwarmOptions) swarmPolicy {
	return swarmPolicy{
		allowForceNewCluster:          opts.AllowForceNewCluster,
		allowExternalCA:               opts.AllowExternalCA,
		allowedJoinRemoteAddrs:        normalizeSwarmRemoteAddrs(opts.AllowedJoinRemoteAddrs),
		allowTokenRotation:            opts.AllowTokenRotation,
		allowManagerUnlockKeyRotation: opts.AllowManagerUnlockKeyRotation,
		allowAutoLockManagers:         opts.AllowAutoLockManagers,
		allowSigningCAUpdate:          opts.AllowSigningCAUpdate,
		allowUnlock:                   opts.AllowUnlock,
		allowDefaultAddrPool:          opts.AllowDefaultAddrPool,
		allowedListenAddrs:            newSwarmAddrAllowlist(opts.AllowedListenAddrs, swarmListenEntry),
		allowedAdvertiseAddrs:         newSwarmAddrAllowlist(opts.AllowedAdvertiseAddrs, swarmAdvertiseEntry),
		allowedDataPathAddrs:          newSwarmAddrAllowlist(opts.AllowedDataPathAddrs, swarmDataPathEntry),
		allowedDataPathPorts:          slices.Clone(opts.AllowedDataPathPorts),
	}
}

func (p swarmPolicy) inspect(logger *slog.Logger, r *http.Request, normalizedPath string) (string, error) {
	if r == nil || r.Method != http.MethodPost || r.Body == nil {
		return "", nil
	}

	switch normalizedPath {
	case "/swarm/init":
		return p.inspectInit(logger, r)
	case "/swarm/join":
		return p.inspectJoin(logger, r)
	case "/swarm/update":
		return p.inspectUpdate(logger, r)
	case "/swarm/unlock":
		return p.inspectUnlock(logger, r)
	default:
		return "", nil
	}
}

func (p swarmPolicy) inspectInit(logger *slog.Logger, r *http.Request) (string, error) {
	body, err := readBoundedBody(r, maxSwarmBodyBytes)
	if err != nil {
		if isBodyTooLargeError(err) {
			return "", newRequestRejectionError(http.StatusRequestEntityTooLarge, fmt.Sprintf("swarm init denied: request body exceeds %d byte limit", maxSwarmBodyBytes))
		}
		return "", fmt.Errorf("read body: %w", err)
	}

	if len(body) == 0 {
		return "", nil
	}

	var req swarmInitRequest
	if err := decodePolicySubsetJSON(body, &req); err != nil {
		logRequestError(logger, r, slog.LevelDebug, "swarm init request body could not be decoded for Sockguard policy inspection; deferring to Docker validation", err)
		return "swarm init denied: request body could not be inspected", nil
	}

	if !p.allowForceNewCluster && req.ForceNewCluster {
		return "swarm init denied: force-new-cluster is not allowed", nil
	}
	if !p.allowExternalCA && len(req.Spec.CAConfig.ExternalCAs) > 0 {
		return "swarm init denied: external CAs are not allowed", nil
	}
	if !p.allowSigningCAUpdate && hasSwarmSigningCAUpdate(req.Spec.CAConfig) {
		return "swarm init denied: signing CA updates are not allowed", nil
	}
	if !p.allowAutoLockManagers && (req.AutoLockManagers || req.Spec.EncryptionConfig.AutoLockManagers) {
		return "swarm init denied: manager autolock is not allowed", nil
	}
	if !p.allowDefaultAddrPool && setsSwarmAddressPool(req) {
		return "swarm init denied: setting the default address pool or subnet size requires request_body.swarm.allow_default_addr_pool", nil
	}
	if denial := p.addressDenial(false, req.ListenAddr, req.AdvertiseAddr, req.DataPathAddr); denial != "" {
		return "swarm init denied: " + denial, nil
	}
	if denial := p.dataPathPortDenial(req.DataPathPort); denial != "" {
		return "swarm init denied: " + denial, nil
	}

	return "", nil
}

func (p swarmPolicy) inspectJoin(logger *slog.Logger, r *http.Request) (string, error) {
	body, err := readBoundedBody(r, maxSwarmBodyBytes)
	if err != nil {
		if isBodyTooLargeError(err) {
			return "", newRequestRejectionError(http.StatusRequestEntityTooLarge, fmt.Sprintf("swarm join denied: request body exceeds %d byte limit", maxSwarmBodyBytes))
		}
		return "", fmt.Errorf("read body: %w", err)
	}

	if len(body) == 0 {
		return "", nil
	}

	var req swarmJoinRequest
	if err := decodePolicySubsetJSON(body, &req); err != nil {
		logRequestError(logger, r, slog.LevelDebug, "swarm join request body could not be decoded for Sockguard policy inspection; deferring to Docker validation", err)
		return "swarm join denied: request body could not be inspected", nil
	}

	for _, remoteAddr := range req.RemoteAddrs {
		normalized := normalizeSwarmRemoteAddr(remoteAddr)
		if normalized == "" || p.joinRemoteAddrAllowed(normalized) {
			continue
		}
		return fmt.Sprintf("swarm join denied: remote address %q is not allowlisted", normalized), nil
	}
	if denial := p.addressDenial(true, req.ListenAddr, req.AdvertiseAddr, req.DataPathAddr); denial != "" {
		return "swarm join denied: " + denial, nil
	}

	return "", nil
}

// addressDenial checks the addresses an init or join gives this node, those an
// omitted field takes from another one included.
func (p swarmPolicy) addressDenial(join bool, listenAddr, advertiseAddr, dataPathAddr string) string {
	if !p.allowedListenAddrs.permits(listenAddr, swarmListenAddrKey) {
		return fmt.Sprintf("listen address %q is not in allowed_listen_addrs", listenAddr)
	}
	if !p.allowedAdvertiseAddrs.permits(advertiseAddr, swarmAdvertiseAddrKey(listenAddr)) {
		return fmt.Sprintf("advertise address %q is not in allowed_advertise_addrs", advertiseAddr)
	}
	if !p.allowedDataPathAddrs.permits(dataPathAddr, swarmDataPathAddrKey) {
		return fmt.Sprintf("data path address %q is not in allowed_data_path_addrs", dataPathAddr)
	}
	if denial := p.advertiseFallbackDenial(join, listenAddr, advertiseAddr); denial != "" {
		return denial
	}
	return p.dataPathFallbackDenial(join, listenAddr, advertiseAddr, dataPathAddr)
}

// advertiseFallbackDenial checks what the listen address contributes to the
// advertised one. With no advertise address the node advertises the listen
// port, and on join a specific listen host too. An empty listen address passes
// because the daemon refuses the request.
func (p swarmPolicy) advertiseFallbackDenial(join bool, listenAddr, advertiseAddr string) string {
	usesListen := advertiseAddr == "" || (join && joinMayDropAdvertiseAddr(advertiseAddr))
	if !p.allowedAdvertiseAddrs.set || listenAddr == "" || !usesListen {
		return ""
	}
	host, port, ok := listenHostPort(listenAddr)
	if ok && (!join || isUnspecifiedHost(host)) {
		if p.allowedAdvertiseAddrs.permitsPort(port) {
			return ""
		}
		return fmt.Sprintf("listen address %q sets the advertised port and no allowed_advertise_addrs entry uses it", listenAddr)
	}
	if ok {
		if key, keyOK := swarmAddrKey(host, port); keyOK && slices.Contains(p.allowedAdvertiseAddrs.entries, key) {
			return ""
		}
	}
	return fmt.Sprintf("listen address %q is also the advertise address and is not in allowed_advertise_addrs", listenAddr)
}

// dataPathFallbackDenial checks the data path address when none is sent. The
// daemon then uses the advertised host.
func (p swarmPolicy) dataPathFallbackDenial(join bool, listenAddr, advertiseAddr, dataPathAddr string) string {
	if !p.allowedDataPathAddrs.set || dataPathAddr != "" {
		return ""
	}
	if advertiseAddr != "" {
		host, ok := swarmAdvertiseHost(advertiseAddr)
		if !ok || !slices.Contains(p.allowedDataPathAddrs.entries, canonicalSwarmHost(host)) {
			return fmt.Sprintf("advertise address %q is also the data path address and is not in allowed_data_path_addrs", advertiseAddr)
		}
		if !join || !joinMayDropAdvertiseAddr(advertiseAddr) {
			return ""
		}
	}
	if !join || listenAddr == "" {
		return ""
	}
	host, _, ok := listenHostPort(listenAddr)
	if ok && (isUnspecifiedHost(host) || slices.Contains(p.allowedDataPathAddrs.entries, canonicalSwarmHost(host))) {
		return ""
	}
	return fmt.Sprintf("listen address %q is also the data path address and is not in allowed_data_path_addrs", listenAddr)
}

// dataPathPortDenial checks the port the daemon will use, which is its default
// when the request names none.
func (p swarmPolicy) dataPathPortDenial(port uint32) string {
	if len(p.allowedDataPathPorts) == 0 {
		return ""
	}
	if port == 0 {
		if slices.Contains(p.allowedDataPathPorts, swarmDefaultDataPathPort) {
			return ""
		}
		return fmt.Sprintf("the default data path port %d is not in allowed_data_path_ports", swarmDefaultDataPathPort)
	}
	if slices.Contains(p.allowedDataPathPorts, int(port)) {
		return ""
	}
	return fmt.Sprintf("data path port %d is not in allowed_data_path_ports", port)
}

func (p swarmPolicy) inspectUpdate(logger *slog.Logger, r *http.Request) (string, error) {
	body, err := readBoundedBody(r, maxSwarmBodyBytes)
	if err != nil {
		if isBodyTooLargeError(err) {
			return "", newRequestRejectionError(http.StatusRequestEntityTooLarge, fmt.Sprintf("swarm update denied: request body exceeds %d byte limit", maxSwarmBodyBytes))
		}
		return "", fmt.Errorf("read body: %w", err)
	}

	if len(body) == 0 {
		return "", nil
	}

	var req swarmUpdateRequest
	if err := decodePolicySubsetJSON(body, &req); err != nil {
		logRequestError(logger, r, slog.LevelDebug, "swarm update request body could not be decoded for Sockguard policy inspection; deferring to Docker validation", err)
		return "swarm update denied: request body could not be inspected", nil
	}

	if !p.allowExternalCA && len(req.CAConfig.ExternalCAs) > 0 {
		return "swarm update denied: external CAs are not allowed", nil
	}
	if !p.allowSigningCAUpdate && hasSwarmSigningCAUpdate(req.CAConfig) {
		return "swarm update denied: signing CA updates are not allowed", nil
	}
	if !p.allowAutoLockManagers && req.EncryptionConfig.AutoLockManagers {
		return "swarm update denied: manager autolock is not allowed", nil
	}
	if !p.allowTokenRotation && dockerBoolValue(r, "rotateWorkerToken") {
		return "swarm update denied: worker token rotation is not allowed", nil
	}
	if !p.allowTokenRotation && dockerBoolValue(r, "rotateManagerToken") {
		return "swarm update denied: manager token rotation is not allowed", nil
	}
	if !p.allowManagerUnlockKeyRotation && dockerBoolValue(r, "rotateManagerUnlockKey") {
		return "swarm update denied: manager unlock key rotation is not allowed", nil
	}

	return "", nil
}

func (p swarmPolicy) inspectUnlock(logger *slog.Logger, r *http.Request) (string, error) {
	body, err := readBoundedBody(r, maxSwarmBodyBytes)
	if err != nil {
		if isBodyTooLargeError(err) {
			return "", newRequestRejectionError(http.StatusRequestEntityTooLarge, fmt.Sprintf("swarm unlock denied: request body exceeds %d byte limit", maxSwarmBodyBytes))
		}
		return "", fmt.Errorf("read body: %w", err)
	}

	if len(body) == 0 {
		return "", nil
	}

	var req swarmUnlockRequest
	if err := decodePolicySubsetJSON(body, &req); err != nil {
		logRequestError(logger, r, slog.LevelDebug, "swarm unlock request body could not be decoded for Sockguard policy inspection; denying", err)
		return "swarm unlock denied: request body could not be inspected", nil
	}

	if !p.allowUnlock {
		return "swarm unlock denied: swarm unlock is not allowed", nil
	}

	return "", nil
}

func normalizeSwarmRemoteAddrs(values []string) []string {
	normalized := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := normalizeSwarmRemoteAddr(value)
		if trimmed == "" || slices.Contains(normalized, trimmed) {
			continue
		}
		normalized = append(normalized, trimmed)
	}
	return normalized
}

func normalizeSwarmRemoteAddr(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func (p swarmPolicy) joinRemoteAddrAllowed(remoteAddr string) bool {
	return slices.Contains(p.allowedJoinRemoteAddrs, remoteAddr)
}

func hasSwarmSigningCAUpdate(cfg swarmCAConfig) bool {
	return strings.TrimSpace(cfg.SigningCACert) != "" || strings.TrimSpace(cfg.SigningCAKey) != "" || cfg.ForceRotate > 0
}

// setsSwarmAddressPool reports whether an init asks for anything but the
// daemon's own address pool. The docker CLI sends an empty pool and its flag
// default of 24, which is also what the daemon reads a zero size as.
func setsSwarmAddressPool(req swarmInitRequest) bool {
	return len(req.DefaultAddrPool) > 0 || (req.SubnetSize != 0 && req.SubnetSize != 24)
}

// dockerBoolValue mirrors the daemon's api/server/httputils.BoolValue: a query
// value is false only when empty or one of "0"/"no"/"false"/"none"
// (case-insensitive), and true otherwise.
//
// This must not be written as an allowlist of truthy spellings. The daemon
// treats every value outside the falsy set as true, so ?rotateManagerToken=2
// rotates the token at the daemon. An allowlist that recognizes only "1"/"true"
// and friends reads such a value as false, declines to deny, and forwards a
// rotation the operator disabled. proxy.dockerBoolValue carries the same
// semantics for the same reason.
func dockerBoolValue(r *http.Request, name string) bool {
	switch strings.ToLower(strings.TrimSpace(logging.RequestQuery(r).Get(name))) {
	case "", "0", "no", "false", "none":
		return false
	default:
		return true
	}
}
