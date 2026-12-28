package filter

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

const maxPluginBodyBytes = 512 << 20 // 512 MiB
// maxPluginPrivilegesBodyBytes caps the JSON-only plugin endpoints
// (/plugins/pull, /plugins/{id}/upgrade, /plugins/{id}/set), whose bodies are a
// small []pluginPrivilege / []string. Far below maxPluginBodyBytes — which is
// sized for the binary plugin-create archive that spools to disk — so a single
// request cannot force a half-gigabyte heap allocation via io.ReadAll.
const maxPluginPrivilegesBodyBytes = 1 << 20 // 1 MiB
// maxPluginDecompressedBytes bounds the *decompressed* size of a plugin-create
// archive to defuse gzip bombs: a body within the compressed maxPluginBodyBytes
// cap can otherwise expand to hundreds of GiB during the tar walk + drain.
const maxPluginDecompressedBytes int64 = 4 << 30 // 4 GiB (gzip-bomb guard)
const maxPluginConfigBytes = 64 << 10            // 64 KiB
const pluginConfigName = "config.json"

// errPluginDecompressedTooLarge is surfaced (unwrapped) by the gzip-tar probe
// when a plugin-create archive expands past maxPluginDecompressedBytes, so
// inspectPluginCreate can map it to a clean deny rather than a 500.
var errPluginDecompressedTooLarge = errors.New("decompressed plugin archive exceeds limit")

// PluginOptions configures request-body/query inspection for plugin writes.
type PluginOptions struct {
	AllowHostNetwork      bool
	AllowHostIPC          bool
	AllowHostPID          bool
	AllowAllDevices       bool
	AllowedBindMounts     []string
	AllowedDevices        []string
	AllowAllCapabilities  bool
	AllowedCapabilities   []string
	AllowAllRegistries    bool
	AllowOfficial         bool
	AllowedRegistries     []string
	AllowedSetEnvPrefixes []string
}

type pluginPolicy struct {
	allowHostNetwork      bool
	allowHostIPC          bool
	allowHostPID          bool
	allowAllDevices       bool
	allowedBindMounts     []string
	allowedDevices        []string
	allowAllCapabilities  bool
	allowedCapabilities   []string
	allowedSetEnvPrefixes []string
	imagePolicy           imagePullPolicy
	io                    ioDeps
}

type pluginPrivilege struct {
	Name        string   `json:"Name"`
	Description string   `json:"Description"`
	Value       []string `json:"Value"`
}

type pluginCreateConfig struct {
	Network struct {
		Type string `json:"Type"`
	} `json:"Network"`
	PropagatedMount string              `json:"PropagatedMount"`
	IpcHost         bool                `json:"IpcHost"`
	PidHost         bool                `json:"PidHost"`
	Mounts          []pluginCreateMount `json:"Mounts"`
	Linux           struct {
		Capabilities    []string `json:"Capabilities"`
		AllowAllDevices bool     `json:"AllowAllDevices"`
		Devices         []struct {
			Path string `json:"Path"`
		} `json:"Devices"`
	} `json:"Linux"`
}

type pluginCreateMount struct {
	Type    string   `json:"Type"`
	Source  string   `json:"Source"`
	Options []string `json:"Options"`
}

func newPluginPolicy(opts PluginOptions) pluginPolicy {
	allowedMounts := compileHostMountGrants(opts.AllowedBindMounts)
	allowedDevices := normalizePluginPaths(opts.AllowedDevices)
	allowedCapabilities := normalizePluginCapabilities(opts.AllowedCapabilities)
	allowedSetEnvPrefixes := normalizePluginSetEnvPrefixes(opts.AllowedSetEnvPrefixes)

	return pluginPolicy{
		allowHostNetwork:      opts.AllowHostNetwork,
		allowHostIPC:          opts.AllowHostIPC,
		allowHostPID:          opts.AllowHostPID,
		allowAllDevices:       opts.AllowAllDevices,
		allowedBindMounts:     allowedMounts,
		allowedDevices:        allowedDevices,
		allowAllCapabilities:  opts.AllowAllCapabilities,
		allowedCapabilities:   allowedCapabilities,
		allowedSetEnvPrefixes: allowedSetEnvPrefixes,
		imagePolicy: newImagePullPolicy(ImagePullOptions{
			AllowAllRegistries: opts.AllowAllRegistries,
			AllowOfficial:      opts.AllowOfficial,
			AllowedRegistries:  opts.AllowedRegistries,
		}),
		io: defaultIODeps(),
	}
}

func (p pluginPolicy) inspect(logger *slog.Logger, r *http.Request, normalizedPath string) (string, error) {
	if r == nil || r.Method != http.MethodPost {
		return "", nil
	}

	switch pluginAction(normalizedPath) {
	case "pull":
		return p.inspectRemotePlugin(logger, r, "plugin pull")
	case "upgrade":
		return p.inspectRemotePlugin(logger, r, "plugin upgrade")
	case "set":
		return p.inspectPluginSet(logger, r)
	case "create":
		return p.inspectPluginCreate(logger, r)
	case pluginActionUnrouted:
		// A bare /plugins/set or /plugins/upgrade has no plugin name, so the
		// daemon's router has no route for it and answers 404. Deny it here
		// rather than forward it: no inspector can say what it would do.
		return "plugin request does not name a plugin", nil
	default:
		return "", nil
	}
}

func (p pluginPolicy) inspectRemotePlugin(logger *slog.Logger, r *http.Request, subject string) (string, error) {
	query := logging.RequestQuery(r)
	if remote := strings.TrimSpace(query.Get("remote")); remote != "" {
		if denyReason := p.imagePolicy.denyReasonForReference(remote, subject); denyReason != "" {
			return denyReason, nil
		}
	}
	if reason, err := p.inspectPrivileges(logger, r, subject); reason != "" || err != nil {
		return reason, err
	}
	// The body contains the caller's requested privileges, not the remote
	// manifest. It cannot authorize the daemon's eventual mount configuration.
	return subject + " denied: remote plugin manifest cannot be verified", nil
}

func (p pluginPolicy) inspectPrivileges(logger *slog.Logger, r *http.Request, subject string) (string, error) {
	if r.Body == nil {
		return "", nil
	}

	body, err := readBoundedBody(r, maxPluginPrivilegesBodyBytes)
	if err != nil {
		if isBodyTooLargeError(err) {
			return "", newRequestRejectionError(http.StatusRequestEntityTooLarge, fmt.Sprintf("%s denied: request body exceeds %d byte limit", subject, maxPluginPrivilegesBodyBytes))
		}
		return "", fmt.Errorf("read body: %w", err)
	}

	if len(body) == 0 {
		return "", nil
	}

	var privileges []pluginPrivilege
	if err := decodePolicySubsetJSON(body, &privileges); err != nil {
		logRequestError(logger, r, slog.LevelDebug, "plugin privilege body could not be decoded for Sockguard policy inspection; deferring to Docker validation", err)
		return "plugin denied: request body could not be inspected", nil
	}

	return p.denyReasonForPrivileges(subject, privileges), nil
}

func (p pluginPolicy) inspectPluginSet(logger *slog.Logger, r *http.Request) (string, error) {
	if r.Body == nil {
		return "", nil
	}

	body, err := readBoundedBody(r, maxPluginPrivilegesBodyBytes)
	if err != nil {
		if isBodyTooLargeError(err) {
			return "", newRequestRejectionError(http.StatusRequestEntityTooLarge, fmt.Sprintf("plugin set denied: request body exceeds %d byte limit", maxPluginPrivilegesBodyBytes))
		}
		return "", fmt.Errorf("read body: %w", err)
	}

	if len(body) == 0 {
		return "", nil
	}

	var settings []string
	if err := decodePolicySubsetJSON(body, &settings); err != nil {
		logRequestError(logger, r, slog.LevelDebug, "plugin set body could not be decoded for Sockguard policy inspection; denying (fail-closed)", err)
		// Fail closed: a body that is valid JSON but not a []string (e.g. {} or an
		// array of non-strings) would otherwise skip every AllowedSetEnvPrefixes /
		// bind-mount / device allowlist check. Deny, matching inspectPrivileges.
		return "plugin set denied: request body could not be inspected", nil
	}

	for _, setting := range settings {
		key, value, ok := strings.Cut(setting, "=")
		if !ok {
			return "plugin set denied: setting is not an allowed assignment", nil
		}
		// Docker derives the field of a bare setting from the installed
		// manifest, so the setting name alone cannot distinguish a mount
		// from an environment value or device.
		dot := strings.LastIndexByte(key, '.')
		if dot <= 0 {
			return fmt.Sprintf("plugin set denied: setting %q needs an explicit .source, .path, or .value field", key), nil
		}
		switch key[dot+1:] {
		case "source":
			if !hostMountPathAllowed(value, p.allowedBindMounts) {
				return fmt.Sprintf("plugin set denied: bind mount setting %q is not allowlisted", key), nil
			}
		case "path":
			if device, ok := normalizeBindMount(value); !ok || !p.deviceAllowed(device) {
				return fmt.Sprintf("plugin set denied: device setting %q is not allowlisted", key), nil
			}
		case "value":
			if !p.setEnvAllowed(key[:dot]+"="+value) && !p.setEnvAllowed(setting) {
				return fmt.Sprintf("plugin set denied: setting %q is not allowlisted", key), nil
			}
		default:
			return fmt.Sprintf("plugin set denied: setting %q is not an allowed assignment", key), nil
		}
	}

	return "", nil
}

func (p pluginPolicy) inspectPluginCreate(logger *slog.Logger, r *http.Request) (string, error) {
	if r.Body == nil {
		return "", nil
	}

	spool, size, err := p.io.spoolRequestBodyToTempFile(r, "sockguard-plugin-", maxPluginBodyBytes)
	if err != nil {
		return "", err
	}
	if spool.tooLarge {
		return "", newRequestRejectionError(http.StatusRequestEntityTooLarge, fmt.Sprintf("plugin create denied: request body exceeds %d byte limit", maxPluginBodyBytes))
	}
	if size == 0 {
		return "", nil
	}

	configBytes, ok, err := p.io.extractPluginConfig(spool.file)
	if err != nil {
		if errors.Is(err, errPluginDecompressedTooLarge) {
			return fmt.Sprintf("plugin create denied: decompressed plugin archive exceeds %d byte limit", maxPluginDecompressedBytes), nil
		}
		return "", fmt.Errorf("extract plugin config: %w", err)
	}
	if !ok {
		// Fail closed: every installable plugin carries config.json at the archive
		// root. If we can't find/inspect it, deny rather than forward an
		// uninspectable archive — consistent with the image-load path, which
		// denies when no manifest is found.
		return "plugin create denied: plugin config could not be inspected", nil
	}

	var cfg pluginCreateConfig
	if err := decodePolicySubsetJSON(configBytes, &cfg); err != nil {
		logRequestError(logger, r, slog.LevelDebug, "plugin config.json could not be decoded for Sockguard policy inspection", err)
		return "plugin create denied: plugin config could not be inspected", nil
	}
	return p.denyReasonForCreateConfig(cfg), nil
}

func (p pluginPolicy) denyReasonForCreateConfig(cfg pluginCreateConfig) string {
	if !p.allowHostNetwork && strings.EqualFold(strings.TrimSpace(cfg.Network.Type), "host") {
		return "plugin create denied: host network is not allowed"
	}
	if !p.allowHostIPC && cfg.IpcHost {
		return "plugin create denied: host IPC namespace is not allowed"
	}
	if !p.allowHostPID && cfg.PidHost {
		return "plugin create denied: host PID namespace is not allowed"
	}
	if denyReason := p.denyBindMounts(cfg.PropagatedMount, cfg.Mounts); denyReason != "" {
		return denyReason
	}
	if !p.allowAllCapabilities {
		if denyReason := p.denyCapabilities(cfg.Linux.Capabilities); denyReason != "" {
			return denyReason
		}
	}
	if !p.allowAllDevices {
		if cfg.Linux.AllowAllDevices {
			return "plugin create denied: allow-all-devices is not allowed"
		}
		if denyReason := p.denyDevices(cfg.Linux.Devices); denyReason != "" {
			return denyReason
		}
	}
	return ""
}

func (p pluginPolicy) denyReasonForPrivileges(subject string, privileges []pluginPrivilege) string {
	for _, privilege := range privileges {
		var reason string
		switch strings.ToLower(strings.TrimSpace(privilege.Name)) {
		case "network":
			reason = p.denyNetworkPrivilege(subject, privilege.Value)
		case "mount":
			reason = p.denyBindMountValues(subject, privilege.Value)
		case "device":
			reason = p.denyDevicePrivilege(subject, privilege.Value)
		case "capabilities":
			reason = p.denyCapabilityPrivilege(subject, privilege.Value)
		case "host ipc namespace":
			if !p.allowHostIPC {
				reason = fmt.Sprintf("%s denied: host IPC namespace is not allowed", subject)
			}
		case "host pid namespace":
			if !p.allowHostPID {
				reason = fmt.Sprintf("%s denied: host PID namespace is not allowed", subject)
			}
		case "allow-all-devices":
			if !p.allowAllDevices {
				reason = fmt.Sprintf("%s denied: allow-all-devices is not allowed", subject)
			}
		}
		if reason != "" {
			return reason
		}
	}
	return ""
}

func (p pluginPolicy) denyNetworkPrivilege(subject string, values []string) string {
	if p.allowHostNetwork {
		return ""
	}
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), "host") {
			return fmt.Sprintf("%s denied: host network is not allowed", subject)
		}
	}
	return ""
}

func (p pluginPolicy) denyDevicePrivilege(subject string, values []string) string {
	if p.allowAllDevices {
		return ""
	}
	for _, value := range values {
		path, ok := normalizeBindMount(value)
		if !ok || p.deviceAllowed(path) {
			continue
		}
		return fmt.Sprintf("%s denied: device path %q is not allowlisted", subject, path)
	}
	return ""
}

func (p pluginPolicy) denyCapabilityPrivilege(subject string, values []string) string {
	if p.allowAllCapabilities {
		return ""
	}
	for _, value := range values {
		capability := normalizePluginCapability(value)
		if capability == "" || p.capabilityAllowed(capability) {
			continue
		}
		return fmt.Sprintf("%s denied: capability %q is not allowlisted", subject, capability)
	}
	return ""
}

func (p pluginPolicy) denyBindMounts(propagatedMount string, mounts []pluginCreateMount) string {
	// PropagatedMount is a path inside the plugin. Docker chooses the
	// corresponding host source. Preserve its existing policy check.
	if source, ok := normalizeBindMount(propagatedMount); ok && !bindPathAllowed(source, p.allowedBindMounts) {
		return fmt.Sprintf("plugin create denied: bind mount source %q is not allowlisted", source)
	}
	for _, mount := range mounts {
		switch mount.Type {
		case "bind", "":
		case "tmpfs":
			if !slices.Contains(mount.Options, "bind") && !slices.Contains(mount.Options, "rbind") && (mount.Source == "" || mount.Source == "tmpfs") {
				continue
			}
		default:
			return fmt.Sprintf("plugin create denied: mount type %q cannot be inspected", mount.Type)
		}
		if !hostMountPathAllowed(mount.Source, p.allowedBindMounts) {
			return fmt.Sprintf("plugin create denied: bind mount source %q is not allowlisted", mount.Source)
		}
	}
	return ""
}

func (p pluginPolicy) denyBindMountValues(subject string, values []string) string {
	for _, value := range values {
		if value != "" && !hostMountPathAllowed(value, p.allowedBindMounts) {
			return fmt.Sprintf("%s denied: bind mount source %q is not allowlisted", subject, value)
		}
	}
	return ""
}

func (p pluginPolicy) denyDevices(devices []struct {
	Path string `json:"Path"`
}) string {
	for _, device := range devices {
		path, ok := normalizeBindMount(device.Path)
		if !ok || p.deviceAllowed(path) {
			continue
		}
		return fmt.Sprintf("plugin create denied: device path %q is not allowlisted", path)
	}
	return ""
}

func (p pluginPolicy) denyCapabilities(capabilities []string) string {
	for _, capability := range capabilities {
		normalized := normalizePluginCapability(capability)
		if normalized == "" || p.capabilityAllowed(normalized) {
			continue
		}
		return fmt.Sprintf("plugin create denied: capability %q is not allowlisted", normalized)
	}
	return ""
}

func (p pluginPolicy) deviceAllowed(devicePath string) bool {
	for _, allowed := range p.allowedDevices {
		if allowed == "/" || devicePath == allowed || strings.HasPrefix(devicePath, allowed+"/") {
			return true
		}
	}
	return false
}

func (p pluginPolicy) capabilityAllowed(capability string) bool {
	return slices.Contains(p.allowedCapabilities, capability)
}

func (p pluginPolicy) setEnvAllowed(setting string) bool {
	for _, prefix := range p.allowedSetEnvPrefixes {
		if strings.HasPrefix(setting, prefix) {
			return true
		}
	}
	return false
}

// extractPluginConfig reads config.json from the raw (optionally gzipped) tar
// the daemon untars from a plugin create body. dockerd ignores Content-Type
// there, so this does too. withFormBodyGuard refuses multipart/form-data
// before the filter runs, so no multipart framing reaches this point.
func (io_ ioDeps) extractPluginConfig(file *os.File) ([]byte, bool, error) {
	if err := io_.SeekToStart(file); err != nil {
		return nil, false, fmt.Errorf("rewind plugin reader: %w", err)
	}

	if config, ok, err := io_.extractPluginConfigFromGzipTar(file); ok || err != nil {
		return config, ok, err
	}
	if err := io_.SeekToStart(file); err != nil {
		return nil, false, fmt.Errorf("rewind plugin reader: %w", err)
	}
	return io_.extractPluginConfigFromTar(file)
}

func (io_ ioDeps) extractPluginConfigFromGzipTar(file *os.File) ([]byte, bool, error) {
	return io_.extractPluginConfigFromGzipReader(file)
}

func (io_ ioDeps) extractPluginConfigFromTar(file *os.File) ([]byte, bool, error) {
	return io_.extractPluginConfigFromTarReader(tar.NewReader(file))
}

func (io_ ioDeps) extractPluginConfigFromGzipReader(reader io.Reader) ([]byte, bool, error) {
	gzr, err := gzip.NewReader(reader)
	if err != nil {
		if errors.Is(err, gzip.ErrHeader) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("create gzip reader: %w", err)
	}

	// Bound the *decompressed* byte count to defuse gzip bombs. Both the tar walk
	// and the drain below read through this limit; the limitedReader fails loud
	// with errPluginDecompressedTooLarge rather than silently truncating.
	limited := &limitedReader{r: gzr, remaining: maxPluginDecompressedBytes, tooLarge: errPluginDecompressedTooLarge}

	config, ok, err := io_.extractPluginConfigFromTarReader(tar.NewReader(limited))
	if err == nil {
		if drainErr := io_.DrainReader(limited); drainErr != nil {
			err = fmt.Errorf("drain gzip stream: %w", drainErr)
		}
	}
	if closeErr := io_.CloseReadCloser(gzr); err == nil && closeErr != nil {
		err = fmt.Errorf("close gzip reader: %w", closeErr)
	}
	if errors.Is(err, errPluginDecompressedTooLarge) {
		// Surface the sentinel unwrapped so inspectPluginCreate maps it to a deny.
		return nil, false, errPluginDecompressedTooLarge
	}
	return config, ok, err
}

// extractPluginConfigFromTarReader returns the plugin's config.json, or
// ok=false when the archive has no single, canonical, regular one.
//
// dockerd untars a plugin create body through splitConfigRootFSFromTar, which
// takes the entry's name as path.Clean(name) with ONE leading "/" removed, and
// treats every header with that name as the config whatever its type, the last
// one winning. Sockguard has to approve the bytes Docker will persist, so it
// reads the name the same way and refuses any archive where the two could
// disagree: an entry named config.json by either reading must be the only one,
// and must be a regular file spelled so that Docker's reading agrees. That
// leaves out a "//config.json" or "/../config.json" that Docker folds onto the
// root config but a plain prefix trim does not, a second copy that overrides
// the first, and a non-regular (contiguous, sparse) entry that carries data.
func (io_ ioDeps) extractPluginConfigFromTarReader(tr *tar.Reader) ([]byte, bool, error) {
	var config []byte
	found := false

	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return config, found, nil
		}
		if err != nil {
			if strings.Contains(err.Error(), "invalid tar header") {
				return nil, false, nil
			}
			return nil, false, fmt.Errorf("read tar entry: %w", err)
		}

		dockerName := pluginDockerEntryName(header.Name)
		if dockerName != pluginConfigName && normalizePluginConfigPath(header.Name) != pluginConfigName {
			continue
		}
		if found || header.Typeflag != tar.TypeReg || dockerName != pluginConfigName {
			return nil, false, nil
		}

		body, err := io_.ReadAllLimited(tr, maxPluginConfigBytes+1)
		if err != nil {
			return nil, false, fmt.Errorf("read plugin config entry: %w", err)
		}
		if len(body) > maxPluginConfigBytes {
			return nil, false, fmt.Errorf("plugin config exceeds %d byte limit", maxPluginConfigBytes)
		}
		config = body
		found = true
	}
}

// pluginDockerEntryName is the name dockerd gives a plugin archive entry when
// it splits config.json from rootfs/: path.Clean, then one leading "/" off. No
// trimming, so a name with surrounding space stays what it is.
func pluginDockerEntryName(name string) string {
	cleaned := path.Clean(name)
	if path.IsAbs(cleaned) {
		cleaned = cleaned[1:]
	}
	return cleaned
}

// normalizePluginConfigPath is the wider reading of an entry name: trimmed of
// surrounding space first, then cleaned the way pluginDockerEntryName does. An
// entry it maps to config.json but dockerd does not is still a candidate, so
// the archive that holds it is refused rather than guessed at.
func normalizePluginConfigPath(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return ""
	}
	cleaned := pluginDockerEntryName(trimmed)
	if cleaned == "." || cleaned == "" {
		return ""
	}
	return cleaned
}

func normalizePluginSetEnvPrefixes(values []string) []string {
	normalized := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" || slices.Contains(normalized, trimmed) {
			continue
		}
		normalized = append(normalized, trimmed)
	}
	return normalized
}

func normalizePluginPaths(values []string) []string {
	allowed := make([]string, 0, len(values))
	for _, value := range values {
		normalized, ok := normalizeBindMount(value)
		if !ok || slices.Contains(allowed, normalized) {
			continue
		}
		allowed = append(allowed, normalized)
	}
	return allowed
}

func normalizePluginCapabilities(values []string) []string {
	allowed := make([]string, 0, len(values))
	for _, value := range values {
		normalized := normalizePluginCapability(value)
		if normalized == "" || slices.Contains(allowed, normalized) {
			continue
		}
		allowed = append(allowed, normalized)
	}
	return allowed
}

// normalizePluginCapability differs from normalizeCapability deliberately: it
// does NOT strip a "CAP_" prefix. Docker plugin privileges arrive in their
// own namespace (e.g. "network", "mount: /var/run/docker.sock", "device:
// /dev/nvidia0") rather than as Linux capability names; values that happen to
// look like capabilities — for instance an allowlist that lists "CAP_NET_ADMIN"
// — must match the plugin manifest verbatim instead of being collapsed to
// "NET_ADMIN". Use normalizeCapability when matching HostConfig.CapAdd/CapDrop.
func normalizePluginCapability(value string) string {
	return strings.ToUpper(strings.TrimSpace(value))
}

// pluginActionUnrouted is what pluginAction returns for a POST path that ends
// in a plugin action word but names no plugin.
const pluginActionUnrouted = "unrouted"

// pluginAction returns which plugin-inspector route a POST request is: "pull",
// "create", "upgrade" or "set", read from the route table's row, so a plugin
// name is whatever the row's greedy capture holds. A name that contains
// slashes or reads like an action word ("a/set", "set/upgrade") stays part of
// the name, as in the daemon's router. It returns pluginActionUnrouted for a
// path with an action tail and no name, which the table has no row for, and ""
// for every other path.
func pluginAction(normalizedPath string) string {
	if m, ok := route.Lookup(http.MethodPost, normalizedPath); ok {
		e := m.Entry()
		if e.Kind == route.KindPlugin && e.Hook == route.HookPlugin {
			return e.Tail()
		}
		return ""
	}
	// No row: the path is unrouted when it is the plugin collection plus a
	// bare action word, which the table gives a row once a name sits between.
	dir, tail := path.Split(normalizedPath)
	if c, ok := route.Lookup(http.MethodGet, strings.TrimSuffix(dir, "/")); ok && c.Entry().Kind == route.KindPlugin && c.Entry().Name == route.NameNone {
		if m, ok := route.Lookup(http.MethodPost, dir+"x/"+tail); ok {
			if e := m.Entry(); e.Kind == route.KindPlugin && e.Hook == route.HookPlugin && e.Name == route.NameGreedy {
				return pluginActionUnrouted
			}
		}
	}
	return ""
}
