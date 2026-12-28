package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func FuzzLoadYAML(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte("listen:\n  address: 127.0.0.1:2375\n"))
	f.Add([]byte("rules:\n  - match: { method: GET, path: /_ping }\n    action: allow\n"))
	f.Add([]byte("rules: definitely-not-a-list\n"))

	f.Fuzz(func(t *testing.T, yaml []byte) {
		restoreEnv := snapshotSockguardEnv(t)
		defer restoreEnv()

		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "fuzz.yaml")
		if err := os.WriteFile(cfgPath, yaml, 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		_, _ = Load(cfgPath)
	})
}

// clearProvenanceEnv unsets every SOCKGUARD_* environment variable derived
// from keys (dotted config paths, matching the SOCKGUARD_<PATH> convention
// SetEnvKeyReplacer applies), restoring each on test cleanup via t.Setenv.
// explicitLegacyListenFile/explicitNetworkEndpointConfigFile's file-only
// regressions read these via viper's AutomaticEnv regardless of what
// triggered the call, so an ambient SOCKGUARD_LISTEN_* or
// SOCKGUARD_REQUEST_BODY_NETWORK_ENDPOINT_CONFIG_* variable left set in the
// test process would make explicitKeysSet return true independent of the
// mutation under test, silently defeating the regression. t.Setenv only
// restores on cleanup, it does not itself unset — os.Unsetenv after it does
// the actual clearing for the duration of the test.
func clearProvenanceEnv(t *testing.T, keys []string) {
	t.Helper()
	replacer := strings.NewReplacer(".", "_")
	for _, key := range keys {
		name := "SOCKGUARD_" + strings.ToUpper(replacer.Replace(key))
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatalf("Unsetenv(%s): %v", name, err)
		}
	}
}

func snapshotSockguardEnv(t *testing.T) func() {
	t.Helper()

	type envVar struct {
		name    string
		value   string
		present bool
	}

	var saved []envVar
	for _, kv := range os.Environ() {
		name, value, ok := strings.Cut(kv, "=")
		if !ok || !strings.HasPrefix(name, "SOCKGUARD_") {
			continue
		}
		saved = append(saved, envVar{name: name, value: value, present: true})
	}

	return func() {
		for _, kv := range os.Environ() {
			name, _, ok := strings.Cut(kv, "=")
			if ok && strings.HasPrefix(name, "SOCKGUARD_") {
				_ = os.Unsetenv(name)
			}
		}
		for _, env := range saved {
			if env.present {
				_ = os.Setenv(env.name, env.value)
			}
		}
	}
}

func TestLoadDefaults(t *testing.T) {
	// Load with non-existent file — should return defaults
	cfg, err := Load("/nonexistent/path.yaml")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	defaults := Defaults()

	// The default listener must stay loopback-only so the built-in config is safe
	// without exposing the Docker API proxy on the network.
	if defaults.Listen.Address != "127.0.0.1:2375" {
		t.Errorf("Defaults().Listen.Address = %q, want %q", defaults.Listen.Address, "127.0.0.1:2375")
	}
	if defaults.Listen.Socket != "" {
		t.Errorf("Defaults().Listen.Socket = %q, want empty (opt-in only)", defaults.Listen.Socket)
	}
	if defaults.Listen.SocketMode != HardenedListenSocketMode {
		t.Errorf("Defaults().Listen.SocketMode = %q, want %q", defaults.Listen.SocketMode, HardenedListenSocketMode)
	}

	if cfg.Listen.Socket != defaults.Listen.Socket {
		t.Errorf("Listen.Socket = %q, want %q", cfg.Listen.Socket, defaults.Listen.Socket)
	}
	if cfg.Listen.Address != defaults.Listen.Address {
		t.Errorf("Listen.Address = %q, want %q", cfg.Listen.Address, defaults.Listen.Address)
	}
	if cfg.Upstream.Socket != defaults.Upstream.Socket {
		t.Errorf("Upstream.Socket = %q, want %q", cfg.Upstream.Socket, defaults.Upstream.Socket)
	}
	if cfg.Log.Level != defaults.Log.Level {
		t.Errorf("Log.Level = %q, want %q", cfg.Log.Level, defaults.Log.Level)
	}
	if cfg.Log.Format != defaults.Log.Format {
		t.Errorf("Log.Format = %q, want %q", cfg.Log.Format, defaults.Log.Format)
	}
	if cfg.Log.Output != defaults.Log.Output {
		t.Errorf("Log.Output = %q, want %q", cfg.Log.Output, defaults.Log.Output)
	}
	if cfg.Log.Audit.Enabled != defaults.Log.Audit.Enabled {
		t.Errorf("Log.Audit.Enabled = %v, want %v", cfg.Log.Audit.Enabled, defaults.Log.Audit.Enabled)
	}
	if cfg.Log.Audit.Format != defaults.Log.Audit.Format {
		t.Errorf("Log.Audit.Format = %q, want %q", cfg.Log.Audit.Format, defaults.Log.Audit.Format)
	}
	if cfg.Log.Audit.Output != defaults.Log.Audit.Output {
		t.Errorf("Log.Audit.Output = %q, want %q", cfg.Log.Audit.Output, defaults.Log.Audit.Output)
	}
	if cfg.Health.Watchdog.Enabled != defaults.Health.Watchdog.Enabled {
		t.Errorf("Health.Watchdog.Enabled = %v, want %v", cfg.Health.Watchdog.Enabled, defaults.Health.Watchdog.Enabled)
	}
	if cfg.Health.Watchdog.Interval != defaults.Health.Watchdog.Interval {
		t.Errorf("Health.Watchdog.Interval = %q, want %q", cfg.Health.Watchdog.Interval, defaults.Health.Watchdog.Interval)
	}
	if cfg.Metrics.Enabled != defaults.Metrics.Enabled {
		t.Errorf("Metrics.Enabled = %v, want %v", cfg.Metrics.Enabled, defaults.Metrics.Enabled)
	}
	if cfg.Metrics.Path != defaults.Metrics.Path {
		t.Errorf("Metrics.Path = %q, want %q", cfg.Metrics.Path, defaults.Metrics.Path)
	}
	if cfg.Response.DenyVerbosity != defaults.Response.DenyVerbosity {
		t.Errorf("Response.DenyVerbosity = %q, want %q", cfg.Response.DenyVerbosity, defaults.Response.DenyVerbosity)
	}
	if cfg.Response.RedactContainerEnv != defaults.Response.RedactContainerEnv {
		t.Errorf("Response.RedactContainerEnv = %v, want %v", cfg.Response.RedactContainerEnv, defaults.Response.RedactContainerEnv)
	}
	if cfg.Response.RedactMountPaths != defaults.Response.RedactMountPaths {
		t.Errorf("Response.RedactMountPaths = %v, want %v", cfg.Response.RedactMountPaths, defaults.Response.RedactMountPaths)
	}
	if cfg.Response.RedactNetworkTopology != defaults.Response.RedactNetworkTopology {
		t.Errorf("Response.RedactNetworkTopology = %v, want %v", cfg.Response.RedactNetworkTopology, defaults.Response.RedactNetworkTopology)
	}
	if cfg.Response.RedactSensitiveData != defaults.Response.RedactSensitiveData {
		t.Errorf("Response.RedactSensitiveData = %v, want %v", cfg.Response.RedactSensitiveData, defaults.Response.RedactSensitiveData)
	}
	if cfg.InsecureAllowReadExfiltration != defaults.InsecureAllowReadExfiltration {
		t.Errorf("InsecureAllowReadExfiltration = %v, want %v", cfg.InsecureAllowReadExfiltration, defaults.InsecureAllowReadExfiltration)
	}
	if len(cfg.Response.VisibleResourceLabels) != len(defaults.Response.VisibleResourceLabels) {
		t.Errorf("got %d Response.VisibleResourceLabels, want %d", len(cfg.Response.VisibleResourceLabels), len(defaults.Response.VisibleResourceLabels))
	}
	if cfg.RequestBody.ContainerCreate.AllowPrivileged != defaults.RequestBody.ContainerCreate.AllowPrivileged {
		t.Errorf(
			"RequestBody.ContainerCreate.AllowPrivileged = %v, want %v",
			cfg.RequestBody.ContainerCreate.AllowPrivileged,
			defaults.RequestBody.ContainerCreate.AllowPrivileged,
		)
	}
	if cfg.RequestBody.ContainerCreate.AllowHostNetwork != defaults.RequestBody.ContainerCreate.AllowHostNetwork {
		t.Errorf(
			"RequestBody.ContainerCreate.AllowHostNetwork = %v, want %v",
			cfg.RequestBody.ContainerCreate.AllowHostNetwork,
			defaults.RequestBody.ContainerCreate.AllowHostNetwork,
		)
	}
	if len(cfg.RequestBody.ContainerCreate.AllowedBindMounts) != len(defaults.RequestBody.ContainerCreate.AllowedBindMounts) {
		t.Errorf(
			"got %d RequestBody.ContainerCreate.AllowedBindMounts, want %d",
			len(cfg.RequestBody.ContainerCreate.AllowedBindMounts),
			len(defaults.RequestBody.ContainerCreate.AllowedBindMounts),
		)
	}
	if cfg.RequestBody.Exec.AllowPrivileged != defaults.RequestBody.Exec.AllowPrivileged {
		t.Errorf("RequestBody.Exec.AllowPrivileged = %v, want %v", cfg.RequestBody.Exec.AllowPrivileged, defaults.RequestBody.Exec.AllowPrivileged)
	}
	if cfg.RequestBody.Exec.AllowRootUser != defaults.RequestBody.Exec.AllowRootUser {
		t.Errorf("RequestBody.Exec.AllowRootUser = %v, want %v", cfg.RequestBody.Exec.AllowRootUser, defaults.RequestBody.Exec.AllowRootUser)
	}
	if len(cfg.RequestBody.Exec.AllowedCommands) != len(defaults.RequestBody.Exec.AllowedCommands) {
		t.Errorf("got %d RequestBody.Exec.AllowedCommands, want %d", len(cfg.RequestBody.Exec.AllowedCommands), len(defaults.RequestBody.Exec.AllowedCommands))
	}
	if len(cfg.RequestBody.Exec.AllowedEnvVars) != len(defaults.RequestBody.Exec.AllowedEnvVars) {
		t.Errorf("got %d RequestBody.Exec.AllowedEnvVars, want %d", len(cfg.RequestBody.Exec.AllowedEnvVars), len(defaults.RequestBody.Exec.AllowedEnvVars))
	}
	if len(cfg.RequestBody.Exec.AllowedEnvVars) != 0 {
		t.Errorf("RequestBody.Exec.AllowedEnvVars default must be empty (no restriction), got %v", cfg.RequestBody.Exec.AllowedEnvVars)
	}
	if len(cfg.RequestBody.Exec.DeniedEnvVars) != len(defaults.RequestBody.Exec.DeniedEnvVars) {
		t.Errorf("got %d RequestBody.Exec.DeniedEnvVars, want %d", len(cfg.RequestBody.Exec.DeniedEnvVars), len(defaults.RequestBody.Exec.DeniedEnvVars))
	}
	if len(cfg.RequestBody.Exec.DeniedEnvVars) != 0 {
		t.Errorf("RequestBody.Exec.DeniedEnvVars default must be empty (no restriction), got %v", cfg.RequestBody.Exec.DeniedEnvVars)
	}
	if cfg.RequestBody.ImagePull.AllowImports != defaults.RequestBody.ImagePull.AllowImports {
		t.Errorf("RequestBody.ImagePull.AllowImports = %v, want %v", cfg.RequestBody.ImagePull.AllowImports, defaults.RequestBody.ImagePull.AllowImports)
	}
	if cfg.RequestBody.ImagePull.AllowAllRegistries != defaults.RequestBody.ImagePull.AllowAllRegistries {
		t.Errorf("RequestBody.ImagePull.AllowAllRegistries = %v, want %v", cfg.RequestBody.ImagePull.AllowAllRegistries, defaults.RequestBody.ImagePull.AllowAllRegistries)
	}
	if cfg.RequestBody.ImagePull.AllowOfficial != defaults.RequestBody.ImagePull.AllowOfficial {
		t.Errorf("RequestBody.ImagePull.AllowOfficial = %v, want %v", cfg.RequestBody.ImagePull.AllowOfficial, defaults.RequestBody.ImagePull.AllowOfficial)
	}
	if len(cfg.RequestBody.ImagePull.AllowedRegistries) != len(defaults.RequestBody.ImagePull.AllowedRegistries) {
		t.Errorf("got %d RequestBody.ImagePull.AllowedRegistries, want %d", len(cfg.RequestBody.ImagePull.AllowedRegistries), len(defaults.RequestBody.ImagePull.AllowedRegistries))
	}
	if cfg.RequestBody.Build.AllowRemoteContext != defaults.RequestBody.Build.AllowRemoteContext {
		t.Errorf("RequestBody.Build.AllowRemoteContext = %v, want %v", cfg.RequestBody.Build.AllowRemoteContext, defaults.RequestBody.Build.AllowRemoteContext)
	}
	if cfg.RequestBody.Build.AllowHostNetwork != defaults.RequestBody.Build.AllowHostNetwork {
		t.Errorf("RequestBody.Build.AllowHostNetwork = %v, want %v", cfg.RequestBody.Build.AllowHostNetwork, defaults.RequestBody.Build.AllowHostNetwork)
	}
	if cfg.RequestBody.Build.AllowRunInstructions != defaults.RequestBody.Build.AllowRunInstructions {
		t.Errorf("RequestBody.Build.AllowRunInstructions = %v, want %v", cfg.RequestBody.Build.AllowRunInstructions, defaults.RequestBody.Build.AllowRunInstructions)
	}
	if cfg.RequestBody.Volume.AllowCustomDrivers != defaults.RequestBody.Volume.AllowCustomDrivers {
		t.Errorf("RequestBody.Volume.AllowCustomDrivers = %v, want %v", cfg.RequestBody.Volume.AllowCustomDrivers, defaults.RequestBody.Volume.AllowCustomDrivers)
	}
	if cfg.RequestBody.Volume.AllowDriverOpts != defaults.RequestBody.Volume.AllowDriverOpts {
		t.Errorf("RequestBody.Volume.AllowDriverOpts = %v, want %v", cfg.RequestBody.Volume.AllowDriverOpts, defaults.RequestBody.Volume.AllowDriverOpts)
	}
	if cfg.RequestBody.Secret.AllowCustomDrivers != defaults.RequestBody.Secret.AllowCustomDrivers {
		t.Errorf("RequestBody.Secret.AllowCustomDrivers = %v, want %v", cfg.RequestBody.Secret.AllowCustomDrivers, defaults.RequestBody.Secret.AllowCustomDrivers)
	}
	if cfg.RequestBody.Secret.AllowTemplateDrivers != defaults.RequestBody.Secret.AllowTemplateDrivers {
		t.Errorf("RequestBody.Secret.AllowTemplateDrivers = %v, want %v", cfg.RequestBody.Secret.AllowTemplateDrivers, defaults.RequestBody.Secret.AllowTemplateDrivers)
	}
	if cfg.RequestBody.Config.AllowCustomDrivers != defaults.RequestBody.Config.AllowCustomDrivers {
		t.Errorf("RequestBody.Config.AllowCustomDrivers = %v, want %v", cfg.RequestBody.Config.AllowCustomDrivers, defaults.RequestBody.Config.AllowCustomDrivers)
	}
	if cfg.RequestBody.Config.AllowTemplateDrivers != defaults.RequestBody.Config.AllowTemplateDrivers {
		t.Errorf("RequestBody.Config.AllowTemplateDrivers = %v, want %v", cfg.RequestBody.Config.AllowTemplateDrivers, defaults.RequestBody.Config.AllowTemplateDrivers)
	}
	if cfg.RequestBody.Service.AllowHostNetwork != defaults.RequestBody.Service.AllowHostNetwork {
		t.Errorf("RequestBody.Service.AllowHostNetwork = %v, want %v", cfg.RequestBody.Service.AllowHostNetwork, defaults.RequestBody.Service.AllowHostNetwork)
	}
	if cfg.RequestBody.Service.AllowAllRegistries != defaults.RequestBody.Service.AllowAllRegistries {
		t.Errorf("RequestBody.Service.AllowAllRegistries = %v, want %v", cfg.RequestBody.Service.AllowAllRegistries, defaults.RequestBody.Service.AllowAllRegistries)
	}
	if cfg.RequestBody.Service.AllowOfficial != defaults.RequestBody.Service.AllowOfficial {
		t.Errorf("RequestBody.Service.AllowOfficial = %v, want %v", cfg.RequestBody.Service.AllowOfficial, defaults.RequestBody.Service.AllowOfficial)
	}
	if len(cfg.RequestBody.Service.AllowedBindMounts) != len(defaults.RequestBody.Service.AllowedBindMounts) {
		t.Errorf("got %d RequestBody.Service.AllowedBindMounts, want %d", len(cfg.RequestBody.Service.AllowedBindMounts), len(defaults.RequestBody.Service.AllowedBindMounts))
	}
	if len(cfg.RequestBody.Service.AllowedRegistries) != len(defaults.RequestBody.Service.AllowedRegistries) {
		t.Errorf("got %d RequestBody.Service.AllowedRegistries, want %d", len(cfg.RequestBody.Service.AllowedRegistries), len(defaults.RequestBody.Service.AllowedRegistries))
	}
	if cfg.RequestBody.Swarm.AllowForceNewCluster != defaults.RequestBody.Swarm.AllowForceNewCluster {
		t.Errorf("RequestBody.Swarm.AllowForceNewCluster = %v, want %v", cfg.RequestBody.Swarm.AllowForceNewCluster, defaults.RequestBody.Swarm.AllowForceNewCluster)
	}
	if cfg.RequestBody.Swarm.AllowExternalCA != defaults.RequestBody.Swarm.AllowExternalCA {
		t.Errorf("RequestBody.Swarm.AllowExternalCA = %v, want %v", cfg.RequestBody.Swarm.AllowExternalCA, defaults.RequestBody.Swarm.AllowExternalCA)
	}
	if len(cfg.RequestBody.Swarm.AllowedJoinRemoteAddrs) != len(defaults.RequestBody.Swarm.AllowedJoinRemoteAddrs) {
		t.Errorf("got %d RequestBody.Swarm.AllowedJoinRemoteAddrs, want %d", len(cfg.RequestBody.Swarm.AllowedJoinRemoteAddrs), len(defaults.RequestBody.Swarm.AllowedJoinRemoteAddrs))
	}
	if cfg.RequestBody.Swarm.AllowTokenRotation != defaults.RequestBody.Swarm.AllowTokenRotation {
		t.Errorf("RequestBody.Swarm.AllowTokenRotation = %v, want %v", cfg.RequestBody.Swarm.AllowTokenRotation, defaults.RequestBody.Swarm.AllowTokenRotation)
	}
	if cfg.RequestBody.Swarm.AllowManagerUnlockKeyRotation != defaults.RequestBody.Swarm.AllowManagerUnlockKeyRotation {
		t.Errorf("RequestBody.Swarm.AllowManagerUnlockKeyRotation = %v, want %v", cfg.RequestBody.Swarm.AllowManagerUnlockKeyRotation, defaults.RequestBody.Swarm.AllowManagerUnlockKeyRotation)
	}
	if cfg.RequestBody.Swarm.AllowAutoLockManagers != defaults.RequestBody.Swarm.AllowAutoLockManagers {
		t.Errorf("RequestBody.Swarm.AllowAutoLockManagers = %v, want %v", cfg.RequestBody.Swarm.AllowAutoLockManagers, defaults.RequestBody.Swarm.AllowAutoLockManagers)
	}
	if cfg.RequestBody.Swarm.AllowDefaultAddrPool != defaults.RequestBody.Swarm.AllowDefaultAddrPool {
		t.Errorf("RequestBody.Swarm.AllowDefaultAddrPool = %v, want %v", cfg.RequestBody.Swarm.AllowDefaultAddrPool, defaults.RequestBody.Swarm.AllowDefaultAddrPool)
	}
	if cfg.RequestBody.Swarm.AllowSigningCAUpdate != defaults.RequestBody.Swarm.AllowSigningCAUpdate {
		t.Errorf("RequestBody.Swarm.AllowSigningCAUpdate = %v, want %v", cfg.RequestBody.Swarm.AllowSigningCAUpdate, defaults.RequestBody.Swarm.AllowSigningCAUpdate)
	}
	if cfg.RequestBody.Plugin.AllowHostNetwork != defaults.RequestBody.Plugin.AllowHostNetwork {
		t.Errorf("RequestBody.Plugin.AllowHostNetwork = %v, want %v", cfg.RequestBody.Plugin.AllowHostNetwork, defaults.RequestBody.Plugin.AllowHostNetwork)
	}
	if cfg.RequestBody.Plugin.AllowHostIPC != defaults.RequestBody.Plugin.AllowHostIPC {
		t.Errorf("RequestBody.Plugin.AllowHostIPC = %v, want %v", cfg.RequestBody.Plugin.AllowHostIPC, defaults.RequestBody.Plugin.AllowHostIPC)
	}
	if cfg.RequestBody.Plugin.AllowHostPID != defaults.RequestBody.Plugin.AllowHostPID {
		t.Errorf("RequestBody.Plugin.AllowHostPID = %v, want %v", cfg.RequestBody.Plugin.AllowHostPID, defaults.RequestBody.Plugin.AllowHostPID)
	}
	if cfg.RequestBody.Plugin.AllowAllDevices != defaults.RequestBody.Plugin.AllowAllDevices {
		t.Errorf("RequestBody.Plugin.AllowAllDevices = %v, want %v", cfg.RequestBody.Plugin.AllowAllDevices, defaults.RequestBody.Plugin.AllowAllDevices)
	}
	if cfg.RequestBody.Plugin.AllowAllCapabilities != defaults.RequestBody.Plugin.AllowAllCapabilities {
		t.Errorf("RequestBody.Plugin.AllowAllCapabilities = %v, want %v", cfg.RequestBody.Plugin.AllowAllCapabilities, defaults.RequestBody.Plugin.AllowAllCapabilities)
	}
	if cfg.RequestBody.Plugin.AllowAllRegistries != defaults.RequestBody.Plugin.AllowAllRegistries {
		t.Errorf("RequestBody.Plugin.AllowAllRegistries = %v, want %v", cfg.RequestBody.Plugin.AllowAllRegistries, defaults.RequestBody.Plugin.AllowAllRegistries)
	}
	if cfg.RequestBody.Plugin.AllowOfficial != defaults.RequestBody.Plugin.AllowOfficial {
		t.Errorf("RequestBody.Plugin.AllowOfficial = %v, want %v", cfg.RequestBody.Plugin.AllowOfficial, defaults.RequestBody.Plugin.AllowOfficial)
	}
	if len(cfg.RequestBody.Plugin.AllowedRegistries) != len(defaults.RequestBody.Plugin.AllowedRegistries) {
		t.Errorf("got %d RequestBody.Plugin.AllowedRegistries, want %d", len(cfg.RequestBody.Plugin.AllowedRegistries), len(defaults.RequestBody.Plugin.AllowedRegistries))
	}
	if len(cfg.RequestBody.Plugin.AllowedBindMounts) != len(defaults.RequestBody.Plugin.AllowedBindMounts) {
		t.Errorf("got %d RequestBody.Plugin.AllowedBindMounts, want %d", len(cfg.RequestBody.Plugin.AllowedBindMounts), len(defaults.RequestBody.Plugin.AllowedBindMounts))
	}
	if len(cfg.RequestBody.Plugin.AllowedDevices) != len(defaults.RequestBody.Plugin.AllowedDevices) {
		t.Errorf("got %d RequestBody.Plugin.AllowedDevices, want %d", len(cfg.RequestBody.Plugin.AllowedDevices), len(defaults.RequestBody.Plugin.AllowedDevices))
	}
	if len(cfg.RequestBody.Plugin.AllowedCapabilities) != len(defaults.RequestBody.Plugin.AllowedCapabilities) {
		t.Errorf("got %d RequestBody.Plugin.AllowedCapabilities, want %d", len(cfg.RequestBody.Plugin.AllowedCapabilities), len(defaults.RequestBody.Plugin.AllowedCapabilities))
	}
	if len(cfg.RequestBody.Plugin.AllowedSetEnvPrefixes) != len(defaults.RequestBody.Plugin.AllowedSetEnvPrefixes) {
		t.Errorf("got %d RequestBody.Plugin.AllowedSetEnvPrefixes, want %d", len(cfg.RequestBody.Plugin.AllowedSetEnvPrefixes), len(defaults.RequestBody.Plugin.AllowedSetEnvPrefixes))
	}
	if cfg.Ownership.Owner != defaults.Ownership.Owner {
		t.Errorf("Ownership.Owner = %q, want %q", cfg.Ownership.Owner, defaults.Ownership.Owner)
	}
	if cfg.Ownership.LabelKey != defaults.Ownership.LabelKey {
		t.Errorf("Ownership.LabelKey = %q, want %q", cfg.Ownership.LabelKey, defaults.Ownership.LabelKey)
	}
	if cfg.Ownership.AllowUnownedImages != defaults.Ownership.AllowUnownedImages {
		t.Errorf("Ownership.AllowUnownedImages = %v, want %v", cfg.Ownership.AllowUnownedImages, defaults.Ownership.AllowUnownedImages)
	}
	if got := len(cfg.Clients.AllowedCIDRs); got != 0 {
		t.Errorf("got %d Clients.AllowedCIDRs, want 0", got)
	}
	if cfg.Clients.ContainerLabels.LabelPrefix != defaults.Clients.ContainerLabels.LabelPrefix {
		t.Errorf(
			"Clients.ContainerLabels.LabelPrefix = %q, want %q",
			cfg.Clients.ContainerLabels.LabelPrefix,
			defaults.Clients.ContainerLabels.LabelPrefix,
		)
	}
	if len(cfg.Rules) != len(defaults.Rules) {
		t.Errorf("got %d rules, want %d", len(cfg.Rules), len(defaults.Rules))
	}
}

// TestLoadDefaultRequireRekorInclusion pins the secure-by-default Rekor
// inclusion requirement for both image-trust verification paths. These are
// wired via Viper SetDefault (not the Defaults() struct), so they only take
// effect through Load — a regression that drops the SetDefault call would
// silently make keyless verification accept signatures with no transparency
// log proof.
func TestLoadDefaultRequireRekorInclusion(t *testing.T) {
	cfg, err := Load("/nonexistent/path.yaml")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.RequestBody.ContainerCreate.ImageTrust.RequireRekorInclusion {
		t.Error("RequestBody.ContainerCreate.ImageTrust.RequireRekorInclusion = false, want true by default")
	}
	if !cfg.RequestBody.Service.ImageTrust.RequireRekorInclusion {
		t.Error("RequestBody.Service.ImageTrust.RequireRekorInclusion = false, want true by default")
	}
}

// TestLoadDefaultRequireRekorInclusionExplicitOptOut confirms an operator can
// still disable the Rekor requirement explicitly — the default must be an
// override-able default, not a hard floor.
func TestLoadDefaultRequireRekorInclusionExplicitOptOut(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "test.yaml")
	yaml := `
request_body:
  container_create:
    image_trust:
      require_rekor_inclusion: false
  service:
    image_trust:
      require_rekor_inclusion: false
`
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.RequestBody.ContainerCreate.ImageTrust.RequireRekorInclusion {
		t.Error("container_create require_rekor_inclusion = true, want false after explicit opt-out")
	}
	if cfg.RequestBody.Service.ImageTrust.RequireRekorInclusion {
		t.Error("service require_rekor_inclusion = true, want false after explicit opt-out")
	}
}

func TestLoadYAMLOverrides(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "test.yaml")

	yaml := `
upstream:
  socket: /custom/docker.sock
log:
  level: debug
health:
  watchdog:
    enabled: true
    interval: 250ms
metrics:
  enabled: true
  path: /custom-metrics
response:
  deny_verbosity: minimal
  redact_container_env: false
  redact_mount_paths: false
  redact_network_topology: false
  redact_sensitive_data: false
  visible_resource_labels:
    - com.sockguard.visible=true
request_body:
  container_create:
    allow_host_network: true
    allow_host_pid: true
    allow_host_ipc: true
    allowed_bind_mounts:
      - /srv/data
      - /var/lib/sockguard
    allow_all_devices: true
    allowed_devices:
      - /dev/kvm
    allow_device_requests: true
    allow_device_cgroup_rules: true
  exec:
    allow_root_user: true
    allowed_commands:
      - ["/usr/local/bin/pre-update", "--check"]
    allowed_env_vars:
      - PATH
      - HOME
    denied_env_vars:
      - LD_PRELOAD
      - LD_LIBRARY_PATH
  image_pull:
    allow_all_registries: true
    allowed_registries:
      - ghcr.io
      - quay.io
  build:
    allow_remote_context: true
    allow_host_network: true
    allow_run_instructions: true
  volume:
    allow_custom_drivers: true
    allow_driver_opts: true
  secret:
    allow_custom_drivers: true
    allow_template_drivers: true
  config:
    allow_custom_drivers: true
    allow_template_drivers: true
  service:
    allow_host_network: true
    allowed_bind_mounts:
      - /srv/services
    allow_all_registries: true
    allow_official: false
    allowed_registries:
      - ghcr.io
  swarm:
    allow_force_new_cluster: true
    allow_external_ca: true
    allowed_join_remote_addrs:
      - manager.internal:2377
    allowed_listen_addrs: ["0.0.0.0:2377"]
    allowed_advertise_addrs: ["eth0"]
    allowed_data_path_addrs: ["10.0.0.10"]
    allowed_data_path_ports: [5000]
    allow_token_rotation: true
    allow_manager_unlock_key_rotation: true
    allow_auto_lock_managers: true
    allow_default_addr_pool: true
    allow_signing_ca_update: true
  plugin:
    allow_host_network: true
    allow_host_ipc: true
    allow_host_pid: true
    allow_all_devices: true
    allowed_bind_mounts:
      - /var/lib/plugins
    allowed_devices:
      - /dev/fuse
    allow_all_capabilities: true
    allowed_capabilities:
      - CAP_SYS_ADMIN
    allow_all_registries: true
    allow_official: false
    allowed_registries:
      - plugins.example.com
    allowed_set_env_prefixes:
      - DEBUG=
ownership:
  owner: ci-job-123
  label_key: com.example.owner
  allow_unowned_images: false
clients:
  allowed_cidrs:
    - 10.10.0.0/16
    - 192.0.2.0/24
  container_labels:
    enabled: true
    label_prefix: socket-proxy.allow.
rules:
  - match: { method: GET, path: "/_ping" }
    action: allow
`
	if err := os.WriteFile(cfgPath, []byte(yaml), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.Upstream.Socket != "/custom/docker.sock" {
		t.Errorf("Upstream.Socket = %q, want /custom/docker.sock", cfg.Upstream.Socket)
	}
	if cfg.Log.Level != "debug" {
		t.Errorf("Log.Level = %q, want debug", cfg.Log.Level)
	}
	if !cfg.Health.Watchdog.Enabled {
		t.Errorf("Health.Watchdog.Enabled = %v, want true", cfg.Health.Watchdog.Enabled)
	}
	if cfg.Health.Watchdog.Interval != "250ms" {
		t.Errorf("Health.Watchdog.Interval = %q, want 250ms", cfg.Health.Watchdog.Interval)
	}
	if !cfg.Metrics.Enabled {
		t.Errorf("Metrics.Enabled = %v, want true", cfg.Metrics.Enabled)
	}
	if cfg.Metrics.Path != "/custom-metrics" {
		t.Errorf("Metrics.Path = %q, want /custom-metrics", cfg.Metrics.Path)
	}
	if cfg.Response.DenyVerbosity != "minimal" {
		t.Errorf("Response.DenyVerbosity = %q, want minimal", cfg.Response.DenyVerbosity)
	}
	if cfg.Response.RedactContainerEnv {
		t.Errorf("Response.RedactContainerEnv = %v, want false", cfg.Response.RedactContainerEnv)
	}
	if cfg.Response.RedactMountPaths {
		t.Errorf("Response.RedactMountPaths = %v, want false", cfg.Response.RedactMountPaths)
	}
	if cfg.Response.RedactNetworkTopology {
		t.Errorf("Response.RedactNetworkTopology = %v, want false", cfg.Response.RedactNetworkTopology)
	}
	if cfg.Response.RedactSensitiveData {
		t.Errorf("Response.RedactSensitiveData = %v, want false", cfg.Response.RedactSensitiveData)
	}
	if got := cfg.Response.VisibleResourceLabels; len(got) != 1 || got[0] != "com.sockguard.visible=true" {
		t.Errorf("Response.VisibleResourceLabels = %#v, want [com.sockguard.visible=true]", got)
	}
	if !cfg.RequestBody.ContainerCreate.AllowHostNetwork {
		t.Errorf("RequestBody.ContainerCreate.AllowHostNetwork = %v, want true", cfg.RequestBody.ContainerCreate.AllowHostNetwork)
	}
	if !cfg.RequestBody.ContainerCreate.AllowHostPID {
		t.Errorf("RequestBody.ContainerCreate.AllowHostPID = %v, want true", cfg.RequestBody.ContainerCreate.AllowHostPID)
	}
	if !cfg.RequestBody.ContainerCreate.AllowHostIPC {
		t.Errorf("RequestBody.ContainerCreate.AllowHostIPC = %v, want true", cfg.RequestBody.ContainerCreate.AllowHostIPC)
	}
	if got := cfg.RequestBody.ContainerCreate.AllowedBindMounts; len(got) != 2 || got[0] != "/srv/data" || got[1] != "/var/lib/sockguard" {
		t.Errorf("RequestBody.ContainerCreate.AllowedBindMounts = %#v, want [/srv/data /var/lib/sockguard]", got)
	}
	if !cfg.RequestBody.ContainerCreate.AllowAllDevices {
		t.Errorf("RequestBody.ContainerCreate.AllowAllDevices = %v, want true", cfg.RequestBody.ContainerCreate.AllowAllDevices)
	}
	if got := cfg.RequestBody.ContainerCreate.AllowedDevices; len(got) != 1 || got[0] != "/dev/kvm" {
		t.Errorf("RequestBody.ContainerCreate.AllowedDevices = %#v, want [/dev/kvm]", got)
	}
	if !cfg.RequestBody.ContainerCreate.AllowDeviceRequests {
		t.Errorf("RequestBody.ContainerCreate.AllowDeviceRequests = %v, want true", cfg.RequestBody.ContainerCreate.AllowDeviceRequests)
	}
	if !cfg.RequestBody.ContainerCreate.AllowDeviceCgroupRules {
		t.Errorf("RequestBody.ContainerCreate.AllowDeviceCgroupRules = %v, want true", cfg.RequestBody.ContainerCreate.AllowDeviceCgroupRules)
	}
	if !cfg.RequestBody.Exec.AllowRootUser {
		t.Errorf("RequestBody.Exec.AllowRootUser = %v, want true", cfg.RequestBody.Exec.AllowRootUser)
	}
	if got := cfg.RequestBody.Exec.AllowedCommands; len(got) != 1 || len(got[0]) != 2 || got[0][0] != "/usr/local/bin/pre-update" || got[0][1] != "--check" {
		t.Errorf("RequestBody.Exec.AllowedCommands = %#v, want [[/usr/local/bin/pre-update --check]]", got)
	}
	if got := cfg.RequestBody.Exec.AllowedEnvVars; len(got) != 2 || got[0] != "PATH" || got[1] != "HOME" {
		t.Errorf("RequestBody.Exec.AllowedEnvVars = %#v, want [PATH HOME]", got)
	}
	if got := cfg.RequestBody.Exec.DeniedEnvVars; len(got) != 2 || got[0] != "LD_PRELOAD" || got[1] != "LD_LIBRARY_PATH" {
		t.Errorf("RequestBody.Exec.DeniedEnvVars = %#v, want [LD_PRELOAD LD_LIBRARY_PATH]", got)
	}
	if !cfg.RequestBody.ImagePull.AllowAllRegistries {
		t.Errorf("RequestBody.ImagePull.AllowAllRegistries = %v, want true", cfg.RequestBody.ImagePull.AllowAllRegistries)
	}
	if got := cfg.RequestBody.ImagePull.AllowedRegistries; len(got) != 2 || got[0] != "ghcr.io" || got[1] != "quay.io" {
		t.Errorf("RequestBody.ImagePull.AllowedRegistries = %#v, want [ghcr.io quay.io]", got)
	}
	if !cfg.RequestBody.Build.AllowRemoteContext {
		t.Errorf("RequestBody.Build.AllowRemoteContext = %v, want true", cfg.RequestBody.Build.AllowRemoteContext)
	}
	if !cfg.RequestBody.Build.AllowHostNetwork {
		t.Errorf("RequestBody.Build.AllowHostNetwork = %v, want true", cfg.RequestBody.Build.AllowHostNetwork)
	}
	if !cfg.RequestBody.Build.AllowRunInstructions {
		t.Errorf("RequestBody.Build.AllowRunInstructions = %v, want true", cfg.RequestBody.Build.AllowRunInstructions)
	}
	if !cfg.RequestBody.Volume.AllowCustomDrivers {
		t.Errorf("RequestBody.Volume.AllowCustomDrivers = %v, want true", cfg.RequestBody.Volume.AllowCustomDrivers)
	}
	if !cfg.RequestBody.Volume.AllowDriverOpts {
		t.Errorf("RequestBody.Volume.AllowDriverOpts = %v, want true", cfg.RequestBody.Volume.AllowDriverOpts)
	}
	if !cfg.RequestBody.Secret.AllowCustomDrivers {
		t.Errorf("RequestBody.Secret.AllowCustomDrivers = %v, want true", cfg.RequestBody.Secret.AllowCustomDrivers)
	}
	if !cfg.RequestBody.Secret.AllowTemplateDrivers {
		t.Errorf("RequestBody.Secret.AllowTemplateDrivers = %v, want true", cfg.RequestBody.Secret.AllowTemplateDrivers)
	}
	if !cfg.RequestBody.Config.AllowCustomDrivers {
		t.Errorf("RequestBody.Config.AllowCustomDrivers = %v, want true", cfg.RequestBody.Config.AllowCustomDrivers)
	}
	if !cfg.RequestBody.Config.AllowTemplateDrivers {
		t.Errorf("RequestBody.Config.AllowTemplateDrivers = %v, want true", cfg.RequestBody.Config.AllowTemplateDrivers)
	}
	if !cfg.RequestBody.Service.AllowHostNetwork {
		t.Errorf("RequestBody.Service.AllowHostNetwork = %v, want true", cfg.RequestBody.Service.AllowHostNetwork)
	}
	if got := cfg.RequestBody.Service.AllowedBindMounts; len(got) != 1 || got[0] != "/srv/services" {
		t.Errorf("RequestBody.Service.AllowedBindMounts = %#v, want [/srv/services]", got)
	}
	if !cfg.RequestBody.Service.AllowAllRegistries {
		t.Errorf("RequestBody.Service.AllowAllRegistries = %v, want true", cfg.RequestBody.Service.AllowAllRegistries)
	}
	if cfg.RequestBody.Service.AllowOfficial {
		t.Errorf("RequestBody.Service.AllowOfficial = %v, want false", cfg.RequestBody.Service.AllowOfficial)
	}
	if got := cfg.RequestBody.Service.AllowedRegistries; len(got) != 1 || got[0] != "ghcr.io" {
		t.Errorf("RequestBody.Service.AllowedRegistries = %#v, want [ghcr.io]", got)
	}
	if !cfg.RequestBody.Swarm.AllowForceNewCluster {
		t.Errorf("RequestBody.Swarm.AllowForceNewCluster = %v, want true", cfg.RequestBody.Swarm.AllowForceNewCluster)
	}
	if !cfg.RequestBody.Swarm.AllowExternalCA {
		t.Errorf("RequestBody.Swarm.AllowExternalCA = %v, want true", cfg.RequestBody.Swarm.AllowExternalCA)
	}
	if got := cfg.RequestBody.Swarm.AllowedJoinRemoteAddrs; len(got) != 1 || got[0] != "manager.internal:2377" {
		t.Errorf("RequestBody.Swarm.AllowedJoinRemoteAddrs = %#v, want [manager.internal:2377]", got)
	}
	wantSwarmAddrs := []any{[]string{"0.0.0.0:2377"}, []string{"eth0"}, []string{"10.0.0.10"}, []int{5000}}
	gotSwarm := cfg.RequestBody.Swarm
	if got := []any{gotSwarm.AllowedListenAddrs, gotSwarm.AllowedAdvertiseAddrs, gotSwarm.AllowedDataPathAddrs, gotSwarm.AllowedDataPathPorts}; !reflect.DeepEqual(got, wantSwarmAddrs) {
		t.Errorf("RequestBody.Swarm address allowlists = %#v, want %#v", got, wantSwarmAddrs)
	}
	if !cfg.RequestBody.Swarm.AllowTokenRotation {
		t.Errorf("RequestBody.Swarm.AllowTokenRotation = %v, want true", cfg.RequestBody.Swarm.AllowTokenRotation)
	}
	if !cfg.RequestBody.Swarm.AllowManagerUnlockKeyRotation {
		t.Errorf("RequestBody.Swarm.AllowManagerUnlockKeyRotation = %v, want true", cfg.RequestBody.Swarm.AllowManagerUnlockKeyRotation)
	}
	if !cfg.RequestBody.Swarm.AllowAutoLockManagers {
		t.Errorf("RequestBody.Swarm.AllowAutoLockManagers = %v, want true", cfg.RequestBody.Swarm.AllowAutoLockManagers)
	}
	if !cfg.RequestBody.Swarm.AllowDefaultAddrPool {
		t.Errorf("RequestBody.Swarm.AllowDefaultAddrPool = %v, want true", cfg.RequestBody.Swarm.AllowDefaultAddrPool)
	}
	if !cfg.RequestBody.Swarm.AllowSigningCAUpdate {
		t.Errorf("RequestBody.Swarm.AllowSigningCAUpdate = %v, want true", cfg.RequestBody.Swarm.AllowSigningCAUpdate)
	}
	if !cfg.RequestBody.Plugin.AllowHostNetwork {
		t.Errorf("RequestBody.Plugin.AllowHostNetwork = %v, want true", cfg.RequestBody.Plugin.AllowHostNetwork)
	}
	if !cfg.RequestBody.Plugin.AllowHostIPC {
		t.Errorf("RequestBody.Plugin.AllowHostIPC = %v, want true", cfg.RequestBody.Plugin.AllowHostIPC)
	}
	if !cfg.RequestBody.Plugin.AllowHostPID {
		t.Errorf("RequestBody.Plugin.AllowHostPID = %v, want true", cfg.RequestBody.Plugin.AllowHostPID)
	}
	if !cfg.RequestBody.Plugin.AllowAllDevices {
		t.Errorf("RequestBody.Plugin.AllowAllDevices = %v, want true", cfg.RequestBody.Plugin.AllowAllDevices)
	}
	if got := cfg.RequestBody.Plugin.AllowedBindMounts; len(got) != 1 || got[0] != "/var/lib/plugins" {
		t.Errorf("RequestBody.Plugin.AllowedBindMounts = %#v, want [/var/lib/plugins]", got)
	}
	if got := cfg.RequestBody.Plugin.AllowedDevices; len(got) != 1 || got[0] != "/dev/fuse" {
		t.Errorf("RequestBody.Plugin.AllowedDevices = %#v, want [/dev/fuse]", got)
	}
	if !cfg.RequestBody.Plugin.AllowAllCapabilities {
		t.Errorf("RequestBody.Plugin.AllowAllCapabilities = %v, want true", cfg.RequestBody.Plugin.AllowAllCapabilities)
	}
	if got := cfg.RequestBody.Plugin.AllowedCapabilities; len(got) != 1 || got[0] != "CAP_SYS_ADMIN" {
		t.Errorf("RequestBody.Plugin.AllowedCapabilities = %#v, want [CAP_SYS_ADMIN]", got)
	}
	if !cfg.RequestBody.Plugin.AllowAllRegistries {
		t.Errorf("RequestBody.Plugin.AllowAllRegistries = %v, want true", cfg.RequestBody.Plugin.AllowAllRegistries)
	}
	if cfg.RequestBody.Plugin.AllowOfficial {
		t.Errorf("RequestBody.Plugin.AllowOfficial = %v, want false", cfg.RequestBody.Plugin.AllowOfficial)
	}
	if got := cfg.RequestBody.Plugin.AllowedRegistries; len(got) != 1 || got[0] != "plugins.example.com" {
		t.Errorf("RequestBody.Plugin.AllowedRegistries = %#v, want [plugins.example.com]", got)
	}
	if got := cfg.RequestBody.Plugin.AllowedSetEnvPrefixes; len(got) != 1 || got[0] != "DEBUG=" {
		t.Errorf("RequestBody.Plugin.AllowedSetEnvPrefixes = %#v, want [DEBUG=]", got)
	}
	if cfg.Ownership.Owner != "ci-job-123" {
		t.Errorf("Ownership.Owner = %q, want ci-job-123", cfg.Ownership.Owner)
	}
	if cfg.Ownership.LabelKey != "com.example.owner" {
		t.Errorf("Ownership.LabelKey = %q, want com.example.owner", cfg.Ownership.LabelKey)
	}
	if cfg.Ownership.AllowUnownedImages {
		t.Errorf("Ownership.AllowUnownedImages = %v, want false", cfg.Ownership.AllowUnownedImages)
	}
	if got := cfg.Clients.AllowedCIDRs; len(got) != 2 || got[0] != "10.10.0.0/16" || got[1] != "192.0.2.0/24" {
		t.Errorf("Clients.AllowedCIDRs = %#v, want [10.10.0.0/16 192.0.2.0/24]", got)
	}
	if !cfg.Clients.ContainerLabels.Enabled {
		t.Errorf("Clients.ContainerLabels.Enabled = %v, want true", cfg.Clients.ContainerLabels.Enabled)
	}
	if cfg.Clients.ContainerLabels.LabelPrefix != "socket-proxy.allow." {
		t.Errorf("Clients.ContainerLabels.LabelPrefix = %q, want socket-proxy.allow.", cfg.Clients.ContainerLabels.LabelPrefix)
	}
	// YAML provided rules should override defaults
	if len(cfg.Rules) != 1 {
		t.Errorf("got %d rules, want 1", len(cfg.Rules))
	}
}

func TestLoadYAMLOverridesClientProfiles(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "profiles.yaml")

	yaml := `
listen:
  socket: /var/run/sockguard.sock
  address: 127.0.0.1:2376
  tls:
    cert_file: /certs/server.pem
    key_file: /certs/server-key.pem
    client_ca_file: /certs/ca.pem
    common_names:
      - portainer-admin
    dns_names:
      - portainer.internal
    ip_addresses:
      - 192.0.2.44
    uri_sans:
      - spiffe://sockguard.test/workload/portainer
    public_key_sha256_pins:
      - 7f83b1657ff1fc53b92dc18148a1d65dfa135014fbf4f5e7d68b5b2f5d7f2e2c
clients:
  default_profile: readonly
  source_ip_profiles:
    - profile: watchtower
      cidrs:
        - 172.18.0.0/16
  client_certificate_profiles:
    - profile: portainer
      common_names:
        - portainer-admin
      dns_names:
        - portainer.internal
      ip_addresses:
        - 192.0.2.44
      uri_sans:
        - urn:example:sockguard:test
      spiffe_ids:
        - spiffe://sockguard.test/workload/portainer
      public_key_sha256_pins:
        - 7f83b1657ff1fc53b92dc18148a1d65dfa135014fbf4f5e7d68b5b2f5d7f2e2c
  unix_peer_profiles:
    - profile: readonly
      uids:
        - 501
      gids:
        - 20
      pids:
        - 4242
  profiles:
    - name: readonly
      response:
        visible_resource_labels:
          - com.sockguard.visible=true
      rules:
        - match: { method: GET, path: "/_ping" }
          action: allow
        - match: { method: "*", path: "/**" }
          action: deny
    - name: watchtower
      request_body:
        exec:
          allowed_commands:
            - ["/usr/local/bin/pre-update"]
          allowed_env_vars:
            - PATH
          denied_env_vars:
            - LD_PRELOAD
      rules:
        - match: { method: POST, path: "/containers/*/exec" }
          action: allow
        - match: { method: POST, path: "/exec/*/start" }
          action: allow
        - match: { method: "*", path: "/**" }
          action: deny
`
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.Clients.DefaultProfile != "readonly" {
		t.Fatalf("Clients.DefaultProfile = %q, want readonly", cfg.Clients.DefaultProfile)
	}
	if got := cfg.Listen.TLS.CommonNames; len(got) != 1 || got[0] != "portainer-admin" {
		t.Fatalf("Listen.TLS.CommonNames = %#v, want [portainer-admin]", got)
	}
	if got := cfg.Listen.TLS.DNSNames; len(got) != 1 || got[0] != "portainer.internal" {
		t.Fatalf("Listen.TLS.DNSNames = %#v, want [portainer.internal]", got)
	}
	if got := cfg.Listen.TLS.IPAddresses; len(got) != 1 || got[0] != "192.0.2.44" {
		t.Fatalf("Listen.TLS.IPAddresses = %#v, want [192.0.2.44]", got)
	}
	if got := cfg.Listen.TLS.URISANs; len(got) != 1 || got[0] != "spiffe://sockguard.test/workload/portainer" {
		t.Fatalf("Listen.TLS.URISANs = %#v, want [spiffe://sockguard.test/workload/portainer]", got)
	}
	if got := cfg.Listen.TLS.PublicKeySHA256Pins; len(got) != 1 || got[0] != "7f83b1657ff1fc53b92dc18148a1d65dfa135014fbf4f5e7d68b5b2f5d7f2e2c" {
		t.Fatalf("Listen.TLS.PublicKeySHA256Pins = %#v, want configured pin", got)
	}
	if got := cfg.Clients.SourceIPProfiles; len(got) != 1 || got[0].Profile != "watchtower" || len(got[0].CIDRs) != 1 || got[0].CIDRs[0] != "172.18.0.0/16" {
		t.Fatalf("Clients.SourceIPProfiles = %#v, want watchtower assignment", got)
	}
	if got := cfg.Clients.ClientCertificateProfiles; len(got) != 1 || got[0].Profile != "portainer" || len(got[0].CommonNames) != 1 || got[0].CommonNames[0] != "portainer-admin" {
		t.Fatalf("Clients.ClientCertificateProfiles = %#v, want portainer certificate assignment", got)
	}
	if got := cfg.Clients.ClientCertificateProfiles[0].DNSNames; len(got) != 1 || got[0] != "portainer.internal" {
		t.Fatalf("Clients.ClientCertificateProfiles[0].DNSNames = %#v, want [portainer.internal]", got)
	}
	if got := cfg.Clients.ClientCertificateProfiles[0].IPAddresses; len(got) != 1 || got[0] != "192.0.2.44" {
		t.Fatalf("Clients.ClientCertificateProfiles[0].IPAddresses = %#v, want [192.0.2.44]", got)
	}
	if got := cfg.Clients.ClientCertificateProfiles[0].URISANs; len(got) != 1 || got[0] != "urn:example:sockguard:test" {
		t.Fatalf("Clients.ClientCertificateProfiles[0].URISANs = %#v, want [urn:example:sockguard:test]", got)
	}
	if got := cfg.Clients.ClientCertificateProfiles[0].SPIFFEIDs; len(got) != 1 || got[0] != "spiffe://sockguard.test/workload/portainer" {
		t.Fatalf("Clients.ClientCertificateProfiles[0].SPIFFEIDs = %#v, want [spiffe://sockguard.test/workload/portainer]", got)
	}
	if got := cfg.Clients.ClientCertificateProfiles[0].PublicKeySHA256Pins; len(got) != 1 || got[0] != "7f83b1657ff1fc53b92dc18148a1d65dfa135014fbf4f5e7d68b5b2f5d7f2e2c" {
		t.Fatalf("Clients.ClientCertificateProfiles[0].PublicKeySHA256Pins = %#v, want configured pin", got)
	}
	if got := cfg.Clients.UnixPeerProfiles; len(got) != 1 || got[0].Profile != "readonly" {
		t.Fatalf("Clients.UnixPeerProfiles = %#v, want readonly unix peer assignment", got)
	}
	if got := cfg.Clients.UnixPeerProfiles[0].UIDs; len(got) != 1 || got[0] != 501 {
		t.Fatalf("Clients.UnixPeerProfiles[0].UIDs = %#v, want [501]", got)
	}
	if got := cfg.Clients.UnixPeerProfiles[0].GIDs; len(got) != 1 || got[0] != 20 {
		t.Fatalf("Clients.UnixPeerProfiles[0].GIDs = %#v, want [20]", got)
	}
	if got := cfg.Clients.UnixPeerProfiles[0].PIDs; len(got) != 1 || got[0] != 4242 {
		t.Fatalf("Clients.UnixPeerProfiles[0].PIDs = %#v, want [4242]", got)
	}
	if got := cfg.Clients.Profiles; len(got) != 2 || got[0].Name != "readonly" || got[1].Name != "watchtower" {
		t.Fatalf("Clients.Profiles = %#v, want readonly/watchtower profiles", got)
	}
	if got := cfg.Clients.Profiles[0].Response.VisibleResourceLabels; len(got) != 1 || got[0] != "com.sockguard.visible=true" {
		t.Fatalf("Clients.Profiles[0].Response.VisibleResourceLabels = %#v, want [com.sockguard.visible=true]", got)
	}
	if got := cfg.Clients.Profiles[1].RequestBody.Exec.AllowedCommands; len(got) != 1 || len(got[0]) != 1 || got[0][0] != "/usr/local/bin/pre-update" {
		t.Fatalf("Clients.Profiles[1].RequestBody.Exec.AllowedCommands = %#v, want [[/usr/local/bin/pre-update]]", got)
	}
	if got := cfg.Clients.Profiles[1].RequestBody.Exec.AllowedEnvVars; len(got) != 1 || got[0] != "PATH" {
		t.Fatalf("Clients.Profiles[1].RequestBody.Exec.AllowedEnvVars = %#v, want [PATH]", got)
	}
	if got := cfg.Clients.Profiles[1].RequestBody.Exec.DeniedEnvVars; len(got) != 1 || got[0] != "LD_PRELOAD" {
		t.Fatalf("Clients.Profiles[1].RequestBody.Exec.DeniedEnvVars = %#v, want [LD_PRELOAD]", got)
	}
	if cfg.Clients.Profiles[0].RequestBody.Exec.AllowedEnvVars != nil {
		t.Fatalf("Clients.Profiles[0].RequestBody.Exec.AllowedEnvVars = %#v, want nil (profile without exec override must not inherit sibling profile's list)", cfg.Clients.Profiles[0].RequestBody.Exec.AllowedEnvVars)
	}
}

func TestLoadExplicitDefaultRulesStillTriggerCompat(t *testing.T) {
	// The published sockguard image ships `/etc/sockguard/sockguard.yaml`
	// with a rules block that is byte-identical to Defaults().Rules so
	// `validate` can print the posture even for fresh installs. That
	// baked YAML used to silently suppress the Tecnativa compat shim,
	// which meant the README Quick Start (`CONTAINERS=1 IMAGES=1
	// EVENTS=1`) did not actually wire up any allow rules on the
	// published image. Compat must fire whenever the effective ruleset
	// still matches the defaults, regardless of whether those rules
	// came from the fallback path or from a YAML file that happens to
	// match them.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "default-rules.yaml")

	yaml := `
rules:
  - match: { method: GET, path: "/_ping" }
    action: allow
  - match: { method: HEAD, path: "/_ping" }
    action: allow
  - match: { method: GET, path: "/version" }
    action: allow
  - match: { method: GET, path: "/events" }
    action: allow
  - match: { method: "*", path: "/**" }
    action: deny
    reason: no matching allow rule
`
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	t.Setenv("CONTAINERS", "1")

	if !ApplyCompat(cfg, discardLogger) {
		t.Fatal("expected default-equivalent YAML + CONTAINERS=1 to activate compat mode")
	}

	foundContainers := false
	for _, rule := range cfg.Rules {
		if rule.Match.Method == "GET,HEAD" && rule.Match.Path == "/containers/**" && rule.Action == "allow" {
			foundContainers = true
			break
		}
	}
	if !foundContainers {
		t.Fatalf("compat mode did not wire up CONTAINERS=1 allow rule; got rules: %+v", cfg.Rules)
	}
}

func TestLoadEnvOverrides(t *testing.T) {
	t.Setenv("SOCKGUARD_LISTEN_ADDRESS", "0.0.0.0:1234")
	t.Setenv("SOCKGUARD_LISTEN_SOCKET", "/env/sockguard.sock")
	t.Setenv("SOCKGUARD_UPSTREAM_SOCKET", "/env/docker.sock")
	t.Setenv("SOCKGUARD_LOG_LEVEL", "warn")
	t.Setenv("SOCKGUARD_LOG_OUTPUT", "stdout")
	t.Setenv("SOCKGUARD_HEALTH_WATCHDOG_ENABLED", "true")
	t.Setenv("SOCKGUARD_HEALTH_WATCHDOG_INTERVAL", "750ms")
	t.Setenv("SOCKGUARD_METRICS_ENABLED", "true")
	t.Setenv("SOCKGUARD_METRICS_PATH", "/env-metrics")
	t.Setenv("SOCKGUARD_RESPONSE_DENY_VERBOSITY", "minimal")
	t.Setenv("SOCKGUARD_RESPONSE_REDACT_SENSITIVE_DATA", "false")
	t.Setenv("SOCKGUARD_LISTEN_INSECURE_ALLOW_PLAIN_TCP", "true")
	t.Setenv("SOCKGUARD_LISTEN_INSECURE_ALLOW_UNAUTHENTICATED_CLIENTS", "true")
	t.Setenv("SOCKGUARD_LISTEN_TLS_CERT_FILE", "/env/server-cert.pem")
	t.Setenv("SOCKGUARD_LISTEN_TLS_KEY_FILE", "/env/server-key.pem")
	t.Setenv("SOCKGUARD_LISTEN_TLS_CLIENT_CA_FILE", "/env/ca.pem")
	t.Setenv("SOCKGUARD_INSECURE_ALLOW_BODY_BLIND_WRITES", "true")
	t.Setenv("SOCKGUARD_INSECURE_ALLOW_READ_EXFILTRATION", "true")
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_CREATE_ALLOW_PRIVILEGED", "true")
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_CREATE_ALLOW_HOST_NETWORK", "true")
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_CREATE_ALLOW_HOST_PID", "true")
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_CREATE_ALLOW_HOST_IPC", "true")
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_CREATE_ALLOW_ALL_DEVICES", "true")
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_CREATE_ALLOW_DEVICE_REQUESTS", "true")
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_CREATE_ALLOW_DEVICE_CGROUP_RULES", "true")
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_UPDATE_ALLOW_RESTART_POLICY", "true")
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_REMOVE_ALLOW_FORCE", "true")
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_REMOVE_ALLOW_REMOVE_VOLUMES", "true")
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_REMOVE_ALLOW_REMOVE_LINKS", "true")
	t.Setenv("SOCKGUARD_REQUEST_BODY_NETWORK_ALLOW_ENDPOINT_CONFIG", "true")
	t.Setenv("SOCKGUARD_REQUEST_BODY_SWARM_ALLOW_UNLOCK", "true")
	t.Setenv("SOCKGUARD_REQUEST_BODY_SWARM_ALLOWED_LISTEN_ADDRS", "0.0.0.0:2377,eth0")
	t.Setenv("SOCKGUARD_REQUEST_BODY_SWARM_ALLOWED_DATA_PATH_PORTS", "5000, 5001")
	t.Setenv("SOCKGUARD_OWNERSHIP_OWNER", "ci-job-456")
	t.Setenv("SOCKGUARD_OWNERSHIP_LABEL_KEY", "com.example.owner")
	t.Setenv("SOCKGUARD_OWNERSHIP_ALLOW_UNOWNED_IMAGES", "false")

	cfg, err := Load("/nonexistent/path.yaml")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.Upstream.Socket != "/env/docker.sock" {
		t.Errorf("Upstream.Socket = %q, want /env/docker.sock", cfg.Upstream.Socket)
	}
	if cfg.Listen.Address != "0.0.0.0:1234" {
		t.Errorf("Listen.Address = %q, want 0.0.0.0:1234", cfg.Listen.Address)
	}
	if cfg.Listen.Socket != "/env/sockguard.sock" {
		t.Errorf("Listen.Socket = %q, want /env/sockguard.sock", cfg.Listen.Socket)
	}
	if cfg.Log.Level != "warn" {
		t.Errorf("Log.Level = %q, want warn", cfg.Log.Level)
	}
	if cfg.Log.Output != "stdout" {
		t.Errorf("Log.Output = %q, want stdout", cfg.Log.Output)
	}
	if !cfg.Health.Watchdog.Enabled {
		t.Errorf("Health.Watchdog.Enabled = %v, want true", cfg.Health.Watchdog.Enabled)
	}
	if cfg.Health.Watchdog.Interval != "750ms" {
		t.Errorf("Health.Watchdog.Interval = %q, want 750ms", cfg.Health.Watchdog.Interval)
	}
	if !cfg.Metrics.Enabled {
		t.Errorf("Metrics.Enabled = %v, want true", cfg.Metrics.Enabled)
	}
	if cfg.Metrics.Path != "/env-metrics" {
		t.Errorf("Metrics.Path = %q, want /env-metrics", cfg.Metrics.Path)
	}
	if cfg.Response.DenyVerbosity != "minimal" {
		t.Errorf("Response.DenyVerbosity = %q, want minimal", cfg.Response.DenyVerbosity)
	}
	if cfg.Response.RedactSensitiveData {
		t.Errorf("Response.RedactSensitiveData = %v, want false", cfg.Response.RedactSensitiveData)
	}
	if !cfg.Listen.InsecureAllowPlainTCP {
		t.Errorf("Listen.InsecureAllowPlainTCP = %v, want true", cfg.Listen.InsecureAllowPlainTCP)
	}
	if !cfg.Listen.InsecureAllowUnauthenticatedClients {
		t.Errorf("Listen.InsecureAllowUnauthenticatedClients = %v, want true", cfg.Listen.InsecureAllowUnauthenticatedClients)
	}
	if cfg.Listen.TLS.CertFile != "/env/server-cert.pem" {
		t.Errorf("Listen.TLS.CertFile = %q, want /env/server-cert.pem", cfg.Listen.TLS.CertFile)
	}
	if cfg.Listen.TLS.KeyFile != "/env/server-key.pem" {
		t.Errorf("Listen.TLS.KeyFile = %q, want /env/server-key.pem", cfg.Listen.TLS.KeyFile)
	}
	if cfg.Listen.TLS.ClientCAFile != "/env/ca.pem" {
		t.Errorf("Listen.TLS.ClientCAFile = %q, want /env/ca.pem", cfg.Listen.TLS.ClientCAFile)
	}
	if !cfg.InsecureAllowBodyBlindWrites {
		t.Errorf("InsecureAllowBodyBlindWrites = %v, want true", cfg.InsecureAllowBodyBlindWrites)
	}
	if !cfg.InsecureAllowReadExfiltration {
		t.Errorf("InsecureAllowReadExfiltration = %v, want true", cfg.InsecureAllowReadExfiltration)
	}
	if !cfg.RequestBody.ContainerCreate.AllowPrivileged {
		t.Errorf("RequestBody.ContainerCreate.AllowPrivileged = %v, want true", cfg.RequestBody.ContainerCreate.AllowPrivileged)
	}
	if !cfg.RequestBody.ContainerCreate.AllowHostNetwork {
		t.Errorf("RequestBody.ContainerCreate.AllowHostNetwork = %v, want true", cfg.RequestBody.ContainerCreate.AllowHostNetwork)
	}
	if !cfg.RequestBody.ContainerCreate.AllowHostPID {
		t.Errorf("RequestBody.ContainerCreate.AllowHostPID = %v, want true", cfg.RequestBody.ContainerCreate.AllowHostPID)
	}
	if !cfg.RequestBody.ContainerCreate.AllowHostIPC {
		t.Errorf("RequestBody.ContainerCreate.AllowHostIPC = %v, want true", cfg.RequestBody.ContainerCreate.AllowHostIPC)
	}
	if !cfg.RequestBody.ContainerCreate.AllowAllDevices {
		t.Errorf("RequestBody.ContainerCreate.AllowAllDevices = %v, want true", cfg.RequestBody.ContainerCreate.AllowAllDevices)
	}
	if !cfg.RequestBody.ContainerCreate.AllowDeviceRequests {
		t.Errorf("RequestBody.ContainerCreate.AllowDeviceRequests = %v, want true", cfg.RequestBody.ContainerCreate.AllowDeviceRequests)
	}
	if !cfg.RequestBody.ContainerCreate.AllowDeviceCgroupRules {
		t.Errorf("RequestBody.ContainerCreate.AllowDeviceCgroupRules = %v, want true", cfg.RequestBody.ContainerCreate.AllowDeviceCgroupRules)
	}
	if !cfg.RequestBody.ContainerUpdate.AllowRestartPolicy {
		t.Errorf("RequestBody.ContainerUpdate.AllowRestartPolicy = %v, want true", cfg.RequestBody.ContainerUpdate.AllowRestartPolicy)
	}
	if !cfg.RequestBody.ContainerRemove.AllowForce {
		t.Errorf("RequestBody.ContainerRemove.AllowForce = %v, want true", cfg.RequestBody.ContainerRemove.AllowForce)
	}
	if !cfg.RequestBody.ContainerRemove.AllowRemoveVolumes {
		t.Errorf("RequestBody.ContainerRemove.AllowRemoveVolumes = %v, want true", cfg.RequestBody.ContainerRemove.AllowRemoveVolumes)
	}
	if !cfg.RequestBody.ContainerRemove.AllowRemoveLinks {
		t.Errorf("RequestBody.ContainerRemove.AllowRemoveLinks = %v, want true", cfg.RequestBody.ContainerRemove.AllowRemoveLinks)
	}
	if !cfg.RequestBody.Network.AllowEndpointConfig {
		t.Errorf("RequestBody.Network.AllowEndpointConfig = %v, want true", cfg.RequestBody.Network.AllowEndpointConfig)
	}
	if got := cfg.RequestBody.Swarm.AllowedListenAddrs; !reflect.DeepEqual(got, []string{"0.0.0.0:2377", "eth0"}) {
		t.Errorf("RequestBody.Swarm.AllowedListenAddrs = %#v", got)
	}
	if got := cfg.RequestBody.Swarm.AllowedDataPathPorts; !reflect.DeepEqual(got, []int{5000, 5001}) {
		t.Errorf("RequestBody.Swarm.AllowedDataPathPorts = %#v", got)
	}
	if !cfg.RequestBody.Swarm.AllowUnlock {
		t.Errorf("RequestBody.Swarm.AllowUnlock = %v, want true", cfg.RequestBody.Swarm.AllowUnlock)
	}
	if cfg.Ownership.Owner != "ci-job-456" {
		t.Errorf("Ownership.Owner = %q, want ci-job-456", cfg.Ownership.Owner)
	}
	if cfg.Ownership.LabelKey != "com.example.owner" {
		t.Errorf("Ownership.LabelKey = %q, want com.example.owner", cfg.Ownership.LabelKey)
	}
	if cfg.Ownership.AllowUnownedImages {
		t.Errorf("Ownership.AllowUnownedImages = %v, want false", cfg.Ownership.AllowUnownedImages)
	}
}

func TestLoadCompatEnvAliases(t *testing.T) {
	t.Setenv("SOCKET_PATH", "/compat/docker.sock")
	t.Setenv("LOG_LEVEL", "warning")

	cfg, err := Load("/nonexistent/path.yaml")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.Upstream.Socket != "/compat/docker.sock" {
		t.Errorf("Upstream.Socket = %q, want /compat/docker.sock", cfg.Upstream.Socket)
	}
	if cfg.Log.Level != "warn" {
		t.Errorf("Log.Level = %q, want warn", cfg.Log.Level)
	}
}

func TestLoadCompatEnvAliasesDoNotOverrideSockguardEnv(t *testing.T) {
	t.Setenv("SOCKET_PATH", "/compat/docker.sock")
	t.Setenv("LOG_LEVEL", "err")
	t.Setenv("SOCKGUARD_UPSTREAM_SOCKET", "/sockguard/docker.sock")
	t.Setenv("SOCKGUARD_LOG_LEVEL", "debug")

	cfg, err := Load("/nonexistent/path.yaml")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.Upstream.Socket != "/sockguard/docker.sock" {
		t.Errorf("Upstream.Socket = %q, want /sockguard/docker.sock", cfg.Upstream.Socket)
	}
	if cfg.Log.Level != "debug" {
		t.Errorf("Log.Level = %q, want debug", cfg.Log.Level)
	}
}

func TestLoadInvalidYAML(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "bad.yaml")

	if err := os.WriteFile(cfgPath, []byte("{{invalid yaml"), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	_, err := Load(cfgPath)
	if err == nil {
		t.Fatal("expected error for invalid YAML, got nil")
	}
}

func TestLoadEmptyPath(t *testing.T) {
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg == nil {
		t.Fatal("expected non-nil config")
		return
	}
	// Should have defaults
	if cfg.Listen.Socket != Defaults().Listen.Socket {
		t.Errorf("expected default listen socket")
	}
}

func TestLoadReadConfigError(t *testing.T) {
	dir := t.TempDir()

	_, err := Load(dir)
	if err == nil {
		t.Fatal("expected error when config path is a directory")
	}
}

func TestLoadReadConfigErrorWhenParentIsNotDirectory(t *testing.T) {
	dir := t.TempDir()
	parentFile := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(parentFile, []byte("x"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	_, err := Load(filepath.Join(parentFile, "sockguard.yaml"))
	if err == nil {
		t.Fatal("expected error when config path parent is not a directory")
	}
}

func TestLoadUnmarshalError(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "bad-types.yaml")

	yaml := `
rules: definitely-not-a-list
`
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	_, err := Load(cfgPath)
	if err == nil {
		t.Fatal("expected unmarshal error for invalid rules type")
	}
}

// TestLoadTracksFileProvenance tables explicitLegacyListenFile's and
// explicitNetworkEndpointConfigFile's direct regressions: each block's
// presence must be detected by reading and parsing the YAML file at
// configPath — not skipped because the path is treated as absent, and not
// left undetected because the read's success was mishandled.
// clearProvenanceEnv strips every SOCKGUARD_LISTEN_* /
// SOCKGUARD_REQUEST_BODY_NETWORK_ENDPOINT_CONFIG_* var from the process
// first, so an ambient one left set by the test runner cannot make either
// subtest pass regardless of the mutation — the explicit answer can only
// come from the file itself.
func TestLoadTracksFileProvenance(t *testing.T) {
	tests := []struct {
		name      string
		clearKeys []string
		yaml      string
		assert    func(t *testing.T, cfg *Config)
	}{
		{
			// explicitLegacyListenFile's direct regression.
			name:      "TestLoadTracksFileLegacyListenerProvenance",
			clearKeys: legacyListenKeys,
			yaml: `listen:
  socket: /run/legacy.sock
`,
			assert: func(t *testing.T, cfg *Config) {
				t.Helper()
				if !cfg.ExplicitLegacyListen() {
					t.Fatal("ExplicitLegacyListen() = false, want true from the YAML file's listen.socket key")
				}
			},
		},
		{
			// explicitNetworkEndpointConfigFile's #186 counterpart to the
			// legacy-listen regression above.
			name:      "TestLoadTracksFileNetworkEndpointConfigProvenance",
			clearKeys: networkEndpointConfigKeys,
			yaml: `request_body:
  network:
    endpoint_config:
      allow_static_addressing: true
`,
			assert: func(t *testing.T, cfg *Config) {
				t.Helper()
				if !cfg.ExplicitNetworkEndpointConfig() {
					t.Fatal("ExplicitNetworkEndpointConfig() = false, want true from the YAML file's endpoint_config key")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearProvenanceEnv(t, tt.clearKeys)

			dir := t.TempDir()
			path := filepath.Join(dir, "sockguard.yaml")
			if err := os.WriteFile(path, []byte(tt.yaml), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}

			cfg, err := Load(path)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			tt.assert(t, cfg)
		})
	}
}

// TestRegisterDefaultsSkipsRulesOnlyAtTopLevel pins registerDefaults' rules
// skip (load.go's `if prefix == "" && name == "rules"`) to the top level
// only: a nested field that happens to carry the same "rules" mapstructure
// tag (e.g. a per-profile rules list, at a non-empty prefix) must still be
// registered as a Viper default. A `prefix == ""` -> `prefix != ""` mutation
// would instead skip the nested one and register the top-level one.
func TestRegisterDefaultsSkipsRulesOnlyAtTopLevel(t *testing.T) {
	type rulesLeaf struct {
		Rules []string `mapstructure:"rules"`
	}
	type nested struct {
		Sub rulesLeaf `mapstructure:"sub"`
	}

	v := viper.New()
	registerDefaults(v, "", reflect.ValueOf(nested{Sub: rulesLeaf{Rules: []string{"a", "b"}}}))
	if got := v.GetStringSlice("sub.rules"); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("registerDefaults() nested sub.rules default = %v, want [a b] (nested \"rules\" must not be skipped)", got)
	}

	type topLevel struct {
		Rules []string `mapstructure:"rules"`
	}
	v2 := viper.New()
	registerDefaults(v2, "", reflect.ValueOf(topLevel{Rules: []string{"a", "b"}}))
	if v2.IsSet("rules") {
		t.Fatalf("registerDefaults() top-level rules default = %v, want unset (top-level \"rules\" must be skipped)", v2.Get("rules"))
	}
}

func TestLoadGroupAddAndExtraHostsFromEnv(t *testing.T) {
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_CREATE_ALLOWED_GROUP_ADD", "44,995")
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_CREATE_ALLOWED_EXTRA_HOSTS", "host.docker.internal:host-gateway,db:2001:db8::1")
	t.Setenv("SOCKGUARD_REQUEST_BODY_LIBPOD_CONTAINER_CREATE_ALLOWED_GROUP_ADD", "44")
	t.Setenv("SOCKGUARD_REQUEST_BODY_LIBPOD_CONTAINER_CREATE_ALLOWED_EXTRA_HOSTS", "*:host-gateway")

	cfg, err := Load("/nonexistent/path.yaml")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	cc := cfg.RequestBody.ContainerCreate
	if got := strings.Join(cc.AllowedGroupAdd, "|"); got != "44|995" {
		t.Errorf("AllowedGroupAdd = %q", got)
	}
	if got := strings.Join(cc.AllowedExtraHosts, "|"); got != "host.docker.internal:host-gateway|db:2001:db8::1" {
		t.Errorf("AllowedExtraHosts = %q", got)
	}
	lp := cfg.RequestBody.LibpodContainerCreate
	if len(lp.AllowedGroupAdd) != 1 || lp.AllowedGroupAdd[0] != "44" || len(lp.AllowedExtraHosts) != 1 || lp.AllowedExtraHosts[0] != "*:host-gateway" {
		t.Errorf("libpod = %v / %v", lp.AllowedGroupAdd, lp.AllowedExtraHosts)
	}
}

func TestLoadWithDataRequiredErrorsOnMissingFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "gone.yaml")

	if cfg, data, err := LoadWithDataRequired(missing); err == nil || cfg != nil || data != nil {
		t.Fatalf("LoadWithDataRequired(missing) = (%v, %v, %v), want an error", cfg, data, err)
	}
	if _, _, err := LoadWithDataRequired(""); err == nil {
		t.Fatal("LoadWithDataRequired(\"\") returned nil error")
	}
}

func TestLoadWithDataMissingFileStillUsesDefaults(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "gone.yaml")

	cfg, data, err := LoadWithData(missing)
	if err != nil {
		t.Fatalf("LoadWithData(missing) error = %v, want defaults", err)
	}
	if data != nil {
		t.Fatalf("LoadWithData(missing) data = %q, want nil", data)
	}
	if want := Defaults(); len(cfg.Rules) != len(want.Rules) || cfg.Listen.Socket != want.Listen.Socket {
		t.Fatalf("LoadWithData(missing) did not return defaults: %+v", cfg)
	}
	if _, _, err := LoadWithData(""); err != nil {
		t.Fatalf("LoadWithData(\"\") error = %v", err)
	}
}

func TestLoadRecordsAMissingFile(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.yaml")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, path string
		want       bool
	}{
		{"missing", filepath.Join(dir, "missing.yaml"), true},
		{"empty", empty, false},
		{"no path", "", false},
	} {
		cfg, err := Load(tt.path)
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if got := cfg.FileNotFound(); got != tt.want {
			t.Errorf("%s: FileNotFound() = %v, want %v", tt.name, got, tt.want)
		}
	}
}
