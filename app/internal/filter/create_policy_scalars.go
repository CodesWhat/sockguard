package filter

import (
	"fmt"
	"slices"
	"strings"
)

// create_policy_scalars.go holds the resource and scalar dimensions of
// evaluate: the require_*_limit options, required labels, the lists and names
// both shapes hold to the same posture (volumes from, cgroup parent, groups,
// extra hosts, runtime), OOM score, storage options, annotations, the log
// driver, endpoint settings and libpod's unified, env_host and image volume
// mode gates. Each reads createIntent.Res or createIntent.Scalars, or one of
// the few fields beside them, and takes its wording from the shape's reason
// templates.

// evalVolumesFrom refuses HostConfig.VolumesFrom and volumes_from outright.
// It copies another container's mounts and named volumes into the new one.
func evalVolumesFrom(it *createIntent, p *createPolicy) string {
	if len(it.Scalars.VolumesFrom) > 0 {
		return createTemplates(p).prefix + " denied: VolumesFrom is not allowed"
	}
	return ""
}

// evalCgroupParent refuses a custom cgroup parent, other than the one an
// enforced set_container_fields rule writes.
func evalCgroupParent(it *createIntent, p *createPolicy) string {
	if parent := it.Scalars.CgroupParent; strings.TrimSpace(parent) != "" && parent != p.operatorCgroupParent {
		return createTemplates(p).prefix + " denied: custom cgroup parent is not allowed"
	}
	return ""
}

// evalGroups holds supplemental group IDs to allowed_group_add.
func evalGroups(it *createIntent, p *createPolicy) string {
	groups := it.Scalars.Groups
	if len(groups) == 0 {
		return ""
	}
	t := createTemplates(p)
	if len(p.allowedGroups) == 0 {
		return t.prefix + " denied: supplemental group IDs are not allowed"
	}
	return denyListEntries(t.prefix, t.groupsField, groups, groupAddVerdict(p.allowedGroups))
}

// evalExtraHosts holds extra hosts to allowed_extra_hosts.
func evalExtraHosts(it *createIntent, p *createPolicy) string {
	hosts := it.Scalars.ExtraHosts
	if len(hosts) == 0 {
		return ""
	}
	t := createTemplates(p)
	if len(p.allowedExtraHosts) == 0 {
		return t.prefix + " denied: ExtraHosts is not allowed"
	}
	return denyListEntries(t.prefix, t.hostsField, hosts, extraHostVerdict(p.allowedExtraHosts))
}

// evalRuntime holds the OCI runtime to allowed_runtimes.
func evalRuntime(it *createIntent, p *createPolicy) string {
	if runtime := strings.TrimSpace(it.Scalars.Runtime); runtime != "" && !slices.Contains(p.allowedRuntimes, runtime) {
		return fmt.Sprintf("%s denied: runtime %q is not allowlisted", createTemplates(p).prefix, runtime)
	}
	return ""
}

// evalLinks refuses compat's legacy HostConfig.Links.
func evalLinks(it *createIntent, p *createPolicy) string {
	if len(it.Scalars.Links) > 0 {
		return createTemplates(p).prefix + " denied: legacy container links (HostConfig.Links) are not allowed"
	}
	return ""
}

// evalOOMScore refuses a negative OOM score adjustment when
// deny_negative_oom_score_adj is set. A negative score makes the kernel's OOM
// killer less likely to pick the container, so a container can use it to
// outlast the host's own processes under memory pressure. Zero and positive
// values pass. Container update can't set it (the Engine API's update body
// carries Resources and RestartPolicy only), so there is no update twin.
func evalOOMScore(it *createIntent, p *createPolicy) string {
	score := it.Scalars.OOMScoreAdj
	if !p.denyNegativeOOM || score == nil || *score >= 0 {
		return ""
	}
	return fmt.Sprintf("%s denied: negative OOM score adjustment is not allowed (OomScoreAdj %d)", createTemplates(p).prefix, *score)
}

// evalStorageOpts refuses a non-empty storage options map unless the shape
// allows it. The daemon hands it to the container's storage driver, where it
// sets per-container options such as the rootfs size quota that the operator's
// daemon config would otherwise decide. Compat allows it by default and libpod
// denies it by default, which the policy's denyStorageOpts carries.
func evalStorageOpts(it *createIntent, p *createPolicy) string {
	if !p.denyStorageOpts || len(it.Scalars.StorageOpts) == 0 {
		return ""
	}
	t := createTemplates(p)
	return t.prefix + " denied: " + t.storageOpts
}

// evalVolumeDrivers holds HostConfig.VolumeDriver and each mount's
// VolumeOptions.DriverConfig.Name to allowed_volume_drivers. Compat only.
func evalVolumeDrivers(it *createIntent, p *createPolicy) string {
	if len(p.allowedVolumeDrivers) == 0 {
		return ""
	}
	if reason := volumeDriverDenyReason(p.allowedVolumeDrivers, it.Scalars.VolumeDriver, "container create", "VolumeDriver"); reason != "" {
		return reason
	}
	for i := range it.Mounts {
		m := &it.Mounts[i]
		if m.Origin != createOriginMounts || !m.HasDriver {
			continue
		}
		if reason := volumeDriverDenyReason(p.allowedVolumeDrivers, m.DriverName, "container create", "mount volume driver"); reason != "" {
			return reason
		}
	}
	return ""
}

// evalAnnotations refuses an annotation key the runtime acts on unless
// allow_runtime_annotations is set. dockerd forwards HostConfig.Annotations
// into the OCI spec, where crun honors run.oci.* keys, so those are refused on
// every upstream. Only the Podman-specific io.podman.annotations.* keys are
// exempt on dockerd.
func evalAnnotations(it *createIntent, p *createPolicy) string {
	return runtimeAnnotationsDenyReason(it.Scalars.Annotations, p.allowRuntimeAnnotations, p.dockerUpstream, createTemplates(p).prefix)
}

// evalLogDriver checks the driver, its endpoints and the log buffer size.
func evalLogDriver(it *createIntent, p *createPolicy) string {
	subject := createTemplates(p).prefix
	if reason := p.logDrivers.denyMapReason(subject, it.Scalars.LogDriver, it.Scalars.LogOpts); reason != "" {
		return reason
	}
	reason, _ := p.ceilings.denyLogBuffer(it.Scalars.LogOpts, subject)
	return reason
}

// evalEndpointConfig applies the endpoint-config policy network connect
// enforces to every endpoint a create attaches. Docker attaches each entry
// here the way a connect call does, so without this check the connect-time
// gate would be bypassable: the same static address, MAC, links or driver
// options reach the daemon by being put on a network at create time. The
// endpoints are in name order, so a body with several refused ones always
// names the same one.
//
// The precedence is denyEndpointConfigReason's: allow (allow_endpoint_config)
// is the whole-object escape hatch and wins; otherwise each granular option
// opens its own field. Links and driver options have no option of their own
// and are refused whenever allow is off.
func evalEndpointConfig(it *createIntent, p *createPolicy) string {
	if p.allowEndpointConfig {
		return ""
	}
	for i := range it.Endpoints {
		ep := &it.Endpoints[i]
		if ep.Legacy {
			continue
		}
		if reason := endpointReason(ep, p); reason != "" {
			return reason
		}
	}
	return endpointReason(&it.ModeEndpoint, p)
}

func endpointReason(ep *endpointIntent, p *createPolicy) string {
	prefix := createTemplates(p).prefix
	g := &p.endpointConfig
	if !g.AllowStaticAddressing && (ep.StaticPrefix || hasNonBlank(ep.StaticIPs)) {
		return prefix + " denied: endpoint static IP configuration is not allowed"
	}
	if !g.AllowLinkLocalIPs && len(ep.LinkLocalIPs) > 0 {
		return prefix + " denied: endpoint link-local IP addresses are not allowed"
	}
	if !g.AllowMACPinning && ep.HasMAC {
		return prefix + " denied: endpoint MAC address is not allowed"
	}
	if len(ep.Links) > 0 {
		return prefix + " denied: endpoint links are not allowed"
	}
	if ep.DriverOpts > 0 {
		return prefix + " denied: endpoint driver options are not allowed"
	}
	if !g.AllowGwPriority && ep.GwPriority != 0 {
		return prefix + " denied: endpoint gateway priority is not allowed"
	}
	if g.DenyAliases && (len(ep.Aliases) > 0 || ep.HasDNSNames) {
		return prefix + " denied: endpoint aliases are not allowed"
	}
	return ""
}

func hasNonBlank(values []string) bool {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return true
		}
	}
	return false
}

// evalRootMAC gates the deprecated container-wide MacAddress field POST
// /containers/create still accepts. The daemon applies it to the container's
// primary network endpoint the way an EndpointsConfig MacAddress is applied,
// so it carries the same MAC-pinning surface and is governed by the same
// policy (#186): either the whole-object allow or the granular MAC option.
// Compat only.
func evalRootMAC(it *createIntent, p *createPolicy) string {
	if p.allowEndpointConfig || p.endpointConfig.AllowMACPinning {
		return ""
	}
	for i := range it.Endpoints {
		if it.Endpoints[i].Legacy && it.Endpoints[i].HasMAC {
			return "container create denied: container MAC address is not allowed"
		}
	}
	return ""
}

// evalResources enforces the require_*_limit options. A CPU limit is any of
// NanoCpus, quota, period or shares, since operators sometimes use shares for
// the same purpose, and a hard CPU cap is NanoCpus or quota alone: shares is a
// relative weight, and a period is only the denominator of a quota. A
// quota is accepted without a period because the CFS period defaults to
// 100000us. Memory swap is memory plus swap, -1 is unlimited swap, which makes
// the memory bound meaningless, and 0 means the daemon default, so only -1 is
// refused. Libpod's limits are the ones Podman ends up with, after the unified
// cgroup v2 overlay the lowering applied.
//
// Libpod's cgroups_mode "disabled" leaves the container outside the cgroup the
// limits are written to, so while any limit is required only "enabled",
// "no-conmon", "split" and the default (empty) pass. "no-conmon" only drops
// conmon's own cgroup; the container's cgroup and its limits stay. The value is
// compared trimmed and case-folded, and any other spelling is refused.
func evalResources(it *createIntent, p *createPolicy) string {
	if reason := evalRequiredResources(it, p); reason != "" {
		return reason
	}
	return evalResourceCeilings(it, p)
}

// evalRequiredResources is the require_*_limit half of evalResources.
func evalRequiredResources(it *createIntent, p *createPolicy) string {
	t := createTemplates(p)
	r := &it.Res
	if (p.requireMemory || p.requireCPU || p.requireCPUHard || p.requirePids) && !cgroupsModeEnforcesLimits(r.CgroupsMode) {
		return t.prefix + " denied: cgroups_mode \"" + strings.TrimSpace(r.CgroupsMode) + "\" does not enforce resource limits, so it is not allowed while a resource limit is required (use \"enabled\" or \"split\")"
	}
	if p.requireMemory && r.Mem <= 0 {
		return t.prefix + " denied: " + t.memory
	}
	if p.requireMemory && p.requireMemorySwap && r.Swap < 0 {
		return t.prefix + " denied: " + t.memorySwap
	}
	if p.requireCPU && r.NanoCPUs <= 0 && r.CPUQuota <= 0 && r.CPUPeriod <= 0 && r.CPUShares <= 0 {
		return t.prefix + " denied: " + t.cpu
	}
	if p.requireCPUHard && r.NanoCPUs <= 0 && r.CPUQuota <= 0 {
		return t.prefix + " denied: " + t.cpuHard
	}
	if p.requirePids && (r.Pids == nil || *r.Pids <= 0) {
		return t.prefix + " denied: " + t.pids
	}
	return ""
}

func evalResourceCeilings(it *createIntent, p *createPolicy) string {
	c := p.ceilings
	if !hasCreateResourceCeilings(c) {
		return ""
	}
	subject := createTemplates(p).prefix
	if !cgroupsModeEnforcesLimits(it.Res.CgroupsMode) {
		return subject + " denied: cgroups_mode does not enforce configured resource ceilings"
	}
	if len(it.ceilingResources) == 0 {
		return denyCreateResources(c, &it.Res, subject)
	}
	for i := range it.ceilingResources {
		if reason := denyCreateResources(c, &it.ceilingResources[i], subject); reason != "" {
			return reason
		}
	}
	return ""
}

func hasCreateResourceCeilings(c resourceCeilings) bool {
	return c.memoryBytes > 0 || c.memorySwapBytes > 0 || c.nanoCPUs > 0 || c.pids > 0
}

func denyCreateResources(c resourceCeilings, r *resIntent, subject string) string {
	reason, _ := c.denyResources(containerCreateHostConfig{
		Memory: r.Mem, MemorySwap: r.Swap, NanoCpus: r.NanoCPUs,
		CpuQuota: r.CPUQuota, CpuPeriod: r.CPUPeriod, PidsLimit: r.Pids,
	}, subject)
	return reason
}

// evalRequiredLabels holds the create to required_labels: each key must be
// present with a value that isn't blank.
func evalRequiredLabels(it *createIntent, p *createPolicy) string {
	for _, key := range p.requiredLabels {
		if value, ok := it.Scalars.Labels[key]; !ok || strings.TrimSpace(value) == "" {
			return fmt.Sprintf("%s denied: required label %q is missing or empty", createTemplates(p).prefix, key)
		}
	}
	return ""
}

// evalUnified refuses a non-empty "unified" map unless
// allow_unified_cgroup_settings is set. Podman writes each entry as a raw
// cgroup v2 control file value, so it can lift limits the resource gate looks
// for. Libpod only.
func evalUnified(it *createIntent, p *createPolicy) string {
	if p.allowUnified || len(it.Scalars.Unified) == 0 {
		return ""
	}
	return "libpod container create denied: raw cgroup v2 settings (unified) are not allowed (set allow_unified_cgroup_settings: true)"
}

// evalEnvHost refuses "env_host": true unless allow_env_host is set. It copies
// the daemon's own environment into the container, which can hold credentials
// the caller never named, and no allowed_env_vars check sees it. While an
// environment restriction is configured the launch policy already refuses
// env_host whatever this option says. Libpod only.
func evalEnvHost(it *createIntent, p *createPolicy) string {
	if p.allowEnvHost || !it.Launch.HostEnvSources.EnvHost {
		return ""
	}
	return "libpod container create denied: inheriting the host environment (env_host) is not allowed (set allow_env_host: true)"
}

// evalImageVolumeMode refuses image_volume_mode "tmpfs", which mounts the
// image's volumes as executable tmpfs, unless tmpfs privileges are allowed.
// Libpod only.
func evalImageVolumeMode(it *createIntent, p *createPolicy) string {
	if !p.allowTmpfsPrivileged && strings.EqualFold(strings.TrimSpace(it.Scalars.ImageVolumeMode), "tmpfs") {
		return "libpod container create denied: image_volume_mode \"tmpfs\" mounts the image's volumes as executable tmpfs; use \"bind\" or \"ignore\", or set request_body.libpod_container_create.allow_tmpfs_privileged_options"
	}
	return ""
}

// volumeDriverAllowlist builds the exact-match set for allowed_volume_drivers.
func volumeDriverAllowlist(entries []string) map[string]struct{} {
	if len(entries) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		out[entry] = struct{}{}
	}
	return out
}

// volumeDriverDenyReason reports a driver name outside a non-empty allowlist.
// An empty name selects the daemon's default driver and always passes, and a
// nil or empty allowlist means the gate is off.
func volumeDriverDenyReason(allowed map[string]struct{}, name, subject, field string) string {
	if len(allowed) == 0 || name == "" {
		return ""
	}
	if _, ok := allowed[name]; ok {
		return ""
	}
	return fmt.Sprintf("%s denied: %s %q is not in allowed_volume_drivers", subject, field, name)
}

// runtimeAnnotationPrefix is the annotation namespace that changes what the
// container runs with. SpecGenerator.Annotations is "key-value options passed
// into the container runtime that can be used to trigger special behavior"
// (pkg/specgen/specgen.go:74-77): crun reads its behavior switches from
// run.oci.* (keep_original_groups, handler, systemd.force_cgroup_v1, and the
// like). Any other key is plain metadata and passes.
//
// Most of io.podman.annotations.* is deliberately not gated (podmanActedAnnotations
// holds the exceptions). Podman writes those keys
// itself as descriptive markers of options the create already carries
// (userns, pids-limit, seccomp, apparmor, label, init, autoremove, ...) and
// reads them back for inspect, and podman-remote sends them on ordinary
// creates (testdata/libpod/idmappings.json, resource_limits.json,
// security_opts_seccomp_apparmor_selinux.json). Gating them would refuse
// normal client traffic and add no control: what the container is confined
// with comes from the fields those markers describe, which have their own
// gates.
const runtimeAnnotationPrefix = "run.oci."

// systemdPropertyAnnotationPrefix keys become properties of the container's
// systemd scope in both crun and runc.
const systemdPropertyAnnotationPrefix = "org.systemd.property."

// criuConfigAnnotation sets the CRIU config file runc uses.
const criuConfigAnnotation = "org.criu.config"

// podmanActedAnnotations are the io.podman.annotations.* keys Podman acts on
// instead of only reading back. cid-file names a host path Podman removes
// with os.Remove when the container is removed, and autoremove and
// autoremove-image make Podman remove the container, and its image, when it
// exits. They are refused with the run.oci. keys; the rest of
// io.podman.annotations.* passes.
var podmanActedAnnotations = [...]string{
	"io.podman.annotations.cid-file",
	"io.podman.annotations.autoremove",
	"io.podman.annotations.autoremove-image",
}

// runtimeAnnotationsDenyReason is the shared annotation gate. The native
// SpecGenerator.Annotations and the Docker-compat HostConfig.Annotations both
// end up in the same Podman container annotations, so both are held to it. A
// key is refused when it starts with runtimeAnnotationPrefix or
// systemdPropertyAnnotationPrefix, or is criuConfigAnnotation, in any letter
// case, so a spelling the runtime would not act on is refused too, and keys
// are checked in sorted order so the reason is stable.
//
// run.oci.* is refused on every upstream: dockerd copies HostConfig.Annotations
// into the OCI runtime spec and crun reads keys such as run.oci.seccomp_bpf_data
// from it. dockerUpstream only exempts the io.podman.annotations.* keys that
// Podman alone acts on.
func runtimeAnnotationsDenyReason(annotations map[string]string, allow, dockerUpstream bool, subject string) string {
	if allow || len(annotations) == 0 {
		return ""
	}
	keys := make([]string, 0, len(annotations))
	for key := range annotations {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		folded := strings.ToLower(strings.TrimSpace(key))
		if strings.HasPrefix(folded, runtimeAnnotationPrefix) || strings.HasPrefix(folded, systemdPropertyAnnotationPrefix) || folded == criuConfigAnnotation || (!dockerUpstream && slices.Contains(podmanActedAnnotations[:], folded)) {
			return fmt.Sprintf("%s denied: runtime annotation %q is not allowed (set allow_runtime_annotations: true)", subject, key)
		}
	}
	return ""
}

// evalSystemdMode refuses any systemd value other than the literal "false"
// unless allow_systemd_mode is set. SpecGenerator sends a non-empty default
// ("true") even when --systemd was never passed on the CLI (see
// basic_create.json), so this denies the common case by default, which is the
// deliberately strict posture for a libpod-only gate with no Docker Engine API
// analog (see LibpodContainerCreateOptions.AllowSystemdMode). Libpod only.
func evalSystemdMode(it *createIntent, p *createPolicy) string {
	if p.allowSystemd || strings.EqualFold(strings.TrimSpace(it.Scalars.Systemd), "false") {
		return ""
	}
	return fmt.Sprintf("libpod container create denied: systemd mode %q is not allowed (set allow_systemd_mode: true, or use systemd=false)", it.Scalars.Systemd)
}

// evalIDMappings is the "blunt gate" (design doc term) on idmappings: any
// non-default UID/GID mapping or --userns=auto request is denied unless
// allow_custom_id_mappings is set. No range-overlap or host-UID-collision
// analysis, see the design doc's "Deferred past v1.6" list. Libpod only.
func evalIDMappings(it *createIntent, p *createPolicy) string {
	if p.allowIDMappings || !it.Scalars.CustomIDMappings {
		return ""
	}
	return "libpod container create denied: custom UID/GID mappings are not allowed (set allow_custom_id_mappings: true)"
}

// cgroupsModeEnforcesLimits reports whether a libpod cgroups_mode applies the
// resource limits: empty (Podman's default), "enabled", "no-conmon" or "split".
// "no-conmon" only drops conmon's own cgroup, so the container's limits still
// apply. "disabled" doesn't, and an unknown value is refused as well.
func cgroupsModeEnforcesLimits(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "enabled", "no-conmon", "split":
		return true
	}
	return false
}
