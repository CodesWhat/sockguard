package filter

import "fmt"

// Opt-in gates for three create fields that used to pass uninspected:
// HostConfig.OomScoreAdj, HostConfig.StorageOpt and the volume driver names
// (HostConfig.VolumeDriver and Mounts[].VolumeOptions.DriverConfig.Name).
// Each is off unless configured, so existing traffic is unchanged.

// denyOomScoreAdjReason refuses a negative HostConfig.OomScoreAdj when
// denyNegativeOomScoreAdj is set. A negative score makes the kernel's OOM
// killer less likely to pick the container, so a container can use it to
// outlast the host's own processes under memory pressure. Zero and positive
// values pass. Container update can't set it (the Engine API's update body
// carries Resources and RestartPolicy only), so there is no update twin.
func (p containerCreatePolicy) denyOomScoreAdjReason(score int) string {
	return denyNegativeOomScoreAdjReason(p.denyNegativeOomScoreAdj, score, "container create")
}

func denyNegativeOomScoreAdjReason(deny bool, score int, subject string) string {
	if !deny || score >= 0 {
		return ""
	}
	return fmt.Sprintf("%s denied: negative OOM score adjustment is not allowed (OomScoreAdj %d)", subject, score)
}

// denyStorageOptReason refuses a non-empty HostConfig.StorageOpt when
// denyStorageOpts is set (allow_storage_opts: false). The daemon hands it to
// the container's storage driver, where it sets per-container options such as
// the rootfs size quota that the operator's daemon config would otherwise
// decide.
func (p containerCreatePolicy) denyStorageOptReason(storageOpt map[string]string) string {
	if !p.denyStorageOpts || len(storageOpt) == 0 {
		return ""
	}
	return "container create denied: StorageOpt is not allowed (set allow_storage_opts: true)"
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

// denyVolumeDriverReason holds HostConfig.VolumeDriver and each mount's
// VolumeOptions.DriverConfig.Name to allowed_volume_drivers.
func (p containerCreatePolicy) denyVolumeDriverReason(hostConfig containerCreateHostConfig) string {
	if len(p.allowedVolumeDrivers) == 0 {
		return ""
	}
	if reason := volumeDriverDenyReason(p.allowedVolumeDrivers, hostConfig.VolumeDriver, "container create", "VolumeDriver"); reason != "" {
		return reason
	}
	for _, mount := range hostConfig.Mounts {
		if mount.VolumeOptions == nil || mount.VolumeOptions.DriverConfig == nil {
			continue
		}
		if reason := volumeDriverDenyReason(p.allowedVolumeDrivers, mount.VolumeOptions.DriverConfig.Name, "container create", "mount volume driver"); reason != "" {
			return reason
		}
	}
	return ""
}
