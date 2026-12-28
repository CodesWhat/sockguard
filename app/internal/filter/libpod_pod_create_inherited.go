package filter

import (
	"context"
	"strings"
)

// libpod_pod_create_inherited.go holds the pod create gates for the fields
// Podman copies onto the pod's infra container and that the pod's members then
// inherit: mounts, pod_devices, security_opt, sysctl and idmappings, plus a namespace
// joined by container reference. Without them a rule that allows
// POST /libpod/pods/create got around the container block's
// allowed_bind_mounts, allowed_devices, allow_sysctls, seccomp, AppArmor and
// SELinux gates, because the infra container is built from the pod body and
// never passes through the container create inspector.
//
// Podman references (5.8.6, checked against 6.1): the handler copies the
// pod's Mounts, Devices (JSON "pod_devices"), SecurityOpt and Sysctl onto the
// infra container's spec (pkg/api/handlers/libpod/pods.go:46-47, 60-65;
// pkg/specgen/generate/pod_create.go:280-282), and members inherit the
// infra container's mounts, devices, seccomp, AppArmor, SELinux and
// capabilities (pkg/specgen/generate/container_create.go:717-756,
// libpod/container_config.go:471-488).
//
// Nothing here has its own lists. Each check calls the libpod container
// create policy built from request_body.libpod_container_create, so the pod
// is held to what a container is, and only the subject of the reason is
// rewritten.

// denyInheritedFieldsReason runs the container create gates over the pod's
// inherited fields.
func (p libpodPodCreatePolicy) denyInheritedFieldsReason(ctx context.Context, req libpodPodCreateRequest) string {
	if reason := p.container.mountReason(ctx, &libpodContainerCreateRequest{Mounts: req.Mounts}, []createDim{dimBindMounts}); reason != "" {
		return podCreateReason(reason)
	}
	// allowed_bind_propagation over the pod's mounts[] and volumes[], which are
	// copied onto the infra container the same way allowed_bind_mounts is
	// checked above. Podman always defaults a bind to rprivate, so this needs
	// no daemon root lookup; ctx only carries the request logger.
	if reason := p.container.mountReason(ctx, &libpodContainerCreateRequest{
		Mounts:  req.Mounts,
		Volumes: req.Volumes,
	}, []createDim{dimBindPropagation}); reason != "" {
		return podCreateReason(reason)
	}
	// A member can set the options of the /proc mount it inherits.
	if reason := p.container.mountReason(ctx, &libpodContainerCreateRequest{
		Mounts:         req.Mounts,
		Volumes:        req.Volumes,
		OverlayVolumes: req.OverlayVolumes,
		ImageVolumes:   req.ImageVolumes,
	}, []createDim{dimProcOptions}); reason != "" {
		return podCreateReason(reason)
	}
	if len(req.Devices) > 0 {
		if reason := p.devicesReason(req.Devices); reason != "" {
			return podCreateReason(reason)
		}
	}
	if reason := p.denySecurityOptReason(req.SecurityOpt, req.NoInfra); reason != "" {
		return podCreateReason(reason)
	}
	if reason := p.container.denyIDMappingsReason(req.IDMappings); reason != "" {
		return podCreateReason(reason)
	}
	if reason := p.denyInheritedVolumesReason(req); reason != "" {
		return reason
	}
	if !p.container.allowSysctls && len(req.Sysctl) > 0 {
		return "libpod pod create denied: setting sysctls is not allowed"
	}
	return podCreateReason(p.container.denyNamespaceSharingReason(libpodContainerCreateRequest{
		NetNS:  req.NetNS,
		PidNS:  req.PidNS,
		IpcNS:  req.IpcNS,
		UserNS: req.UserNS,
		UtsNS:  req.UtsNS,
	}))
}

// denyInheritedVolumesReason holds the pod's volume fields, which are copied
// onto the infra container and inherited by its members, to the container
// create gates: overlay_volumes sources and overlay directories against
// allowed_bind_mounts, volumes options (the overlay upper and work
// directories), volumes_from, cgroup_parent and resource_limits device
// rules through the Docker-parity gate, and image mounts while
// allowed_images is set. Image volumes carry no host path and the base has no
// tmpfs rule for them, so nothing else is checked on them here. Owner
// references in volumes, image_volumes and volumes_from are checked by the
// ownership layer when isolation is on (libpodPodCreateReferences).
func (p libpodPodCreatePolicy) denyInheritedVolumesReason(req libpodPodCreateRequest) string {
	if reason := p.container.mountReason(context.Background(), &libpodContainerCreateRequest{
		OverlayVolumes: req.OverlayVolumes,
		Volumes:        req.Volumes,
	}, []createDim{dimOverlayVolumes, dimNamedVolumes}); reason != "" {
		return podCreateReason(reason)
	}
	if len(p.container.allowedImages) > 0 {
		if len(req.ImageVolumes) > 0 {
			return "libpod pod create denied: image volumes are not supported with allowed_images"
		}
		for _, mount := range req.Mounts {
			if strings.EqualFold(mount.Type, "image") {
				return "libpod pod create denied: image mounts are not supported with allowed_images"
			}
		}
	}
	if reason := p.container.scalarReason(&libpodContainerCreateRequest{
		VolumesFrom:  req.VolumesFrom,
		CgroupParent: req.CgroupParent,
	}, []createDim{dimVolumesFrom, dimCgroupParent}); reason != "" {
		return podCreateReason(reason)
	}
	if reason := p.limitRulesReason(req.ResourceLimits); reason != "" {
		return podCreateReason(reason)
	}
	// The require_*_limit options are not applied: a pod is an optional
	// cgroup parent, and the member containers carry their own limits and
	// are checked on container create. The container policy has no ceiling
	// options, so resource_limits is held to its device rules only.
	return ""
}

// denySecurityOptReason maps the pod's security_opt strings, the CLI
// --security-opt spelling, onto the container create gates for the fields
// they set: seccomp= onto the seccomp gate, apparmor= onto the AppArmor gate,
// label= onto the SELinux gate, unmask= onto the unconfined system paths gate
// and proc-opts= onto the /proc option list. Podman accepts "key=value" and the older "key:value" for these. An
// entry for any other option (no-new-privileges, ...) is not a
// confinement the container gates cover and passes.
func (p libpodPodCreatePolicy) denySecurityOptReason(opts []string, noInfra bool) string {
	seccompSet, apparmorSet := false, false
	for _, opt := range opts {
		key, value, ok := splitSecurityOpt(opt)
		if !ok {
			continue
		}
		switch key {
		case "seccomp":
			seccompSet = true
			if reason := p.seccompReason(value); reason != "" {
				return reason
			}
		case "apparmor":
			apparmorSet = true
			if reason := p.appArmorReason(value); reason != "" {
				return reason
			}
		case "label":
			if reason := p.selinuxReason(value); reason != "" {
				return reason
			}
		case "proc-opts":
			for option := range strings.SplitSeq(value, ",") {
				if !procOptionAllowed(option) {
					return procOptionDenyReason(option, "libpod container create")
				}
			}
		case "systempaths":
			// systempaths=unconfined is Podman's spelling of unmask=ALL.
			if p.container.denyUnconfinedSystemPaths && strings.EqualFold(value, "unconfined") {
				return "libpod container create denied: systempaths=unconfined (unmask) is not allowed"
			}
		case "unmask":
			if p.container.denyUnconfinedSystemPaths {
				return "libpod container create denied: unmask (systempaths=unconfined equivalent) is not allowed"
			}
		}
	}
	// A pod that names no seccomp or AppArmor profile gives its infra
	// container the daemon's default, which a container create evaluates as
	// the "default" allowlist entry (seccompReason and appArmorReason with an
	// empty profile). The pod has to meet the same list, or an
	// allowlist that excludes the default is bypassed by leaving the option
	// out. A no_infra pod has no infra container to carry either profile.
	if noInfra {
		return ""
	}
	if !seccompSet {
		if reason := p.seccompReason(""); reason != "" {
			return reason
		}
	}
	if !apparmorSet {
		if reason := p.appArmorReason(""); reason != "" {
			return reason
		}
	}
	return ""
}

// limitRulesReason holds the pod's resource_limits.devices allow rules to the
// container create device cgroup rule list.
func (p libpodPodCreatePolicy) limitRulesReason(limits libpodResourceLimits) string {
	it := acquireCreateIntent()
	defer releaseCreateIntent(it)
	it.Shape = createShapeLibpod
	lowerLibpodCgroupRules(&libpodContainerCreateRequest{ResourceLimits: limits}, it)
	policy := fromLibpodPolicy(&p.container)
	reason, _ := evaluate(it, &policy, []createDim{dimLimitRules})
	return reason
}

// devicesReason holds the pod's devices to the container create device gate,
// by lowering each path onto an intent the way a devices[] entry would be.
func (p libpodPodCreatePolicy) devicesReason(paths []string) string {
	it := acquireCreateIntent()
	defer releaseCreateIntent(it)
	it.Shape = createShapeLibpod
	for _, path := range paths {
		it.Devices = append(it.Devices, lowerLibpodDevice(libpodDevice{Path: path}, createOriginDevices))
	}
	policy := fromLibpodPolicy(&p.container)
	reason, _ := evaluate(it, &policy, libpodDeviceDims)
	return reason
}

// seccompReason, appArmorReason and selinuxReason hold one security_opt value
// to the container create gate for its module, by lowering it onto an intent
// the way a container create body's field would be. An empty profile is the
// daemon default, which the gates read as the "default" allowlist entry.
func (p libpodPodCreatePolicy) seccompReason(profile string) string {
	return p.confinementReason(libpodSeccompDims, func(sec *secIntent) {
		if profile = strings.TrimSpace(profile); profile != "" {
			sec.Seccomp.Entries = append(sec.Seccomp.Entries, secProfile{Value: profile})
		}
	})
}

func (p libpodPodCreatePolicy) appArmorReason(profile string) string {
	return p.confinementReason(libpodAppArmorDims, func(sec *secIntent) {
		if profile = strings.TrimSpace(profile); profile != "" {
			sec.AppArmor.Entries = append(sec.AppArmor.Entries, secProfile{Value: profile})
		}
	})
}

func (p libpodPodCreatePolicy) selinuxReason(opt string) string {
	return p.confinementReason(libpodSELinuxDims, func(sec *secIntent) {
		sec.SELinux = append(sec.SELinux, strings.TrimSpace(opt))
	})
}

func (p libpodPodCreatePolicy) confinementReason(dims []createDim, fill func(sec *secIntent)) string {
	it := acquireCreateIntent()
	defer releaseCreateIntent(it)
	it.Shape = createShapeLibpod
	fill(&it.Sec)
	policy := fromLibpodPolicy(&p.container)
	reason, _ := evaluate(it, &policy, dims)
	return reason
}

// splitSecurityOpt splits one security_opt entry at the first "=" or ":" and
// returns the lowercased key and the value.
func splitSecurityOpt(opt string) (key, value string, ok bool) {
	i := strings.IndexAny(opt, "=:")
	if i < 0 {
		return "", "", false
	}
	return strings.ToLower(strings.TrimSpace(opt[:i])), strings.TrimSpace(opt[i+1:]), true
}

// podCreateReason re-subjects a container create refusal as a pod create one.
func podCreateReason(reason string) string {
	return strings.Replace(reason, "libpod container create", "libpod pod create", 1)
}
