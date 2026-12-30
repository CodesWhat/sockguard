package config

import (
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

// ToFilterOptions converts request-body config into filter middleware policy
// options. Runtime-only fields, such as exec-start upstream inspection, are
// intentionally left for the caller to attach.
func (c RequestBodyConfig) ToFilterOptions() filter.PolicyConfig {
	// container_create.allow_endpoint_config is deliberately NOT its own YAML
	// key: POST /containers/create's NetworkingConfig.EndpointsConfig carries
	// the identical static-IP/MAC/Links/DriverOpts attack surface Docker's
	// POST /networks/*/connect already gates via network.allow_endpoint_config,
	// so a second knob would let an operator widen one endpoint and forget the
	// other. One flag governs both — see filter.ContainerCreateOptions.AllowEndpointConfig.
	// The granular endpoint_config block (#186) is cross-wired the same way.
	network := c.Network.ToFilterOptions()
	containerCreate := c.ContainerCreate.ToFilterOptions()
	containerCreate.AllowEndpointConfig = network.AllowEndpointConfig
	containerCreate.EndpointConfig = network.EndpointConfig

	// volume.allowed_bind_mounts is deliberately NOT its own YAML key either.
	// A local-driver volume whose options ask for a bind
	// ({"type":"none","o":"bind","device":"/host/path"}) reaches exactly the
	// host path a HostConfig.Binds entry reaches, so it is checked against
	// container_create.allowed_bind_mounts rather than a second list an
	// operator could widen and then forget. The libpod volume inspector is
	// wired the same way from libpod_container_create.allowed_bind_mounts,
	// keeping each API family on its own allowlist.
	service := c.Service.ToFilterOptions()
	service.AllowTmpfsPrivilegedOptions = c.ContainerCreate.AllowTmpfsPrivilegedOptions
	service.AllowedVolumeDrivers = c.ContainerCreate.AllowedVolumeDrivers

	volume := c.Volume.ToFilterOptions()
	volume.AllowedBindMounts = c.ContainerCreate.AllowedBindMounts
	volume.AllowTmpfsPrivilegedOptions = c.ContainerCreate.AllowTmpfsPrivilegedOptions
	libpodVolume := c.LibpodVolume.ToFilterOptions()
	libpodVolume.AllowedBindMounts = c.LibpodContainerCreate.AllowedBindMounts
	libpodVolume.AllowTmpfsPrivilegedOptions = c.LibpodContainerCreate.AllowTmpfsPrivilegedOptions

	// The libpod create's Networks map carries the same static-IP/MAC/options
	// surface as POST /libpod/networks/*/connect, so it is cross-wired from
	// libpod_network the same way containerCreate is from network above.
	libpodNetwork := c.LibpodNetwork.ToFilterOptions()
	libpodContainerCreate := c.LibpodContainerCreate.ToFilterOptions()
	libpodContainerCreate.AllowEndpointConfig = libpodNetwork.AllowEndpointConfig
	libpodContainerCreate.EndpointConfig = libpodNetwork.EndpointConfig

	return filter.PolicyConfig{
		ContainerNames:        filter.ContainerNameOptions{Allowed: c.ContainerNames.Allowed},
		ContainerCreate:       containerCreate,
		LibpodContainerCreate: libpodContainerCreate,
		Exec:                  c.Exec.ToFilterOptions(),
		ImagePull:             c.ImagePull.ToFilterOptions(),
		ImagePush:             c.ImagePush.ToFilterOptions(),
		Build:                 c.Build.ToFilterOptions(),
		ContainerUpdate:       c.ContainerUpdate.ToFilterOptions(),
		ContainerRemove:       c.ContainerRemove.ToFilterOptions(),
		ContainerArchive:      c.ContainerArchive.ToFilterOptions(),
		ImageLoad:             c.ImageLoad.ToFilterOptions(),
		Volume:                volume,
		Network:               network,
		Secret:                c.Secret.ToFilterOptions(),
		Config:                c.Config.ToFilterOptions(),
		Service:               service,
		Swarm:                 c.Swarm.ToFilterOptions(),
		Node:                  c.Node.ToFilterOptions(),
		Plugin:                c.Plugin.ToFilterOptions(),
		LibpodPodCreate:       c.LibpodPodCreate.ToFilterOptions(),
		LibpodPlayKube:        c.LibpodPlayKube.ToFilterOptions(),
		LibpodVolume:          libpodVolume,
		LibpodNetwork:         libpodNetwork,
		LibpodSecret:          c.LibpodSecret.ToFilterOptions(),
		// Buildkit carries ONLY the Configured signal — see
		// filter.BuildkitOptions's doc comment for why the richer
		// buildkitproxy.Policy translation (c.Buildkit.ToPolicy(c.Build))
		// isn't threaded through here yet.
		Buildkit: filter.BuildkitOptions{
			TunnelConfigured:   c.Buildkit.ToPolicy(c.Build).Configured(),
			RestrictBaseImages: c.Build.RestrictBaseImagesToImagePull,
		},
	}
}

// ToFilterOptions converts container-remove query config into filter policy
// options.
func (c ContainerRemoveRequestBodyConfig) ToFilterOptions() filter.ContainerRemoveOptions {
	return filter.ContainerRemoveOptions{
		AllowForce:         c.AllowForce,
		AllowRemoveVolumes: c.AllowRemoveVolumes,
		AllowRemoveLinks:   c.AllowRemoveLinks,
	}
}

// ToFilterOptions converts libpod_play_kube config into filter middleware
// options.
func (c LibpodPlayKubeRequestBodyConfig) ToFilterOptions() filter.LibpodPlayKubeOptions {
	return filter.LibpodPlayKubeOptions{
		AllowedLogDrivers:         c.AllowedLogDrivers,
		AllowedLogEndpointOptions: c.AllowedLogEndpointOptions,
	}
}

// ToFilterOptions converts libpod_pod_create config into filter middleware
// options. #148.
func (c LibpodPodCreateRequestBodyConfig) ToFilterOptions() filter.LibpodPodCreateOptions {
	return filter.LibpodPodCreateOptions{
		AllowHostNetwork:            c.AllowHostNetwork,
		AllowHostPID:                c.AllowHostPID,
		AllowHostIPC:                c.AllowHostIPC,
		AllowHostUserNS:             c.AllowHostUserNS,
		AllowHostUTS:                c.AllowHostUTS,
		AllowSharedPIDNamespace:     c.AllowSharedPIDNamespace,
		AllowedInfraImageRegistries: c.AllowedInfraImageRegistries,
	}
}

func (c ContainerCreateRequestBodyConfig) ToFilterOptions() filter.ContainerCreateOptions {
	return filter.ContainerCreateOptions{
		AllowedCommands:                   c.AllowedCommands,
		AllowedEntrypoints:                c.AllowedEntrypoints,
		AllowedEnvVars:                    c.AllowedEnvVars,
		DeniedEnvVars:                     c.DeniedEnvVars,
		AllowedEnvValues:                  c.AllowedEnvValues,
		AllowedImages:                     c.AllowedImages,
		AllowPrivileged:                   c.AllowPrivileged,
		AllowHostNetwork:                  c.AllowHostNetwork,
		AllowHostPID:                      c.AllowHostPID,
		AllowHostIPC:                      c.AllowHostIPC,
		AllowedBindMounts:                 c.AllowedBindMounts,
		AllowMountSourceMutation:          c.AllowMountSourceMutation,
		AllowAllDevices:                   c.AllowAllDevices,
		AllowedDevices:                    c.AllowedDevices,
		AllowDeviceRequests:               c.AllowDeviceRequests,
		AllowedDeviceRequests:             toFilterAllowedDeviceRequests(c.AllowedDeviceRequests),
		AllowDeviceCgroupRules:            c.AllowDeviceCgroupRules,
		AllowedDeviceCgroupRules:          c.AllowedDeviceCgroupRules,
		AllowedGroupAdd:                   c.AllowedGroupAdd,
		AllowedExtraHosts:                 c.AllowedExtraHosts,
		DenyNegativeOomScoreAdj:           c.DenyNegativeOomScoreAdj,
		DenyStorageOpts:                   c.AllowStorageOpts != nil && !*c.AllowStorageOpts,
		AllowedVolumeDrivers:              c.AllowedVolumeDrivers,
		WarnUnknownFields:                 c.UnknownFields == UnknownFieldsWarn,
		DenyUnknownFields:                 c.UnknownFields == UnknownFieldsDeny,
		AllowedUnknownFields:              c.AllowedUnknownFields,
		RequireNoNewPrivileges:            c.RequireNoNewPrivileges,
		RequireNonRootUser:                c.RequireNonRootUser,
		RequireNumericUser:                c.RequireNumericUser,
		RequireReadonlyRootfs:             c.RequireReadonlyRootfs,
		RequireDropAllCapabilities:        c.RequireDropAllCapabilities,
		AllowAllCapabilities:              c.AllowAllCapabilities,
		AllowedCapabilities:               c.AllowedCapabilities,
		RequireMemoryLimit:                c.RequireMemoryLimit,
		RequireMemorySwapLimit:            c.RequireMemorySwapLimit,
		MaxMemoryBytes:                    c.MaxMemoryBytes,
		MaxMemorySwapBytes:                c.MaxMemorySwapBytes,
		MaxPids:                           c.MaxPids,
		MaxNanoCPUs:                       c.MaxNanoCPUs,
		MaxLogBufferBytes:                 c.MaxLogBufferBytes,
		RequireCPULimit:                   c.RequireCPULimit,
		RequireCPULimitHard:               c.RequireCPULimitHard,
		RequirePidsLimit:                  c.RequirePidsLimit,
		AllowedSeccompProfiles:            c.AllowedSeccompProfiles,
		DenyUnconfinedSeccomp:             c.DenyUnconfinedSeccomp,
		AllowedAppArmorProfiles:           c.AllowedAppArmorProfiles,
		DenyUnconfinedAppArmor:            c.DenyUnconfinedAppArmor,
		AllowHostUserNS:                   c.AllowHostUserNS,
		AllowHostCgroupNS:                 c.AllowHostCgroupNS,
		AllowHostCgroupNSOnCgroupV1:       c.AllowHostCgroupNSOnCgroupV1,
		RestrictNamespaceSharing:          c.RestrictNamespaceSharing,
		AllowedNamespaceSharingContainers: c.AllowedNamespaceSharingContainers,
		DenyNamespacePathMode:             c.DenyNamespacePathMode,
		AllowSysctls:                      c.AllowSysctls,
		RequiredLabels:                    c.RequiredLabels,
		AllowedRuntimes:                   c.AllowedRuntimes,
		ImageTrust:                        c.ImageTrust.toFilterOptions(),
		DenySelinuxDisable:                c.DenySelinuxDisable,
		DenySelinuxLabelOverride:          c.DenySelinuxLabelOverride,
		DenyUnconfinedSystemPaths:         c.DenyUnconfinedSystemPaths,
		AllowTmpfsPrivilegedOptions:       c.AllowTmpfsPrivilegedOptions,
		AllowLogPath:                      c.AllowLogPath,
		AllowRuntimeAnnotations:           c.AllowRuntimeAnnotations,
		AllowedLogDrivers:                 c.AllowedLogDrivers,
		AllowedLogEndpointOptions:         c.AllowedLogEndpointOptions,
		AllowedBindPropagation:            c.AllowedBindPropagation,
		NetworkExposure:                   filter.NetworkExposureOptions{DenyPublishedPorts: c.DenyPublishedPorts, AllowedPortHostIPs: c.AllowedPortHostIPs, AllowedNetworks: c.AllowedNetworks, RequireInternalNetworks: c.RequireInternalNetworks},
	}
}

func (c LibpodContainerCreateRequestBodyConfig) ToFilterOptions() filter.LibpodContainerCreateOptions {
	return filter.LibpodContainerCreateOptions{
		WarnUnknownFields:                 c.UnknownFields == UnknownFieldsWarn,
		DenyUnknownFields:                 c.UnknownFields == UnknownFieldsDeny,
		AllowedUnknownFields:              c.AllowedUnknownFields,
		AllowedCommands:                   c.AllowedCommands,
		AllowedEntrypoints:                c.AllowedEntrypoints,
		AllowedEnvVars:                    c.AllowedEnvVars,
		DeniedEnvVars:                     c.DeniedEnvVars,
		AllowedEnvValues:                  c.AllowedEnvValues,
		AllowedImages:                     c.AllowedImages,
		AllowPrivileged:                   c.AllowPrivileged,
		AllowHostNetwork:                  c.AllowHostNetwork,
		AllowHostPID:                      c.AllowHostPID,
		AllowHostIPC:                      c.AllowHostIPC,
		AllowHostUserNS:                   c.AllowHostUserNS,
		AllowHostUTS:                      c.AllowHostUTS,
		AllowHostCgroupNS:                 c.AllowHostCgroupNS,
		AllowedBindMounts:                 c.AllowedBindMounts,
		AllowMountSourceMutation:          c.AllowMountSourceMutation,
		AllowAllDevices:                   c.AllowAllDevices,
		AllowedDevices:                    c.AllowedDevices,
		AllowedGroupAdd:                   c.AllowedGroupAdd,
		AllowedExtraHosts:                 c.AllowedExtraHosts,
		AllowedSecrets:                    c.AllowedSecrets,
		RestrictNamespaceSharing:          c.RestrictNamespaceSharing,
		AllowedNamespaceSharingContainers: c.AllowedNamespaceSharingContainers,
		DenyNamespacePathMode:             c.DenyNamespacePathMode,
		AllowAllCapabilities:              c.AllowAllCapabilities,
		AllowedCapabilities:               c.AllowedCapabilities,
		AllowedSeccompProfiles:            c.AllowedSeccompProfiles,
		DenyUnconfinedSeccomp:             c.DenyUnconfinedSeccomp,
		AllowedAppArmorProfiles:           c.AllowedAppArmorProfiles,
		DenyUnconfinedAppArmor:            c.DenyUnconfinedAppArmor,
		DenySelinuxDisable:                c.DenySelinuxDisable,
		DenySelinuxLabelOverride:          c.DenySelinuxLabelOverride,
		RequireNoNewPrivileges:            c.RequireNoNewPrivileges,
		RequireDropAllCapabilities:        c.RequireDropAllCapabilities,
		RequiredLabels:                    c.RequiredLabels,
		RequireNonRootUser:                c.RequireNonRootUser,
		RequireNumericUser:                c.RequireNumericUser,
		RequireReadonlyRootfs:             c.RequireReadonlyRootfs,
		RequireMemoryLimit:                c.RequireMemoryLimit,
		RequireMemorySwapLimit:            c.RequireMemorySwapLimit,
		MaxMemoryBytes:                    c.MaxMemoryBytes,
		MaxMemorySwapBytes:                c.MaxMemorySwapBytes,
		MaxPids:                           c.MaxPids,
		MaxNanoCPUs:                       c.MaxNanoCPUs,
		MaxLogBufferBytes:                 c.MaxLogBufferBytes,
		RequireCPULimit:                   c.RequireCPULimit,
		RequireCPULimitHard:               c.RequireCPULimitHard,
		RequirePidsLimit:                  c.RequirePidsLimit,
		AllowSysctls:                      c.AllowSysctls,
		ImageTrust:                        c.ImageTrust.toFilterOptions(),
		AllowSystemdMode:                  c.AllowSystemdMode,
		AllowCustomIDMappings:             c.AllowCustomIDMappings,
		AllowTmpfsPrivilegedOptions:       c.AllowTmpfsPrivilegedOptions,
		AllowLogPath:                      c.AllowLogPath,
		AllowedLogDrivers:                 c.AllowedLogDrivers,
		AllowedLogEndpointOptions:         c.AllowedLogEndpointOptions,
		AllowedBindPropagation:            c.AllowedBindPropagation,
		NetworkExposure:                   filter.NetworkExposureOptions{DenyPublishedPorts: c.DenyPublishedPorts, AllowedPortHostIPs: c.AllowedPortHostIPs, AllowedNetworks: c.AllowedNetworks},
		AllowedRuntimes:                   c.AllowedRuntimes,
		AllowDeviceCgroupRules:            c.AllowDeviceCgroupRules,
		AllowedDeviceCgroupRules:          c.AllowedDeviceCgroupRules,
		AllowDeviceRequests:               c.AllowDeviceRequests,
		AllowedGPUs:                       c.AllowedGPUs,
		AllowedCDIDevices:                 c.AllowedCDIDevices,
		DenyUnconfinedSystemPaths:         c.DenyUnconfinedSystemPaths,
		AllowUnifiedCgroupSettings:        c.AllowUnifiedCgroupSettings,
		AllowEnvHost:                      c.AllowEnvHost,
		AllowStorageOpts:                  c.AllowStorageOpts,
		DenyNegativeOomScoreAdj:           c.DenyNegativeOomScoreAdj,
		AllowRuntimeAnnotations:           c.AllowRuntimeAnnotations,
	}
}

func (c ImageTrustConfig) toFilterOptions() filter.ImageTrustOptions {
	var keys []filter.SigningKeyOptions
	if len(c.AllowedSigningKeys) > 0 {
		keys = make([]filter.SigningKeyOptions, 0, len(c.AllowedSigningKeys))
		for _, k := range c.AllowedSigningKeys {
			keys = append(keys, filter.SigningKeyOptions{PEM: k.PEM})
		}
	}
	var kl []filter.KeylessOptions
	if len(c.AllowedKeyless) > 0 {
		kl = make([]filter.KeylessOptions, 0, len(c.AllowedKeyless))
		for _, k := range c.AllowedKeyless {
			kl = append(kl, filter.KeylessOptions{
				Issuer:         k.Issuer,
				SubjectPattern: k.SubjectPattern,
			})
		}
	}
	return filter.ImageTrustOptions{
		Mode:                  c.Mode,
		AllowedSigningKeys:    keys,
		AllowedKeyless:        kl,
		RequireRekorInclusion: c.RequireRekorInclusion,
		VerifyTimeout:         c.VerifyTimeout,
		AllowAllRegistries:    c.AllowAllRegistries,
		AllowOfficial:         c.AllowOfficial,
		AllowedRegistries:     c.AllowedRegistries,
	}
}

func (c ExecRequestBodyConfig) ToFilterOptions() filter.ExecOptions {
	return filter.ExecOptions{
		AllowPrivileged:    c.AllowPrivileged,
		AllowRootUser:      c.AllowRootUser,
		AllowedUsers:       c.AllowedUsers,
		RequireNumericUser: c.RequireNumericUser,
		AllowedCommands:    c.AllowedCommands,
		AllowedEnvVars:     c.AllowedEnvVars,
		DeniedEnvVars:      c.DeniedEnvVars,
		AllowedEnvValues:   c.AllowedEnvValues,
	}
}

func (c ImagePullRequestBodyConfig) ToFilterOptions() filter.ImagePullOptions {
	return filter.ImagePullOptions{
		AllowImports:       c.AllowImports,
		AllowAllRegistries: c.AllowAllRegistries,
		AllowOfficial:      c.AllowOfficial,
		AllowedRegistries:  c.AllowedRegistries,
		AllowedPlatforms:   c.AllowedPlatforms,
	}
}

func (c ImagePushRequestBodyConfig) ToFilterOptions() filter.ImagePushOptions {
	var aliases map[string]string
	if len(c.RegistryAliases) > 0 {
		aliases = make(map[string]string, len(c.RegistryAliases))
		for _, alias := range c.RegistryAliases {
			// Validation refuses a repeated key; keeping the first is only a
			// guard for a config that skipped it.
			if _, dup := aliases[alias.From]; !dup {
				aliases[alias.From] = alias.To
			}
		}
	}
	return filter.ImagePushOptions{
		AllowedRegistries: c.AllowedRegistries,
		RegistryAliases:   aliases,
	}
}

func (c BuildRequestBodyConfig) ToFilterOptions() filter.BuildOptions {
	return filter.BuildOptions{
		AllowedPodmanControls: c.AllowedPodmanControls,
		AllowRemoteContext:    c.AllowRemoteContext,
		AllowHostNetwork:      c.AllowHostNetwork,
		AllowRunInstructions:  c.AllowRunInstructions,

		RestrictBaseImagesToImagePull: c.RestrictBaseImagesToImagePull,
	}
}

func (c ContainerUpdateRequestBodyConfig) ToFilterOptions() filter.ContainerUpdateOptions {
	return filter.ContainerUpdateOptions{
		AllowPrivileged:        c.AllowPrivileged,
		AllowAllDevices:        c.AllowAllDevices,
		AllowCapabilities:      c.AllowCapabilities,
		AllowResourceUpdates:   c.AllowResourceUpdates,
		AllowRestartPolicy:     c.AllowRestartPolicy,
		RequireMemoryLimit:     c.RequireMemoryLimit,
		RequireMemorySwapLimit: c.RequireMemorySwapLimit,
		MaxMemoryBytes:         c.MaxMemoryBytes,
		MaxMemorySwapBytes:     c.MaxMemorySwapBytes,
		MaxPids:                c.MaxPids,
		MaxNanoCPUs:            c.MaxNanoCPUs,
		RequireCPULimit:        c.RequireCPULimit,
		RequireCPULimitHard:    c.RequireCPULimitHard,
		RequirePidsLimit:       c.RequirePidsLimit,
	}
}

func (c ContainerArchiveRequestBodyConfig) ToFilterOptions() filter.ContainerArchiveOptions {
	return filter.ContainerArchiveOptions{
		AllowedPaths:       c.AllowedPaths,
		AllowSetID:         c.AllowSetID,
		AllowDeviceNodes:   c.AllowDeviceNodes,
		AllowEscapingLinks: c.AllowEscapingLinks,
	}
}

func (c ImageLoadRequestBodyConfig) ToFilterOptions() filter.ImageLoadOptions {
	return filter.ImageLoadOptions{
		AllowAllRegistries: c.AllowAllRegistries,
		AllowOfficial:      c.AllowOfficial,
		AllowedRegistries:  c.AllowedRegistries,
		AllowUntagged:      c.AllowUntagged,

		MaxBodyBytes:         c.MaxBodyBytes,
		MaxDecompressedBytes: c.MaxDecompressedBytes,
	}
}

func (c VolumeRequestBodyConfig) ToFilterOptions() filter.VolumeOptions {
	return filter.VolumeOptions{
		AllowCustomDrivers:        c.AllowCustomDrivers,
		AllowDriverOpts:           c.AllowDriverOpts,
		AllowClusterVolumeSecrets: c.AllowClusterVolumeSecrets,
		AllowClusterVolumeUpdates: c.AllowClusterVolumeUpdates,
	}
}

func (c NetworkRequestBodyConfig) ToFilterOptions() filter.NetworkOptions {
	return filter.NetworkOptions{
		AllowCustomDrivers:     c.AllowCustomDrivers,
		AllowSwarmScope:        c.AllowSwarmScope,
		AllowIngress:           c.AllowIngress,
		AllowAttachable:        c.AllowAttachable,
		AllowConfigOnly:        c.AllowConfigOnly,
		AllowConfigFrom:        c.AllowConfigFrom,
		AllowCustomIPAMDrivers: c.AllowCustomIPAMDrivers,
		AllowCustomIPAMConfig:  c.AllowCustomIPAMConfig,
		AllowIPAMOptions:       c.AllowIPAMOptions,
		AllowDriverOptions:     c.AllowDriverOptions,
		AllowEndpointConfig:    c.AllowEndpointConfig,
		AllowedSubnets:         c.AllowedSubnets,
		EndpointConfig:         c.EndpointConfig.ToFilterOptions(),
		AllowDisconnectForce:   c.AllowDisconnectForce,
		AllowDisableIPv4:       c.AllowDisableIPv4,
		AllowDNSServers:        c.AllowDNSServers,

		RequireInternalNetworks: c.RequireInternalNetworks,
	}
}

// ToFilterOptions converts the granular endpoint_config block (#186) into
// filter.EndpointConfigOptions. AllowAliases is inverted to DenyAliases: the
// filter package's zero value must preserve the historical unconditional-
// allow behavior for Aliases (DenyAliases false), while this config type's
// zero value must not silently deny Aliases either — it defaults true via
// config.Defaults() — so the two types intentionally use opposite polarity
// for this one field. See EndpointConfigRequestBodyConfig's doc comment.
func (c EndpointConfigRequestBodyConfig) ToFilterOptions() filter.EndpointConfigOptions {
	return filter.EndpointConfigOptions{
		AllowStaticAddressing: c.AllowStaticAddressing,
		AllowLinkLocalIPs:     c.AllowLinkLocalIPs,
		AllowMACPinning:       c.AllowMACPinning,
		AllowGwPriority:       c.AllowGwPriority,
		DenyAliases:           !c.AllowAliases,
	}
}

func (c SecretRequestBodyConfig) ToFilterOptions() filter.SecretOptions {
	return filter.SecretOptions{
		AllowCustomDrivers:   c.AllowCustomDrivers,
		AllowTemplateDrivers: c.AllowTemplateDrivers,
	}
}

func (c ConfigRequestBodyConfig) ToFilterOptions() filter.ConfigOptions {
	return filter.ConfigOptions{
		AllowCustomDrivers:   c.AllowCustomDrivers,
		AllowTemplateDrivers: c.AllowTemplateDrivers,
	}
}

func (c ServiceRequestBodyConfig) ToFilterOptions() filter.ServiceOptions {
	return filter.ServiceOptions{
		AllowedImages:              c.AllowedImages,
		AllowHostNetwork:           c.AllowHostNetwork,
		AllowedBindMounts:          c.AllowedBindMounts,
		AllowAllRegistries:         c.AllowAllRegistries,
		AllowOfficial:              c.AllowOfficial,
		AllowedRegistries:          c.AllowedRegistries,
		AllowAllCapabilities:       c.AllowAllCapabilities,
		AllowedCapabilities:        c.AllowedCapabilities,
		AllowSysctls:               c.AllowSysctls,
		RequireNonRootUser:         c.RequireNonRootUser,
		RequireNumericUser:         c.RequireNumericUser,
		RequireNoNewPrivileges:     c.RequireNoNewPrivileges,
		RequireReadonlyRootfs:      c.RequireReadonlyRootfs,
		RequireDropAllCapabilities: c.RequireDropAllCapabilities,
		DenyUnconfinedSeccomp:      c.DenyUnconfinedSeccomp,
		DenyCustomSeccompProfiles:  c.DenyCustomSeccompProfiles,
		DenyUnconfinedAppArmor:     c.DenyUnconfinedAppArmor,
		DenySelinuxDisable:         c.DenySelinuxDisable,
		DenySelinuxLabelOverride:   c.DenySelinuxLabelOverride,
		ImageTrust:                 c.ImageTrust.toFilterOptions(),
		MaxMemoryBytes:             c.MaxMemoryBytes,
		MaxPids:                    c.MaxPids,
		MaxNanoCPUs:                c.MaxNanoCPUs,
		MaxLogBufferBytes:          c.MaxLogBufferBytes,
		RequireCPULimit:            c.RequireCPULimit,
		RequireCPULimitHard:        c.RequireCPULimitHard,
		AllowedLogDrivers:          c.AllowedLogDrivers,
		AllowedLogEndpointOptions:  c.AllowedLogEndpointOptions,
		AllowedBindPropagation:     c.AllowedBindPropagation,
		NetworkExposure:            filter.NetworkExposureOptions{DenyPublishedPorts: c.DenyPublishedPorts, AllowedPortHostIPs: c.AllowedPortHostIPs, AllowedNetworks: c.AllowedNetworks},
	}
}

func (c SwarmRequestBodyConfig) ToFilterOptions() filter.SwarmOptions {
	return filter.SwarmOptions{
		AllowForceNewCluster:          c.AllowForceNewCluster,
		AllowExternalCA:               c.AllowExternalCA,
		AllowedJoinRemoteAddrs:        c.AllowedJoinRemoteAddrs,
		AllowTokenRotation:            c.AllowTokenRotation,
		AllowManagerUnlockKeyRotation: c.AllowManagerUnlockKeyRotation,
		AllowAutoLockManagers:         c.AllowAutoLockManagers,
		AllowSigningCAUpdate:          c.AllowSigningCAUpdate,
		AllowUnlock:                   c.AllowUnlock,
		AllowDefaultAddrPool:          c.AllowDefaultAddrPool,
		AllowedListenAddrs:            c.AllowedListenAddrs,
		AllowedAdvertiseAddrs:         c.AllowedAdvertiseAddrs,
		AllowedDataPathAddrs:          c.AllowedDataPathAddrs,
		AllowedDataPathPorts:          c.AllowedDataPathPorts,
	}
}

func (c NodeRequestBodyConfig) ToFilterOptions() filter.NodeOptions {
	return filter.NodeOptions{
		AllowNameChange:         c.AllowNameChange,
		AllowRoleChange:         c.AllowRoleChange,
		AllowAvailabilityChange: c.AllowAvailabilityChange,
		AllowLabelMutation:      c.AllowLabelMutation,
		AllowedLabelKeys:        c.AllowedLabelKeys,
	}
}

func (c PluginRequestBodyConfig) ToFilterOptions() filter.PluginOptions {
	return filter.PluginOptions{
		AllowHostNetwork:      c.AllowHostNetwork,
		AllowHostIPC:          c.AllowHostIPC,
		AllowHostPID:          c.AllowHostPID,
		AllowAllDevices:       c.AllowAllDevices,
		AllowedBindMounts:     c.AllowedBindMounts,
		AllowedDevices:        c.AllowedDevices,
		AllowAllCapabilities:  c.AllowAllCapabilities,
		AllowedCapabilities:   c.AllowedCapabilities,
		AllowAllRegistries:    c.AllowAllRegistries,
		AllowOfficial:         c.AllowOfficial,
		AllowedRegistries:     c.AllowedRegistries,
		AllowedSetEnvPrefixes: c.AllowedSetEnvPrefixes,
	}
}

// ToFilterOptions converts the mutations config block into filter.MutationOptions.
// Unlike RequestBodyConfig.ToFilterOptions, this carries global state (see
// MutationsConfig's doc comment: mutations are not part of clients.profiles),
// so cmd/serve.go attaches the result to filter.Options.Mutation directly
// rather than through PolicyConfig.
func (c MutationsConfig) ToFilterOptions() filter.MutationOptions {
	if len(c.Rules) == 0 {
		return filter.MutationOptions{}
	}
	rules := make([]filter.MutationRuleOptions, 0, len(c.Rules))
	for _, r := range c.Rules {
		opt := filter.MutationRuleOptions{
			ID:       r.ID,
			Mode:     r.Mode,
			Surfaces: r.Surfaces,
		}
		if r.InjectLabels != nil {
			opt.InjectLabels = &filter.InjectLabelsMutationOptions{Labels: r.InjectLabels.Labels}
		}
		if r.RemapImage != nil {
			// Validation (validateMutationRemapImage) accepts match case-
			// insensitively (lowercasing before comparing against
			// "exact"/"prefix"), but does not write the canonical form back
			// onto rule.RemapImage.Match. Normalize here too, rather than
			// relying solely on filter.newMutationEngine's own
			// ToLower(TrimSpace(...)) of this same field, so this package's
			// output is already canonical independent of that internal
			// detail of a different package.
			opt.RemapImage = &filter.ImageRemapMutationOptions{
				Match: strings.ToLower(strings.TrimSpace(r.RemapImage.Match)),
				From:  r.RemapImage.From,
				To:    r.RemapImage.To,
			}
		}
		if r.RemapBindSource != nil {
			opt.RemapBindSource = &filter.BindSourceRemapMutationOptions{
				From: r.RemapBindSource.From,
				To:   r.RemapBindSource.To,
			}
		}
		if r.SetContainerFields != nil {
			opt.SetContainerFields = r.SetContainerFields.toFilterOptions()
		}
		rules = append(rules, opt)
	}
	return filter.MutationOptions{Rules: rules}
}

func (c ContainerFieldsMutationConfig) toFilterOptions() *filter.ContainerFieldsMutationOptions {
	opts := &filter.ContainerFieldsMutationOptions{
		User:         c.User,
		NetworkMode:  c.NetworkMode,
		SecurityOpt:  c.SecurityOpt,
		CgroupParent: c.CgroupParent,
	}
	if c.RestartPolicy != nil {
		opts.RestartPolicy = &filter.RestartPolicyMutationOptions{
			Name:              c.RestartPolicy.Name,
			MaximumRetryCount: c.RestartPolicy.MaximumRetryCount,
		}
	}
	if c.LogConfig != nil {
		opts.LogConfig = &filter.LogConfigMutationOptions{Type: c.LogConfig.Type, Config: c.LogConfig.Config}
	}
	return opts
}

// toFilterAllowedDeviceRequests converts config AllowedDeviceRequest slices to
// the filter package's AllowedDeviceRequestEntry type. Returns nil when the
// input is empty so reflect.DeepEqual comparisons against zero-value structs
// remain correct.
func toFilterAllowedDeviceRequests(entries []AllowedDeviceRequest) []filter.AllowedDeviceRequestEntry {
	if len(entries) == 0 {
		return nil
	}
	out := make([]filter.AllowedDeviceRequestEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, filter.AllowedDeviceRequestEntry{
			Driver:              e.Driver,
			AllowedCapabilities: e.AllowedCapabilities,
			MaxCount:            e.MaxCount,
			DeviceIDs:           e.DeviceIDs,
			Count:               e.Count,
			Options:             e.Options,
			AllowEmptyDriver:    e.AllowEmptyDriver,
		})
	}
	return out
}

// ToFilter converts a rule's over_limit block. A nil block stays nil.
func (c *OverLimitConfig) ToFilter() *filter.OverLimit {
	if c == nil {
		return nil
	}
	number := func(n *int64) int64 {
		if n == nil {
			return 0
		}
		return *n
	}
	return &filter.OverLimit{
		AllowedCapabilities: c.AllowedCapabilities,
		AllowedImages:       c.AllowedImages,
		MaxMemoryBytes:      number(c.MaxMemoryBytes),
		MaxMemorySwapBytes:  number(c.MaxMemorySwapBytes),
		MaxPids:             number(c.MaxPids),
		MaxNanoCPUs:         number(c.MaxNanoCPUs),
	}
}
