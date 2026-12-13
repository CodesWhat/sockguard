package filter

import (
	"encoding/json"
	"testing"
)

// evalCompat and evalLibpod run the dims an inspector runs for the host-access
// group against a hand-built intent.
func evalCompat(p containerCreatePolicy, set func(it *createIntent)) string {
	it := acquireCreateIntent()
	defer releaseCreateIntent(it)
	it.Shape = createShapeCompat
	set(it)
	policy := fromCompatPolicy(&p)
	reason, _ := evaluate(it, &policy, append(append([]createDim{}, compatHostAccessDims...), compatHostUTSDims...))
	return reason
}

func evalLibpod(p libpodContainerCreatePolicy, set func(it *createIntent)) string {
	it := acquireCreateIntent()
	defer releaseCreateIntent(it)
	it.Shape = createShapeLibpod
	set(it)
	policy := fromLibpodPolicy(&p)
	reason, _ := evaluate(it, &policy, append(append([]createDim{}, libpodHostAccessDims...), libpodPodJoinDims...))
	return reason
}

func TestEvaluateCompatHostAccess(t *testing.T) {
	cgroupV1 := func() bool { return true }
	tests := []struct {
		name string
		p    containerCreatePolicy
		set  func(it *createIntent)
		want string
	}{
		{"allowed", containerCreatePolicy{}, func(it *createIntent) {}, ""},
		{"privileged", containerCreatePolicy{}, func(it *createIntent) { it.Privileged = true }, "container create denied: privileged containers are not allowed"},
		{"host uts is never opened", containerCreatePolicy{allowHostNetwork: true}, func(it *createIntent) { it.NS[createNSUTS].Mode = nsHost }, "container create denied: host UTS mode is not allowed"},
		{"host cgroup", containerCreatePolicy{}, func(it *createIntent) { it.NS[createNSCgroup].Mode = nsHost }, "container create denied: host cgroup namespace mode is not allowed"},
		{"cgroup v1 opt-in opens host cgroup", containerCreatePolicy{allowHostCgroupNSOnCgroupV1: true, upstreamCgroupV1Func: cgroupV1}, func(it *createIntent) { it.NS[createNSCgroup].Mode = nsHost }, ""},
		{"cgroup v1 opt-in does not open a cgroup path", containerCreatePolicy{allowHostCgroupNSOnCgroupV1: true, upstreamCgroupV1: true}, func(it *createIntent) { it.NS[createNSCgroup].Mode = nsPath }, "container create denied: cgroup namespace joined by path is not allowed"},
		{"unknown modes pass to the daemon", containerCreatePolicy{}, func(it *createIntent) { it.NS[createNSPID].Mode = nsUnknown; it.NS[createNSPID].Raw = "bogus" }, ""},
		{"net path denied once the gate is closed", containerCreatePolicy{}, func(it *createIntent) { it.NS[createNSNet].Mode = nsPath }, "container create denied: network namespace joined by path is not allowed"},
		{"net path mode denied with the gate open", containerCreatePolicy{allowHostNetwork: true, denyNamespacePathMode: true}, func(it *createIntent) { it.NS[createNSNet].Mode = nsPath }, "container create denied: ns: namespace path mode is not allowed"},
		{"sharing refuses a container join", containerCreatePolicy{restrictNamespaceSharing: true}, func(it *createIntent) { it.NS[createNSIPC] = nsIntent{Mode: nsContainer, Ref: "a"} }, "container create denied: IPC namespace sharing with another container is not allowed"},
		{"sharing target named path is a target", containerCreatePolicy{restrictNamespaceSharing: true, allowedNamespaceSharingContainers: []string{"x"}}, func(it *createIntent) { it.NS[createNSIPC] = nsIntent{Mode: nsContainer, Ref: "path"} }, `container create denied: namespace-sharing target "path" is not in the allowed list`},
		{"sharing order is net, PID, IPC, UTS, user", containerCreatePolicy{restrictNamespaceSharing: true}, func(it *createIntent) {
			it.NS[createNSUser] = nsIntent{Mode: nsContainer, Ref: "a"}
			it.NS[createNSUTS] = nsIntent{Mode: nsContainer, Ref: "a"}
		}, "container create denied: UTS namespace sharing with another container is not allowed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := evalCompat(tt.p, tt.set); got != tt.want {
				t.Fatalf("reason = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestEvaluateLibpodHostAccess(t *testing.T) {
	tests := []struct {
		name string
		p    libpodContainerCreatePolicy
		set  func(it *createIntent)
		want string
	}{
		{"allowed", libpodContainerCreatePolicy{}, func(it *createIntent) {}, ""},
		{"privileged", libpodContainerCreatePolicy{}, func(it *createIntent) { it.Privileged = true }, "libpod container create denied: privileged containers are not allowed"},
		{"host uts follows allow_host_uts", libpodContainerCreatePolicy{allowHostUTS: true}, func(it *createIntent) { it.NS[createNSUTS].Mode = nsHost }, ""},
		{"host uts denied by default", libpodContainerCreatePolicy{}, func(it *createIntent) { it.NS[createNSUTS].Mode = nsHost }, "libpod container create denied: host UTS namespace is not allowed"},
		{"path denied while the gate is closed", libpodContainerCreatePolicy{}, func(it *createIntent) { it.NS[createNSUser].Mode = nsPath }, "libpod container create denied: user namespace joined by path is not allowed"},
		{"path passes once the gate opens", libpodContainerCreatePolicy{allowHostUserNS: true}, func(it *createIntent) { it.NS[createNSUser].Mode = nsPath }, ""},
		{"unrecognized mode read as spelled", libpodContainerCreatePolicy{}, func(it *createIntent) { it.NS[createNSNet] = nsIntent{Mode: nsContainer, Ref: "a", Raw: " Container "} }, `libpod container create denied: network namespace mode " Container " is not recognized`},
		{"unrecognized mode passes with the gate open", libpodContainerCreatePolicy{allowHostNetwork: true}, func(it *createIntent) { it.NS[createNSNet] = nsIntent{Mode: nsUnknown, Raw: "bogus"} }, ""},
		{"gate order is per namespace", libpodContainerCreatePolicy{}, func(it *createIntent) {
			it.NS[createNSNet] = nsIntent{Mode: nsUnknown, Raw: "bogus"}
			it.NS[createNSPID].Mode = nsHost
		}, `libpod container create denied: network namespace mode "bogus" is not recognized`},
		{"sharing order is net, PID, IPC, user, UTS", libpodContainerCreatePolicy{restrictNamespaceSharing: true}, func(it *createIntent) {
			it.NS[createNSUTS] = nsIntent{Mode: nsContainer, Ref: "a", Raw: "container"}
			it.NS[createNSUser] = nsIntent{Mode: nsContainer, Ref: "a", Raw: "container"}
		}, "libpod container create denied: user namespace sharing with another container is not allowed"},
		{"pod join restricted", libpodContainerCreatePolicy{restrictNamespaceSharing: true}, func(it *createIntent) { it.PodJoin = "p" }, "libpod container create denied: joining a pod is not allowed while namespace sharing is restricted"},
		{"pod join unrestricted", libpodContainerCreatePolicy{}, func(it *createIntent) { it.PodJoin = "p" }, ""},
		{"blank pod join passes", libpodContainerCreatePolicy{restrictNamespaceSharing: true}, func(it *createIntent) { it.PodJoin = "  " }, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := evalLibpod(tt.p, tt.set); got != tt.want {
				t.Fatalf("reason = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestEvaluateWorkloadDims(t *testing.T) {
	compat := func(p containerCreatePolicy, set func(it *createIntent)) string {
		it := acquireCreateIntent()
		defer releaseCreateIntent(it)
		it.Shape = createShapeCompat
		set(it)
		policy := fromCompatPolicy(&p)
		reason, _ := evaluate(it, &policy, append(append(append([]createDim{}, launchImageDims...), sysctlsDims...), dimUser, dimReadonlyRoot))
		return reason
	}
	libpod := func(p libpodContainerCreatePolicy, set func(it *createIntent)) string {
		it := acquireCreateIntent()
		defer releaseCreateIntent(it)
		it.Shape = createShapeLibpod
		set(it)
		policy := fromLibpodPolicy(&p)
		reason, _ := evaluate(it, &policy, append(append(append([]createDim{}, launchImageDims...), sysctlsDims...), dimUser, dimReadonlyRoot))
		return reason
	}
	images := newCreateImageAllowlist([]string{"alpine"})
	cmds := newCreateLaunchPolicy([][]string{{"echo"}}, nil, nil, nil, nil)
	envs := newCreateLaunchPolicy(nil, nil, []string{"A"}, nil, nil)
	sysctls := func(it *createIntent) { it.Scalars.Sysctls = map[string]string{"a": "b"} }

	tests := []struct {
		name string
		got  string
		want string
	}{
		{"compat image", compat(containerCreatePolicy{allowedImages: images}, func(it *createIntent) { it.Image = "x" }), `container create denied: image "x" is not allowlisted`},
		{"libpod image", libpod(libpodContainerCreatePolicy{allowedImages: images}, func(it *createIntent) { it.Image = "x" }), `libpod container create denied: image "x" is not allowlisted`},
		{"compat command", compat(containerCreatePolicy{launch: cmds}, func(it *createIntent) { it.Launch.Cmd = []string{"ls"} }), "container create denied: command must be explicitly allowlisted"},
		{"compat healthcheck field", compat(containerCreatePolicy{launch: cmds}, func(it *createIntent) {
			it.Launch.Cmd = []string{"echo"}
			it.Launch.Health[0] = []string{"CMD-SHELL", "x"}
		}), "container create denied: Healthcheck command must be explicitly allowlisted in allowed_commands (exec form only)"},
		{"libpod startup healthcheck field", libpod(libpodContainerCreatePolicy{launch: cmds}, func(it *createIntent) {
			it.Launch.Cmd = []string{"echo"}
			it.Launch.Health[1] = []string{"CMD-SHELL", "x"}
		}), "libpod container create denied: startupHealthConfig command must be explicitly allowlisted in allowed_commands (exec form only)"},
		{"libpod env host with an env restriction", libpod(libpodContainerCreatePolicy{launch: envs}, func(it *createIntent) { it.Launch.HostEnvSources.EnvHost = true }), "libpod container create denied: environment policy forbids env_host, httpproxy, secret_env and envmerge"},
		{"libpod env host without one", libpod(libpodContainerCreatePolicy{}, func(it *createIntent) { it.Launch.HostEnvSources.EnvHost = true }), ""},
		{"compat sysctls", compat(containerCreatePolicy{}, sysctls), "container create denied: setting sysctls is not allowed"},
		{"libpod sysctls allowed", libpod(libpodContainerCreatePolicy{allowSysctls: true}, sysctls), ""},
		{"compat non-root", compat(containerCreatePolicy{requireNonRootUser: true}, func(it *createIntent) { it.User = "root" }), "container create denied: non-root user is required (set Config.User to a non-zero UID or non-root username)"},
		{"libpod non-root", libpod(libpodContainerCreatePolicy{requireNonRootUser: true}, func(it *createIntent) {}), "libpod container create denied: non-root user is required (set User to a non-zero UID or non-root username)"},
		{"compat numeric", compat(containerCreatePolicy{requireNonRootUser: true, requireNumericUser: true}, func(it *createIntent) { it.User = "app" }), "container create denied: Config.User must be a numeric uid[:gid] when require_numeric_user is set"},
		{"libpod numeric", libpod(libpodContainerCreatePolicy{requireNonRootUser: true, requireNumericUser: true}, func(it *createIntent) { it.User = "app" }), "libpod container create denied: User must be a numeric uid[:gid] when require_numeric_user is set"},
		{"numeric needs non-root", compat(containerCreatePolicy{requireNumericUser: true}, func(it *createIntent) { it.User = "app" }), ""},
		{"compat read-only", compat(containerCreatePolicy{requireReadonlyRootfs: true}, func(it *createIntent) {}), "container create denied: read-only root filesystem is required (set HostConfig.ReadonlyRootfs to true)"},
		{"libpod read-only", libpod(libpodContainerCreatePolicy{requireReadonlyRootfs: true}, func(it *createIntent) {}), "libpod container create denied: read-only root filesystem is required (set read_only_filesystem to true)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Fatalf("reason = %q, want %q", tt.got, tt.want)
			}
		})
	}
}

func TestEvaluateConfinementDims(t *testing.T) {
	compat := func(p containerCreatePolicy, req containerCreateRequest) string {
		it := acquireCreateIntent()
		defer releaseCreateIntent(it)
		lowerCompatWorkload(&req, it)
		lowerCompatConfinement(&req, it)
		policy := fromCompatPolicy(&p)
		reason, _ := evaluate(it, &policy, compatConfinementDims)
		return reason
	}
	libpod := func(p libpodContainerCreatePolicy, req libpodContainerCreateRequest) string {
		it := acquireCreateIntent()
		defer releaseCreateIntent(it)
		lowerLibpodWorkload(&req, it)
		lowerLibpodConfinement(&req, it)
		policy := fromLibpodPolicy(&p)
		reason, _ := evaluate(it, &policy, libpodConfinementDims)
		return reason
	}
	secOpt := func(opts ...string) containerCreateRequest {
		return containerCreateRequest{HostConfig: containerCreateHostConfig{SecurityOpt: opts}}
	}
	strict := containerCreatePolicy{
		denyUnconfinedSeccomp:    true,
		denyUnconfinedAppArmor:   true,
		denySelinuxDisable:       true,
		denySelinuxLabelOverride: true,
	}
	emptyPaths := &[]string{}

	tests := []struct {
		name string
		got  string
		want string
	}{
		{"compat first SecurityOpt entry wins, label before seccomp", compat(strict, secOpt("label=type:spc_t", "seccomp=unconfined")), `container create denied: selinux label override "type:spc_t" is not allowed (set deny_selinux_label_override: false to permit)`},
		{"compat first SecurityOpt entry wins, seccomp before label", compat(strict, secOpt("seccomp=unconfined", "label=type:spc_t")), "container create denied: unconfined seccomp profile is not allowed"},
		{"compat writable-cgroups ahead of a later deny", compat(strict, secOpt("writable-cgroups", "seccomp=unconfined")), "container create denied: writable-cgroups security option is not allowed"},
		{"compat writable-cgroups=false passes", compat(containerCreatePolicy{}, secOpt("writable-cgroups=false")), ""},
		{"compat inline seccomp", compat(strict, secOpt(`seccomp={"defaultAction":"SCMP_ACT_ALLOW"}`)), "container create denied: an inline seccomp profile is not allowed while deny_unconfined_seccomp is set"},
		{"compat seccomp list", compat(containerCreatePolicy{allowedSeccompProfiles: []string{"a"}}, secOpt("seccomp=b")), `container create denied: seccomp profile "b" is not in the allowed list`},
		{"compat seccomp required", compat(containerCreatePolicy{allowedSeccompProfiles: []string{"a"}}, secOpt()), "container create denied: a seccomp profile is required (set HostConfig.SecurityOpt to include seccomp=<profile>)"},
		{"compat seccomp default listed", compat(containerCreatePolicy{allowedSeccompProfiles: []string{"default"}}, secOpt()), ""},
		{"compat apparmor required", compat(containerCreatePolicy{allowedAppArmorProfiles: []string{"a"}}, secOpt()), "container create denied: an apparmor profile is required (set HostConfig.SecurityOpt to include apparmor=<profile>)"},
		{"compat apparmor docker-default listed", compat(containerCreatePolicy{allowedAppArmorProfiles: []string{"docker-default"}}, secOpt()), ""},
		{"compat selinux disable allowed through", compat(containerCreatePolicy{denySelinuxLabelOverride: true}, secOpt("label=disable")), ""},
		{"compat selinux disable denied", compat(strict, secOpt("label:disable")), "container create denied: label=disable (SELinux disable) is not allowed"},
		{"compat systempaths entry", compat(containerCreatePolicy{denyUnconfinedSystemPaths: true}, secOpt("systempaths=unconfined")), "container create denied: systempaths=unconfined is not allowed"},
		{"compat masked paths", compat(containerCreatePolicy{denyUnconfinedSystemPaths: true}, containerCreateRequest{HostConfig: containerCreateHostConfig{MaskedPaths: emptyPaths}}), "container create denied: overriding MaskedPaths/ReadonlyPaths (systempaths=unconfined equivalent) is not allowed"},
		{"compat paths gate off", compat(containerCreatePolicy{}, containerCreateRequest{HostConfig: containerCreateHostConfig{ReadonlyPaths: emptyPaths}}), ""},
		{"compat cap add", compat(containerCreatePolicy{}, containerCreateRequest{HostConfig: containerCreateHostConfig{CapAdd: []string{"NET_ADMIN"}}}), `container create denied: capability "NET_ADMIN" is not in the allowed list`},
		{"compat no-new-privileges", compat(containerCreatePolicy{requireNoNewPrivileges: true}, secOpt("no-new-privileges:false")), `container create denied: no-new-privileges is required (set HostConfig.SecurityOpt to include "no-new-privileges:true")`},
		{"compat cap drop", compat(containerCreatePolicy{requireDropAllCapabilities: true}, containerCreateRequest{HostConfig: containerCreateHostConfig{CapDrop: []string{"NET_RAW"}}}), `container create denied: HostConfig.CapDrop must include "ALL"`},
		{"libpod inline only skips the path gate", libpod(libpodContainerCreatePolicy{allowedSeccompProfiles: []string{"x"}}, libpodContainerCreateRequest{SeccompProfile: "x"}), ""},
		{"libpod inline refused", libpod(libpodContainerCreatePolicy{denyUnconfinedSeccomp: true}, libpodContainerCreateRequest{SeccompProfile: "{}"}), "libpod container create denied: an inline seccomp profile (seccomp_profile) is not allowed while deny_unconfined_seccomp is set"},
		{"libpod inline not listed", libpod(libpodContainerCreatePolicy{allowedSeccompProfiles: []string{"x"}}, libpodContainerCreateRequest{SeccompProfile: "y"}), "libpod container create denied: an inline seccomp profile (seccomp_profile) is not in the allowed list"},
		{"libpod inline with a path still gates the path", libpod(libpodContainerCreatePolicy{allowedSeccompProfiles: []string{"x"}}, libpodContainerCreateRequest{SeccompProfile: "x", SeccompProfilePath: "p"}), `libpod container create denied: seccomp profile "p" is not in the allowed list`},
		{"seccomp_policy deny allowlist ximage", libpod(libpodContainerCreatePolicy{allowedSeccompProfiles: []string{"default"}}, libpodContainerCreateRequest{SeccompPolicy: "image"}), `libpod container create denied: seccomp_policy "image" takes the seccomp profile from an image label, which the seccomp profile restrictions cannot check (use "default")`},
		{"seccomp_policy deny unconfined gate ximage", libpod(libpodContainerCreatePolicy{denyUnconfinedSeccomp: true}, libpodContainerCreateRequest{SeccompPolicy: "image"}), `libpod container create denied: seccomp_policy "image" takes the seccomp profile from an image label, which the seccomp profile restrictions cannot check (use "default")`},
		{"seccomp_policy deny allowlist x IMAGE ", libpod(libpodContainerCreatePolicy{allowedSeccompProfiles: []string{"default"}}, libpodContainerCreateRequest{SeccompPolicy: " IMAGE "}), `libpod container create denied: seccomp_policy "image" takes the seccomp profile from an image label, which the seccomp profile restrictions cannot check (use "default")`},
		{"seccomp_policy deny unconfined gate x IMAGE ", libpod(libpodContainerCreatePolicy{denyUnconfinedSeccomp: true}, libpodContainerCreateRequest{SeccompPolicy: " IMAGE "}), `libpod container create denied: seccomp_policy "image" takes the seccomp profile from an image label, which the seccomp profile restrictions cannot check (use "default")`},
		{"seccomp_policy deny allowlist xImage", libpod(libpodContainerCreatePolicy{allowedSeccompProfiles: []string{"default"}}, libpodContainerCreateRequest{SeccompPolicy: "Image"}), `libpod container create denied: seccomp_policy "image" takes the seccomp profile from an image label, which the seccomp profile restrictions cannot check (use "default")`},
		{"seccomp_policy deny unconfined gate xImage", libpod(libpodContainerCreatePolicy{denyUnconfinedSeccomp: true}, libpodContainerCreateRequest{SeccompPolicy: "Image"}), `libpod container create denied: seccomp_policy "image" takes the seccomp profile from an image label, which the seccomp profile restrictions cannot check (use "default")`},
		{"seccomp_policy allow allowlist x", libpod(libpodContainerCreatePolicy{allowedSeccompProfiles: []string{"default"}}, libpodContainerCreateRequest{SeccompPolicy: ""}), ""},
		{"seccomp_policy allow unconfined gate x", libpod(libpodContainerCreatePolicy{denyUnconfinedSeccomp: true}, libpodContainerCreateRequest{SeccompPolicy: ""}), ""},
		{"seccomp_policy allow allowlist xdefault", libpod(libpodContainerCreatePolicy{allowedSeccompProfiles: []string{"default"}}, libpodContainerCreateRequest{SeccompPolicy: "default"}), ""},
		{"seccomp_policy allow unconfined gate xdefault", libpod(libpodContainerCreatePolicy{denyUnconfinedSeccomp: true}, libpodContainerCreateRequest{SeccompPolicy: "default"}), ""},
		{"seccomp_policy allow allowlist x DEFAULT ", libpod(libpodContainerCreatePolicy{allowedSeccompProfiles: []string{"default"}}, libpodContainerCreateRequest{SeccompPolicy: " DEFAULT "}), ""},
		{"seccomp_policy allow unconfined gate x DEFAULT ", libpod(libpodContainerCreatePolicy{denyUnconfinedSeccomp: true}, libpodContainerCreateRequest{SeccompPolicy: " DEFAULT "}), ""},
		{"seccomp_policy image without a restriction", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{SeccompPolicy: "image"}), ""},
		{"libpod seccomp default sentinel", libpod(libpodContainerCreatePolicy{allowedSeccompProfiles: []string{"a"}}, libpodContainerCreateRequest{}), `libpod container create denied: seccomp profile "default" is not in the allowed list`},
		{"libpod apparmor default sentinel", libpod(libpodContainerCreatePolicy{allowedAppArmorProfiles: []string{"a"}}, libpodContainerCreateRequest{}), `libpod container create denied: apparmor profile "default" is not in the allowed list`},
		{"libpod apparmor unconfined", libpod(libpodContainerCreatePolicy{denyUnconfinedAppArmor: true}, libpodContainerCreateRequest{ApparmorProfile: " unconfined "}), "libpod container create denied: unconfined apparmor profile is not allowed"},
		{"libpod selinux disable", libpod(libpodContainerCreatePolicy{denySelinuxDisable: true}, libpodContainerCreateRequest{SelinuxOpts: []string{" disable"}}), "libpod container create denied: selinux disable is not allowed"},
		{"libpod selinux nested", libpod(libpodContainerCreatePolicy{denySelinuxLabelOverride: true}, libpodContainerCreateRequest{LabelNested: true}), `libpod container create denied: selinux label override "nested" is not allowed (set deny_selinux_label_override: false to permit)`},
		{"libpod selinux blank entry passes", libpod(libpodContainerCreatePolicy{denySelinuxLabelOverride: true}, libpodContainerCreateRequest{SelinuxOpts: []string{"  "}}), ""},
		{"libpod no-new-privileges", libpod(libpodContainerCreatePolicy{requireNoNewPrivileges: true}, libpodContainerCreateRequest{}), "libpod container create denied: no-new-privileges is required (set no_new_privileges to true)"},
		{"libpod cap drop", libpod(libpodContainerCreatePolicy{requireDropAllCapabilities: true}, libpodContainerCreateRequest{}), `libpod container create denied: cap_drop must include "ALL"`},
		{"libpod cap add", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{CapAdd: []string{"SYS_ADMIN"}}), `libpod container create denied: capability "SYS_ADMIN" is not in the allowed list`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Fatalf("reason = %q, want %q", tt.got, tt.want)
			}
		})
	}

	// Unmask is the libpod system paths gate and runs on its own.
	it := acquireCreateIntent()
	defer releaseCreateIntent(it)
	req := libpodContainerCreateRequest{Unmask: []string{"ALL"}}
	lowerLibpodConfinement(&req, it)
	policy := fromLibpodPolicy(&libpodContainerCreatePolicy{denyUnconfinedSystemPaths: true})
	const want = "libpod container create denied: unmask (systempaths=unconfined equivalent) is not allowed"
	if got, _ := evaluate(it, &policy, []createDim{dimSystemPaths}); got != want {
		t.Fatalf("unmask reason = %q, want %q", got, want)
	}
}

func TestEvaluateDeviceDims(t *testing.T) {
	compat := func(p containerCreatePolicy, hc containerCreateHostConfig) string {
		it := acquireCreateIntent()
		defer releaseCreateIntent(it)
		req := containerCreateRequest{HostConfig: hc}
		lowerCompatDevices(&req, it)
		policy := fromCompatPolicy(&p)
		reason, _ := evaluate(it, &policy, compatDeviceDims)
		return reason
	}
	libpod := func(p libpodContainerCreatePolicy, req libpodContainerCreateRequest) string {
		it := acquireCreateIntent()
		defer releaseCreateIntent(it)
		lowerLibpodDeviceAccess(&req, it)
		policy := fromLibpodPolicy(&p)
		var dims []createDim
		dims = append(dims, libpodDeviceDims...)
		dims = append(dims, libpodDeviceRuleDims...)
		reason, _ := evaluate(it, &policy, dims)
		return reason
	}
	major := int64(10)
	cdi := "vendor.com/gpu=0"
	allowDev := []string{"/dev/null"}
	cgroupRule := func(minor int64) libpodDeviceCgroupRule {
		return libpodDeviceCgroupRule{Type: "c", Major: &major, Minor: &minor, Access: "rwm"}
	}

	tests := []struct {
		name string
		got  string
		want string
	}{
		{"compat device trimmed in the reason", compat(containerCreatePolicy{}, containerCreateHostConfig{Devices: []containerCreateDevice{{PathOnHost: " /dev/x "}}}), `container create denied: device "/dev/x" is not allowlisted`},
		{"compat device allowed", compat(containerCreatePolicy{allowedDevices: allowDev}, containerCreateHostConfig{Devices: []containerCreateDevice{{PathOnHost: "/dev/null"}}}), ""},
		{"compat allow_all_devices", compat(containerCreatePolicy{allowAllDevices: true}, containerCreateHostConfig{Devices: []containerCreateDevice{{PathOnHost: "/dev/x"}}}), ""},
		{"compat requests refused by default", compat(containerCreatePolicy{}, containerCreateHostConfig{DeviceRequests: []dockerDeviceRequest{{Driver: "nvidia"}}}), "container create denied: device requests are not allowed"},
		{"compat requests granted", compat(containerCreatePolicy{allowDeviceRequests: true}, containerCreateHostConfig{DeviceRequests: []dockerDeviceRequest{{Driver: "nvidia"}}}), ""},
		{"compat CDI request is not opened by allow_device_requests", compat(containerCreatePolicy{allowDeviceRequests: true}, containerCreateHostConfig{DeviceRequests: []dockerDeviceRequest{{Driver: "cdi", DeviceIDs: []string{"/dev/x"}}}}), `container create denied: CDI device "/dev/x" is not allowlisted`},
		{"compat CDI qualified name is a request", compat(containerCreatePolicy{allowDeviceRequests: true}, containerCreateHostConfig{DeviceRequests: []dockerDeviceRequest{{Driver: "cdi", DeviceIDs: []string{cdi}}}}), ""},
		{"compat empty driver", compat(containerCreatePolicy{allowedDeviceRequests: []allowedDeviceRequestEntry{{driver: "nvidia"}}}, containerCreateHostConfig{DeviceRequests: []dockerDeviceRequest{{}}}), "container create denied: device request 0 has an empty Driver field"},
		{"compat cgroup rules refused", compat(containerCreatePolicy{}, containerCreateHostConfig{DeviceCgroupRules: []string{"c 1:3 rwm"}}), "container create denied: device cgroup rules are not allowed"},
		{"compat cgroup rule malformed", compat(containerCreatePolicy{allowedDeviceCgroupRules: []string{"c 1:3 rwm"}}, containerCreateHostConfig{DeviceCgroupRules: []string{"bogus"}}), `container create denied: device cgroup rule "bogus" is malformed`},
		{"compat cgroup rule not listed", compat(containerCreatePolicy{allowedDeviceCgroupRules: []string{"c 1:3 rwm"}}, containerCreateHostConfig{DeviceCgroupRules: []string{"c 1:5 rwm"}}), `container create denied: device cgroup rule "c 1:5 rwm" is not in the allowed list`},
		{"compat requests run ahead of rules", compat(containerCreatePolicy{}, containerCreateHostConfig{DeviceRequests: []dockerDeviceRequest{{Driver: "x"}}, DeviceCgroupRules: []string{"c 1:3 rwm"}}), "container create denied: device requests are not allowed"},

		{"libpod device quotes the whole spelling", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{Devices: []libpodDevice{{Path: "/dev/x:/dev/y:rwm"}}}), `libpod container create denied: device "/dev/x:/dev/y:rwm" is not allowlisted`},
		{"libpod device allowed by host side", libpod(libpodContainerCreatePolicy{allowedDevices: allowDev}, libpodContainerCreateRequest{Devices: []libpodDevice{{Path: "/dev/null:/dev/n"}}}), ""},
		{"libpod CDI name", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{Devices: []libpodDevice{{Path: cdi}}}), `libpod container create denied: CDI device "vendor.com/gpu=0" is not allowlisted`},
		{"libpod CDI name listed", libpod(libpodContainerCreatePolicy{allowedCDIDevices: []string{cdi}}, libpodContainerCreateRequest{Devices: []libpodDevice{{Path: cdi}}}), ""},
		{"libpod CDI not opened by allow_device_requests", libpod(libpodContainerCreatePolicy{allowDeviceRequests: true}, libpodContainerCreateRequest{Devices: []libpodDevice{{Path: cdi}}}), `libpod container create denied: CDI device "vendor.com/gpu=0" is not allowlisted`},
		{"libpod host_device_list wording", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{HostDeviceList: []libpodDevice{{Path: "/dev/x"}}}), `libpod container create denied: host_device_list entry "/dev/x" is not allowlisted`},
		{"libpod host_device_list CDI wording", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{HostDeviceList: []libpodDevice{{Path: cdi}}}), `libpod container create denied: CDI host_device_list entry "vendor.com/gpu=0" is not allowlisted`},
		{"libpod devices ahead of host_device_list", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{Devices: []libpodDevice{{Path: "/dev/a"}}, HostDeviceList: []libpodDevice{{Path: "/dev/b"}}}), `libpod container create denied: device "/dev/a" is not allowlisted`},
		{"libpod devices_from refused even with allow_all_devices", libpod(libpodContainerCreatePolicy{allowAllDevices: true}, libpodContainerCreateRequest{DevicesFrom: []string{"c"}}), "libpod container create denied: devices_from is not allowed"},
		{"libpod device_cgroup_rule", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{DeviceCgroupRule: []libpodDeviceCgroupRule{cgroupRule(3)}}), "libpod container create denied: device cgroup rules are not allowed"},
		{"libpod resource_limits.devices rule", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{ResourceLimits: libpodResourceLimits{Devices: []libpodResourceDeviceRule{{Allow: true, Type: "c", Major: &major, Minor: &major, Access: "rwm"}}}}), "libpod resource_limits.devices: container create denied: device cgroup rules are not allowed"},
		{"libpod resource_limits.devices deny rule grants nothing", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{ResourceLimits: libpodResourceLimits{Devices: []libpodResourceDeviceRule{{Allow: false, Type: "c", Major: &major, Minor: &major, Access: "rwm"}}}}), ""},
		{"libpod gpus refused", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{GPUs: []string{"all"}}), "libpod container create denied: device requests are not allowed"},
		{"libpod gpus listed", libpod(libpodContainerCreatePolicy{allowedGPUs: []string{"all"}}, libpodContainerCreateRequest{GPUs: []string{"all"}}), ""},
		{"libpod gpus not listed", libpod(libpodContainerCreatePolicy{allowedGPUs: []string{"all"}}, libpodContainerCreateRequest{GPUs: []string{"0"}}), `libpod container create denied: gpus entry "0" is not allowlisted`},
		{"libpod gpus opened by allow_device_requests", libpod(libpodContainerCreatePolicy{allowDeviceRequests: true}, libpodContainerCreateRequest{GPUs: []string{"0"}}), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Fatalf("reason = %q, want %q", tt.got, tt.want)
			}
		})
	}
}

func TestEvaluateMountDims(t *testing.T) {
	compat := func(p containerCreatePolicy, req containerCreateRequest) string {
		it := acquireCreateIntent()
		defer releaseCreateIntent(it)
		lowerCompatMountAccess(&req, it)
		policy := fromCompatPolicy(&p)
		var dims []createDim
		dims = append(dims, compatMountFieldDims...)
		dims = append(dims, compatMountDims...)
		reason, _, err := evaluateCtx(t.Context(), it, &policy, dims)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return reason
	}
	libpod := func(p libpodContainerCreatePolicy, req libpodContainerCreateRequest) string {
		it := acquireCreateIntent()
		defer releaseCreateIntent(it)
		lowerLibpodMountAccess(&req, it)
		policy := fromLibpodPolicy(&p)
		var dims []createDim
		dims = append(dims, libpodImageSourceDims...)
		dims = append(dims, libpodMountDims...)
		reason, _, err := evaluateCtx(t.Context(), it, &policy, dims)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return reason
	}
	grants := []string{"/srv/data"}
	binds := func(specs ...string) containerCreateRequest {
		return containerCreateRequest{HostConfig: containerCreateHostConfig{Binds: specs}}
	}
	mounts := func(m ...containerCreateMount) containerCreateRequest {
		return containerCreateRequest{HostConfig: containerCreateHostConfig{Mounts: m}}
	}
	lmounts := func(m ...libpodMount) libpodContainerCreateRequest {
		return libpodContainerCreateRequest{Mounts: m}
	}
	compatPolicy := containerCreatePolicy{allowedBindMounts: grants}
	libpodPolicy := libpodContainerCreatePolicy{allowedBindMounts: grants}

	tests := []struct {
		name string
		got  string
		want string
	}{
		{"compat granted bind", compat(compatPolicy, binds("/srv/data:/d")), ""},
		{"compat ungranted bind", compat(compatPolicy, binds("/etc:/d")), `container create denied: bind mount source "/etc" is not allowlisted`},
		{"compat traversal is not granted", compat(compatPolicy, binds("/srv/data/../../etc:/d")), `container create denied: bind mount source "/srv/data/../../etc" is not allowlisted`},
		{"compat relative bind", compat(compatPolicy, binds("../etc:/d")), `container create denied: bind mount source "../etc" is not an absolute path`},
		{"compat drive letter", compat(compatPolicy, binds("c:/:/h:ro")), `container create denied: bind mount source "c" is a Windows drive letter path`},
		{"compat backslash source", compat(compatPolicy, binds(`\\.\x:/h`)), `container create denied: bind mount source "\\\\.\\x" is a backslash path`},
		{"compat mount bind granted", compat(compatPolicy, mounts(containerCreateMount{Type: "bind", Source: "/srv/data", Target: "/d"})), ""},
		{"compat mount bind relative", compat(compatPolicy, mounts(containerCreateMount{Type: "bind", Source: "rel", Target: "/d"})), `container create denied: bind mount source "rel" is not an absolute path`},
		{"compat mount bind ungranted", compat(compatPolicy, mounts(containerCreateMount{Type: "bind", Source: "/etc", Target: "/d"})), `container create denied: bind mount source "/etc" is noncanonical or not allowlisted`},
		{"compat mount volume absolute source", compat(compatPolicy, mounts(containerCreateMount{Type: "volume", Source: "/etc", Target: "/d"})), `container create denied: volume mount source "/etc" is an absolute path`},
		{"compat comma injection", compat(compatPolicy, mounts(containerCreateMount{Type: "bind", Source: "/srv/data", Target: "/h,source=/etc"})), `container create denied: mount target "/h,source=/etc" contains a comma a Podman upstream reads as a mount field separator`},
		{"compat comma injection is a dockerd literal", compat(containerCreatePolicy{allowedBindMounts: grants, dockerUpstream: true}, mounts(containerCreateMount{Type: "bind", Source: "/srv/data", Target: "/h,x"})), ""},
		{"compat binds run ahead of mounts", compat(compatPolicy, containerCreateRequest{HostConfig: containerCreateHostConfig{Binds: []string{"/a:/d"}, Mounts: []containerCreateMount{{Type: "bind", Source: "/b", Target: "/d"}}}}), `container create denied: bind mount source "/a" is not allowlisted`},
		{"compat config volume is a bind", compat(compatPolicy, containerCreateRequest{Volumes: map[string]struct{}{"/etc:/h": {}}}), `container create denied: bind mount source "/etc" is not allowlisted`},
		{"compat config volume container path passes", compat(compatPolicy, containerCreateRequest{Volumes: map[string]struct{}{"/data:ro": {}}}), ""},
		{"compat config volumes report the first by spec", compat(compatPolicy, containerCreateRequest{Volumes: map[string]struct{}{"/z:/h": {}, "/a:/h": {}}}), `container create denied: bind mount source "/a" is not allowlisted`},
		{"compat unknown mount type", compat(compatPolicy, mounts(containerCreateMount{Type: "weird", Target: "/d"})), `container create denied: mount type "weird" is not allowed`},
		{"compat subpath traversal", compat(compatPolicy, mounts(containerCreateMount{Type: "volume", Source: "v", Target: "/d", VolumeOptions: &containerCreateMountVolumeOptions{Subpath: "../x"}})), `container create denied: mount volume subpath "../x" is invalid`},
		{"compat image subpath traversal", compat(compatPolicy, mounts(containerCreateMount{Type: "image", Source: "i", Target: "/d", ImageOptions: &containerCreateMountImageOptions{Subpath: "../x"}})), `container create denied: mount image subpath "../x" is invalid`},
		{"compat image mount under an allowlist", compat(containerCreatePolicy{allowedImages: newCreateImageAllowlist([]string{"x"})}, mounts(containerCreateMount{Type: "image", Source: "i", Target: "/d"})), "container create denied: image mounts are not supported with allowed_images"},
		{"compat legacy tmpfs exec", compat(compatPolicy, containerCreateRequest{HostConfig: containerCreateHostConfig{Tmpfs: map[string]string{"/t": "exec"}}}), "container create denied: legacy tmpfs mount enables exec, dev, or suid"},
		{"compat log path", compat(compatPolicy, containerCreateRequest{HostConfig: containerCreateHostConfig{LogConfig: containerCreateLogConfig{Config: map[string]string{"path": "/x"}}}}), "container create denied: setting a log path in HostConfig.LogConfig.Config is not allowed (set allow_log_path: true)"},
		{"compat log path opened", compat(containerCreatePolicy{allowLogPath: true}, containerCreateRequest{HostConfig: containerCreateHostConfig{LogConfig: containerCreateLogConfig{Config: map[string]string{"path": "/x"}}}}), ""},
		{"compat explicit propagation", compat(containerCreatePolicy{allowedBindMounts: grants, bindPropagation: newBindPropagationPolicy([]string{"rprivate"}, nil)}, binds("/srv/data:/d:shared")), `container create denied: bind mount "/srv/data" propagation "shared" is not allowed (see allowed_bind_propagation)`},

		{"libpod granted bind", libpod(libpodPolicy, lmounts(libpodMount{Type: "bind", Source: "/srv/data", Destination: "/d"})), ""},
		{"libpod relative bind", libpod(libpodPolicy, lmounts(libpodMount{Type: "bind", Source: "rel", Destination: "/d"})), `libpod container create denied: bind mount source "rel" is not an absolute path`},
		{"libpod rbind option on another type", libpod(libpodPolicy, lmounts(libpodMount{Type: "none", Source: "/etc", Destination: "/d", Options: []string{"rbind"}})), `libpod container create denied: bind mount source "/etc" is noncanonical or not allowlisted`},
		{"libpod unmodeled mount type", libpod(libpodPolicy, lmounts(libpodMount{Type: "nfs", Source: "x", Destination: "/d"})), `libpod container create denied: mount type "nfs" is not supported; use a constrained bind or overlay_volumes mount`},
		{"libpod rootfs", libpod(libpodPolicy, libpodContainerCreateRequest{Rootfs: "/"}), `libpod container create denied: rootfs path "/" is not allowlisted (add it to allowed_bind_mounts)`},
		{"libpod rootfs overlay metacharacter", libpod(libpodPolicy, libpodContainerCreateRequest{Rootfs: "/srv/a,b", RootfsOverlay: true}), `libpod container create denied: rootfs path "/srv/a,b" contains a comma or backslash, which rootfs_overlay can't mount safely`},
		{"libpod overlay volume", libpod(libpodPolicy, libpodContainerCreateRequest{OverlayVolumes: []libpodOverlayVolume{{Source: "/"}}}), `libpod container create denied: overlay volume source "/" is not allowlisted (add it to allowed_bind_mounts)`},
		{"libpod overlay runs ahead of volumes", libpod(libpodPolicy, libpodContainerCreateRequest{Volumes: []libpodVolume{{Name: "v", Options: []string{"upperdir=/etc"}}}, OverlayVolumes: []libpodOverlayVolume{{Source: "/"}}}), `libpod container create denied: overlay volume source "/" is not allowlisted (add it to allowed_bind_mounts)`},
		{"libpod init_path", libpod(libpodPolicy, libpodContainerCreateRequest{InitPath: "/bin/x"}), `libpod container create denied: init_path "/bin/x" is not allowlisted (add it to allowed_bind_mounts)`},
		{"libpod base_hosts_file", libpod(libpodPolicy, libpodContainerCreateRequest{BaseHostsFile: "/etc/hosts"}), "libpod container create denied: setting base_hosts_file to a host path is not allowed"},
		{"libpod conmon_pid_file", libpod(libpodPolicy, libpodContainerCreateRequest{ConmonPidFile: "/x"}), "libpod container create denied: setting conmon_pid_file is not allowed"},
		{"libpod healthLogDestination", libpod(libpodPolicy, libpodContainerCreateRequest{HealthLogDestination: "/x"}), `libpod container create denied: setting healthLogDestination to a host directory is not allowed (set allow_log_path: true, or use "local" or "events_logger")`},
		{"libpod local healthLogDestination", libpod(libpodPolicy, libpodContainerCreateRequest{HealthLogDestination: "local"}), ""},
		{"libpod rootfs ahead of overlay", libpod(libpodPolicy, libpodContainerCreateRequest{Rootfs: "/", OverlayVolumes: []libpodOverlayVolume{{Source: "/"}}}), `libpod container create denied: rootfs path "/" is not allowlisted (add it to allowed_bind_mounts)`},
		{"libpod rootfs propagation", libpod(libpodContainerCreatePolicy{bindPropagation: newBindPropagationPolicy([]string{"rprivate"}, nil)}, libpodContainerCreateRequest{RootfsPropagation: "shared"}), `libpod container create denied: rootfs propagation "shared" is not allowed (see allowed_bind_propagation)`},
		{"libpod image volumes under an allowlist", libpod(libpodContainerCreatePolicy{allowedImages: newCreateImageAllowlist([]string{"x"})}, libpodContainerCreateRequest{ImageVolumes: []json.RawMessage{json.RawMessage(`{}`)}}), "libpod container create denied: rootfs and image volumes are not supported with allowed_images"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Fatalf("reason = %q, want %q", tt.got, tt.want)
			}
		})
	}
}

func TestEvaluateScalarDims(t *testing.T) {
	compat := func(p containerCreatePolicy, req containerCreateRequest, dims ...[]createDim) string {
		it := acquireCreateIntent()
		defer releaseCreateIntent(it)
		lowerCompatScalars(&req, it)
		lowerCompatMountAccess(&req, it)
		lowerCompatNetworks(&req, it)
		policy := fromCompatPolicy(&p)
		var all []createDim
		for _, d := range dims {
			all = append(all, d...)
		}
		reason, _ := evaluate(it, &policy, all)
		return reason
	}
	libpod := func(p libpodContainerCreatePolicy, req libpodContainerCreateRequest, dims ...[]createDim) string {
		it := acquireCreateIntent()
		defer releaseCreateIntent(it)
		lowerLibpodScalars(&req, it)
		lowerLibpodNetworks(&req, it)
		lowerLibpodWorkload(&req, it)
		policy := fromLibpodPolicy(&p)
		var all []createDim
		for _, d := range dims {
			all = append(all, d...)
		}
		reason, _ := evaluate(it, &policy, all)
		return reason
	}
	neg := -5
	pids := int64(0)
	gids := map[string]struct{}{"1000": {}}
	compatHC := func(h containerCreateHostConfig) containerCreateRequest {
		return containerCreateRequest{HostConfig: h}
	}

	tests := []struct {
		name string
		got  string
		want string
	}{
		{"compat volumes from", compat(containerCreatePolicy{}, compatHC(containerCreateHostConfig{VolumesFrom: []string{"a"}}), compatVolumesFromDims), "container create denied: VolumesFrom is not allowed"},
		{"libpod volumes from", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{VolumesFrom: []string{"a"}}, libpodScalarDims), "libpod container create denied: VolumesFrom is not allowed"},
		{"cgroup parent is trimmed", compat(containerCreatePolicy{}, compatHC(containerCreateHostConfig{CgroupParent: " "}), compatScalarDims), ""},
		{"cgroup parent", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{CgroupParent: "x"}, libpodScalarDims), "libpod container create denied: custom cgroup parent is not allowed"},
		{"compat group wording", compat(containerCreatePolicy{allowedGroupAdd: gids}, compatHC(containerCreateHostConfig{GroupAdd: []string{"0"}}), compatScalarDims), `container create denied: GroupAdd entry "0" is not an allowlisted numeric gid`},
		{"libpod group wording", libpod(libpodContainerCreatePolicy{allowedGroupAdd: gids}, libpodContainerCreateRequest{Groups: []string{"0"}}, libpodScalarDims), `libpod container create denied: groups entry "0" is not an allowlisted numeric gid`},
		{"groups with no allowlist", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{Groups: []string{"0"}}, libpodScalarDims), "libpod container create denied: supplemental group IDs are not allowed"},
		{"compat hosts wording", compat(containerCreatePolicy{allowedExtraHosts: []extraHostEntry{{}}}, compatHC(containerCreateHostConfig{ExtraHosts: []string{"x:1.2.3.4"}}), compatScalarDims), `container create denied: ExtraHosts entry "x:1.2.3.4" is not allowlisted`},
		{"libpod hosts wording", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{HostAdd: []string{"x:1.2.3.4"}}, libpodScalarDims), "libpod container create denied: ExtraHosts is not allowed"},
		{"runtime", libpod(libpodContainerCreatePolicy{allowedRuntimes: []string{"runc"}}, libpodContainerCreateRequest{OCIRuntime: " crun "}, libpodScalarDims), `libpod container create denied: runtime "crun" is not allowlisted`},
		{"links", compat(containerCreatePolicy{}, compatHC(containerCreateHostConfig{Links: []string{"db:a"}}), compatScalarDims), "container create denied: legacy container links (HostConfig.Links) are not allowed"},
		{"oom opt-in", compat(containerCreatePolicy{}, compatHC(containerCreateHostConfig{OomScoreAdj: neg}), compatScalarDims), ""},
		{"oom denied", compat(containerCreatePolicy{denyNegativeOomScoreAdj: true}, compatHC(containerCreateHostConfig{OomScoreAdj: neg}), compatScalarDims), "container create denied: negative OOM score adjustment is not allowed (OomScoreAdj -5)"},
		{"libpod oom denied", libpod(libpodContainerCreatePolicy{denyNegativeOomScoreAdj: true}, libpodContainerCreateRequest{OOMScoreAdj: &neg}, libpodResidualDims), "libpod container create denied: negative OOM score adjustment is not allowed (OomScoreAdj -5)"},
		{"compat storage opts allowed by default", compat(containerCreatePolicy{}, compatHC(containerCreateHostConfig{StorageOpt: map[string]string{"size": "1g"}}), compatScalarDims), ""},
		{"compat storage opts denied", compat(containerCreatePolicy{denyStorageOpts: true}, compatHC(containerCreateHostConfig{StorageOpt: map[string]string{"size": "1g"}}), compatScalarDims), "container create denied: StorageOpt is not allowed (set allow_storage_opts: true)"},
		{"libpod storage opts denied by default", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{StorageOpts: map[string]string{"size": "1g"}}, libpodResidualDims), "libpod container create denied: storage_opts is not allowed (set allow_storage_opts: true)"},
		{"volume driver on a mount", compat(containerCreatePolicy{allowedVolumeDrivers: map[string]struct{}{"local": {}}}, compatHC(containerCreateHostConfig{Mounts: []containerCreateMount{{Type: "volume", Source: "v", Target: "/d", VolumeOptions: &containerCreateMountVolumeOptions{DriverConfig: &containerCreateMountVolumeDriverConfig{Name: "nfs"}}}}}), compatScalarDims), `container create denied: mount volume driver "nfs" is not in allowed_volume_drivers`},
		{"annotations", compat(containerCreatePolicy{}, compatHC(containerCreateHostConfig{Annotations: map[string]string{"RUN.OCI.handler": "x"}}), compatAnnotationDims), `container create denied: runtime annotation "RUN.OCI.handler" is not allowed (set allow_runtime_annotations: true)`},
		{"dockerd exempts podman annotations", compat(containerCreatePolicy{dockerUpstream: true}, compatHC(containerCreateHostConfig{Annotations: map[string]string{"io.podman.annotations.autoremove": "true"}}), compatAnnotationDims), ""},
		{"compat endpoint", compat(containerCreatePolicy{}, containerCreateRequest{NetworkingConfig: containerCreateNetworkingConfig{EndpointsConfig: map[string]*networkEndpointConfig{"n": {Links: []string{"a"}}}}}, compatNetworkDims), "container create denied: endpoint links are not allowed"},
		{"compat endpoint opened", compat(containerCreatePolicy{allowEndpointConfig: true}, containerCreateRequest{MacAddress: "02:42:ac:11:00:02"}, compatNetworkDims), ""},
		{"compat endpoint static address prefix", compat(containerCreatePolicy{}, containerCreateRequest{NetworkingConfig: containerCreateNetworkingConfig{EndpointsConfig: map[string]*networkEndpointConfig{"n": {IPPrefixLen: 24}}}}, compatNetworkDims), "container create denied: endpoint static IP configuration is not allowed"},
		{"compat root mac", compat(containerCreatePolicy{}, containerCreateRequest{MacAddress: "02:42:ac:11:00:02"}, compatNetworkDims), "container create denied: container MAC address is not allowed"},
		{"compat root mac granular opt-in", compat(containerCreatePolicy{endpointConfig: EndpointConfigOptions{AllowMACPinning: true}}, containerCreateRequest{MacAddress: "02:42:ac:11:00:02"}, compatNetworkDims), ""},
		{"an endpoint named empty is not the legacy one", compat(containerCreatePolicy{}, containerCreateRequest{NetworkingConfig: containerCreateNetworkingConfig{EndpointsConfig: map[string]*networkEndpointConfig{"": {GwPriority: 1}}}}, compatNetworkDims), "container create denied: endpoint gateway priority is not allowed"},
		{"libpod endpoint blank static ip passes", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{Networks: map[string]*libpodNetworkConnectRequest{"n": {StaticIPs: []string{" "}}}}, libpodEndpointDims), ""},
		{"libpod endpoint static ip", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{Networks: map[string]*libpodNetworkConnectRequest{"n": {StaticIPs: []string{"10.0.0.2"}}}}, libpodEndpointDims), "libpod container create denied: endpoint static IP configuration is not allowed"},
		{"libpod endpoints in name order", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{Networks: map[string]*libpodNetworkConnectRequest{"b": {StaticIPs: []string{"10.0.0.2"}}, "a": {Options: map[string]string{"x": "y"}}}}, libpodEndpointDims), "libpod container create denied: endpoint driver options are not allowed"},
		{"compat memory", compat(containerCreatePolicy{requireMemoryLimit: true}, compatHC(containerCreateHostConfig{}), compatResourceDims), "container create denied: a memory limit is required (set HostConfig.Memory)"},
		{"libpod memory", libpod(libpodContainerCreatePolicy{requireMemoryLimit: true}, libpodContainerCreateRequest{}, libpodResourceDims), "libpod container create denied: a memory limit is required (set resource_limits.memory.limit)"},
		{"swap", compat(containerCreatePolicy{requireMemoryLimit: true, requireMemorySwapLimit: true}, compatHC(containerCreateHostConfig{Memory: 1, MemorySwap: -1}), compatResourceDims), "container create denied: unlimited swap is not allowed when a memory limit is required (set HostConfig.MemorySwap to 0 or a positive value, not -1)"},
		{"compat cpu shares count", compat(containerCreatePolicy{requireCPULimit: true}, compatHC(containerCreateHostConfig{CpuShares: 2}), compatResourceDims), ""},
		{"hard cpu does not take shares", compat(containerCreatePolicy{requireCPULimitHard: true}, compatHC(containerCreateHostConfig{CpuShares: 2}), compatResourceDims), "container create denied: a hard CPU cap is required (set HostConfig.NanoCpus or CpuQuota; CpuShares is a relative priority weight, not a cap, and does not satisfy this check)"},
		{"compat nano cpus is a hard cap", compat(containerCreatePolicy{requireCPULimitHard: true}, compatHC(containerCreateHostConfig{NanoCpus: 1}), compatResourceDims), ""},
		{"compat pids", compat(containerCreatePolicy{requirePidsLimit: true}, compatHC(containerCreateHostConfig{PidsLimit: &pids}), compatResourceDims), "container create denied: a PIDs limit is required (set HostConfig.PidsLimit to a positive value)"},
		{"libpod unified clears the memory limit", libpod(libpodContainerCreatePolicy{requireMemoryLimit: true}, libpodContainerCreateRequest{ResourceLimits: libpodResourceLimits{Memory: libpodMemoryResourceLimit{Limit: 1 << 30}}, Unified: map[string]string{"memory.max": "max"}}, libpodResourceDims), "libpod container create denied: a memory limit is required (set resource_limits.memory.limit)"},
		{"labels", compat(containerCreatePolicy{requiredLabels: []string{"owner"}}, containerCreateRequest{Labels: map[string]string{"owner": " "}}, compatResourceDims), `container create denied: required label "owner" is missing or empty`},
		{"libpod labels", libpod(libpodContainerCreatePolicy{requiredLabels: []string{"owner"}}, libpodContainerCreateRequest{}, libpodResourceDims), `libpod container create denied: required label "owner" is missing or empty`},
		{"unified", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{Unified: map[string]string{"memory.max": "1"}}, libpodUnifiedDims), "libpod container create denied: raw cgroup v2 settings (unified) are not allowed (set allow_unified_cgroup_settings: true)"},
		{"env_host", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{EnvHost: true}, libpodResidualDims), "libpod container create denied: inheriting the host environment (env_host) is not allowed (set allow_env_host: true)"},
		{"image volume mode", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{ImageVolumeMode: " TMPFS "}, libpodImageVolumeModeDims), `libpod container create denied: image_volume_mode "tmpfs" mounts the image's volumes as executable tmpfs; use "bind" or "ignore", or set request_body.libpod_container_create.allow_tmpfs_privileged_options`},
		{"cgroups_mode deny disabled x8", libpod(libpodContainerCreatePolicy{requireMemoryLimit: true}, libpodContainerCreateRequest{CgroupsMode: "disabled", ResourceLimits: libpodResourceLimits{Memory: libpodMemoryResourceLimit{Limit: 1 << 30}}}, libpodResourceDims), `libpod container create denied: cgroups_mode "disabled" does not enforce resource limits, so it is not allowed while a resource limit is required (use "enabled" or "split")`},
		{"cgroups_mode deny DISABLED x10", libpod(libpodContainerCreatePolicy{requireMemoryLimit: true}, libpodContainerCreateRequest{CgroupsMode: " DISABLED ", ResourceLimits: libpodResourceLimits{Memory: libpodMemoryResourceLimit{Limit: 1 << 30}}}, libpodResourceDims), `libpod container create denied: cgroups_mode "DISABLED" does not enforce resource limits, so it is not allowed while a resource limit is required (use "enabled" or "split")`},
		{"cgroups_mode deny no-conmon x9", libpod(libpodContainerCreatePolicy{requireMemoryLimit: true}, libpodContainerCreateRequest{CgroupsMode: "no-conmon", ResourceLimits: libpodResourceLimits{Memory: libpodMemoryResourceLimit{Limit: 1 << 30}}}, libpodResourceDims), `libpod container create denied: cgroups_mode "no-conmon" does not enforce resource limits, so it is not allowed while a resource limit is required (use "enabled" or "split")`},
		{"cgroups_mode deny No-Conmon x9", libpod(libpodContainerCreatePolicy{requireMemoryLimit: true}, libpodContainerCreateRequest{CgroupsMode: "No-Conmon", ResourceLimits: libpodResourceLimits{Memory: libpodMemoryResourceLimit{Limit: 1 << 30}}}, libpodResourceDims), `libpod container create denied: cgroups_mode "No-Conmon" does not enforce resource limits, so it is not allowed while a resource limit is required (use "enabled" or "split")`},
		{"cgroups_mode deny bogus x5", libpod(libpodContainerCreatePolicy{requireMemoryLimit: true}, libpodContainerCreateRequest{CgroupsMode: "bogus", ResourceLimits: libpodResourceLimits{Memory: libpodMemoryResourceLimit{Limit: 1 << 30}}}, libpodResourceDims), `libpod container create denied: cgroups_mode "bogus" does not enforce resource limits, so it is not allowed while a resource limit is required (use "enabled" or "split")`},
		{"cgroups_mode deny under cpu", libpod(libpodContainerCreatePolicy{requireCPULimit: true}, libpodContainerCreateRequest{CgroupsMode: "disabled", ResourceLimits: libpodResourceLimits{Memory: libpodMemoryResourceLimit{Limit: 1 << 30}}}, libpodResourceDims), `libpod container create denied: cgroups_mode "disabled" does not enforce resource limits, so it is not allowed while a resource limit is required (use "enabled" or "split")`},
		{"cgroups_mode deny under cpu hard", libpod(libpodContainerCreatePolicy{requireCPULimitHard: true}, libpodContainerCreateRequest{CgroupsMode: "disabled", ResourceLimits: libpodResourceLimits{Memory: libpodMemoryResourceLimit{Limit: 1 << 30}}}, libpodResourceDims), `libpod container create denied: cgroups_mode "disabled" does not enforce resource limits, so it is not allowed while a resource limit is required (use "enabled" or "split")`},
		{"cgroups_mode deny under pids", libpod(libpodContainerCreatePolicy{requirePidsLimit: true}, libpodContainerCreateRequest{CgroupsMode: "no-conmon", ResourceLimits: libpodResourceLimits{Memory: libpodMemoryResourceLimit{Limit: 1 << 30}}}, libpodResourceDims), `libpod container create denied: cgroups_mode "no-conmon" does not enforce resource limits, so it is not allowed while a resource limit is required (use "enabled" or "split")`},
		{"cgroups_mode allow empty x0", libpod(libpodContainerCreatePolicy{requireMemoryLimit: true}, libpodContainerCreateRequest{CgroupsMode: "", ResourceLimits: libpodResourceLimits{Memory: libpodMemoryResourceLimit{Limit: 1 << 30}}}, libpodResourceDims), ""},
		{"cgroups_mode allow enabled x7", libpod(libpodContainerCreatePolicy{requireMemoryLimit: true}, libpodContainerCreateRequest{CgroupsMode: "enabled", ResourceLimits: libpodResourceLimits{Memory: libpodMemoryResourceLimit{Limit: 1 << 30}}}, libpodResourceDims), ""},
		{"cgroups_mode allow Enabled x9", libpod(libpodContainerCreatePolicy{requireMemoryLimit: true}, libpodContainerCreateRequest{CgroupsMode: " Enabled ", ResourceLimits: libpodResourceLimits{Memory: libpodMemoryResourceLimit{Limit: 1 << 30}}}, libpodResourceDims), ""},
		{"cgroups_mode allow split x5", libpod(libpodContainerCreatePolicy{requireMemoryLimit: true}, libpodContainerCreateRequest{CgroupsMode: "split", ResourceLimits: libpodResourceLimits{Memory: libpodMemoryResourceLimit{Limit: 1 << 30}}}, libpodResourceDims), ""},
		{"cgroups_mode disabled without a requirement", libpod(libpodContainerCreatePolicy{}, libpodContainerCreateRequest{CgroupsMode: "disabled", ResourceLimits: libpodResourceLimits{Memory: libpodMemoryResourceLimit{Limit: 1 << 30}}}, libpodResourceDims), ""},
		{"cgroups_mode no-conmon with only swap requirement", libpod(libpodContainerCreatePolicy{requireMemorySwapLimit: true}, libpodContainerCreateRequest{CgroupsMode: "no-conmon", ResourceLimits: libpodResourceLimits{Memory: libpodMemoryResourceLimit{Limit: 1 << 30}}}, libpodResourceDims), ""},
		{"log driver", compat(containerCreatePolicy{logDrivers: newLogDriverPolicy([]string{"json-file"}, nil)}, compatHC(containerCreateHostConfig{LogConfig: containerCreateLogConfig{Type: "syslog"}}), compatNetworkDims), `container create denied: log driver "syslog" is not allowed (see allowed_log_drivers)`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Fatalf("reason = %q, want %q", tt.got, tt.want)
			}
		})
	}
}

func TestLowerReferenceGaps(t *testing.T) {
	var compat containerCreateRequest
	body := `{"HostConfig":{"Links":["/db:alias"]},"NetworkingConfig":{"EndpointsConfig":{"a":{"NetworkID":"abc"},"b":{"NetworkID":7}}}}`
	if err := json.Unmarshal([]byte(body), &compat); err != nil {
		t.Fatalf("a NetworkID that isn't a string must still decode: %v", err)
	}
	it := acquireCreateIntent()
	defer releaseCreateIntent(it)
	lowerCompatScalars(&compat, it)
	lowerCompatNetworks(&compat, it)
	if len(it.Scalars.Links) != 1 || len(it.Endpoints) != 2 || it.Endpoints[0].NetworkID != "abc" || it.Endpoints[1].NetworkID != "" {
		t.Fatalf("links = %q, endpoints = %+v", it.Scalars.Links, it.Endpoints)
	}

	var libpod libpodContainerCreateRequest
	body = `{"secrets":[{"Source":"s1"},null,{"Source":3}],"dependencyContainers":["dep",4],"image_volumes":[{"Source":"img"},"junk"]}`
	if err := json.Unmarshal([]byte(body), &libpod); err != nil {
		t.Fatal(err)
	}
	it2 := acquireCreateIntent()
	defer releaseCreateIntent(it2)
	lowerLibpodMountAccess(&libpod, it2)
	lowerLibpodReferences(&libpod, it2)
	if got := it2.Scalars.Secrets; len(got) != 2 || got[0] != "s1" || got[1] != "" {
		t.Errorf("secrets = %q", got)
	}
	if got := it2.Scalars.DependsOn; len(got) != 2 || got[0] != "dep" || got[1] != "" {
		t.Errorf("dependencyContainers = %q", got)
	}
	if len(it2.Mounts) != 2 || it2.Mounts[0].Source != "img" || it2.Mounts[1].Source != "" {
		t.Errorf("image volumes = %+v", it2.Mounts)
	}

	var odd libpodContainerCreateRequest
	if err := json.Unmarshal([]byte(`{"secrets":"x","dependencyContainers":{"a":1}}`), &odd); err != nil {
		t.Fatalf("an oddly typed field must still decode: %v", err)
	}
	it3 := acquireCreateIntent()
	defer releaseCreateIntent(it3)
	lowerLibpodReferences(&odd, it3)
	if len(it3.Scalars.Secrets) != 0 || len(it3.Scalars.DependsOn) != 0 {
		t.Errorf("odd = %+v", it3.Scalars)
	}
}
