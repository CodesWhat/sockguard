package filter

import "testing"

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
