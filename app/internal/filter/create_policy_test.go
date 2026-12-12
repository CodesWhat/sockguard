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
		reason, _ := evaluate(it, &policy, append(append(append([]createDim{}, launchImageDims...), sysctlsDims...), userRootfsDims...))
		return reason
	}
	libpod := func(p libpodContainerCreatePolicy, set func(it *createIntent)) string {
		it := acquireCreateIntent()
		defer releaseCreateIntent(it)
		it.Shape = createShapeLibpod
		set(it)
		policy := fromLibpodPolicy(&p)
		reason, _ := evaluate(it, &policy, append(append(append([]createDim{}, launchImageDims...), sysctlsDims...), userRootfsDims...))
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
