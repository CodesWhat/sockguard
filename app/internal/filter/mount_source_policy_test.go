package filter

import (
	"strconv"
	"testing"
)

func TestNativeMountTypesCannotBypassHostPathPolicy(t *testing.T) {
	for _, path := range []string{"/libpod/containers/create", "/v5.0.0/libpod/containers/create"} {
		for _, tc := range []struct {
			name, mount string
			denied      bool
		}{
			{"none recursive bind", `{"type":"none","source":"/etc","destination":"/h","options":["rbind"]}`, true},
			{"virtual type bind", `{"type":"tmpfs","source":"/etc","destination":"/h","options":["bind"]}`, true},
			{"raw overlay", `{"type":"overlay","source":"overlay","destination":"/h","options":["lowerdir=/etc"]}`, true},
			{"device filesystem", `{"type":"ext4","source":"/dev/sda","destination":"/h"}`, true},
			{"unknown filesystem", `{"type":"newfs","source":"/etc","destination":"/h"}`, true},
			{"allowlisted bind", `{"type":"none","source":"/srv/data","destination":"/h","options":["rbind"]}`, false},
			{"virtual tmpfs", `{"type":"tmpfs","source":"tmpfs","destination":"/h","options":["noexec","nosuid","nodev"]}`, false},
			{"virtual proc", `{"type":"proc","source":"proc","destination":"/p"}`, false},
		} {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				cfg := PolicyConfig{LibpodContainerCreate: LibpodContainerCreateOptions{AllowedBindMounts: []string{"/srv/data"}}}
				assertFilterCreateRoundTrip(t, path, `{"systemd":"false","mounts":[`+tc.mount+`]}`, cfg, tc.denied)
			})
		}
	}
}

func TestLibpodSystemMountsFollowTheMaskedPathGate(t *testing.T) {
	gated := PolicyConfig{LibpodContainerCreate: LibpodContainerCreateOptions{DenyUnconfinedSystemPaths: true}}
	for _, tc := range []struct {
		mount              string
		denied, deniedGate bool
	}{
		{`{"type":"proc","source":"proc","destination":"/p"}`, false, true},
		{`{"type":"proc","source":"proc","destination":"/p","options":["ro"]}`, false, true},
		{`{"type":"sysfs","source":"sysfs","destination":"/s","options":["rw"]}`, false, true},
		{`{"type":"cgroup","source":"cgroup","destination":"/c"}`, true, true},
		{`{"type":"cgroup2","source":"cgroup","destination":"/c","options":["rw"]}`, true, true},
		{`{"type":"cgroup","source":"cgroup","destination":"/c","options":["ro","rw"]}`, true, true},
		{`{"type":"cgroup","source":"cgroup","destination":"/c","options":["ro","nosuid"]}`, false, false},
		{`{"type":"cgroup","source":"cgroup","destination":"/c","options":["ro","rrw"]}`, true, true},
		{`{"type":"cgroup2","source":"cgroup","destination":"/c","options":["nosuid"]}`, true, true},
		{`{"type":"mqueue","source":"mqueue","destination":"/q"}`, false, false},
		{`{"type":"Proc","source":"proc","destination":"/p"}`, true, true},
	} {
		t.Run(tc.mount, func(t *testing.T) {
			body := `{"systemd":"false","mounts":[` + tc.mount + `]}`
			assertFilterCreateRoundTrip(t, "/v5.0.0/libpod/containers/create", body, PolicyConfig{}, tc.denied)
			assertFilterCreateRoundTrip(t, "/v5.0.0/libpod/containers/create", body, gated, tc.deniedGate)
			pod := `{"name":"p","mounts":[` + tc.mount + `]}`
			assertFilterCreateRoundTrip(t, "/v5.0.0/libpod/pods/create", pod, PolicyConfig{}, tc.denied)
			assertFilterCreateRoundTrip(t, "/v5.0.0/libpod/pods/create", pod, gated, tc.deniedGate)
		})
	}
}

func TestProcOptionsAreAnAllowlist(t *testing.T) {
	for _, tc := range []struct {
		option string
		denied bool
	}{
		{"hidepid=2", false}, {"hidepid=invisible", false}, {"subset=pid", false}, {"gid=10", false},
		{"ro", false}, {"rw", false}, {"nosuid", false}, {"nodev", false}, {"noexec", false}, {"relatime", false},
		{"bind", true}, {"rbind", true}, {"U", true}, {"z", true}, {"idmap", true}, {"subpath=x", true},
		{"hidepid", true}, {"hidepid=", true}, {"HIDEPID=2", true}, {"dev", true}, {"", true},
	} {
		t.Run(tc.option, func(t *testing.T) {
			allow := PolicyConfig{ContainerCreate: ContainerCreateOptions{AllowAllCapabilities: true}}
			assertFilterCreateRoundTrip(t, "/v5.0.0/libpod/containers/create", `{"systemd":"false","procfs_opts":["nosuid",`+strconv.Quote(tc.option)+`]}`, allow, tc.denied)
			for _, sep := range []string{"=", ":"} {
				opts := strconv.Quote("proc-opts" + sep + "nosuid," + tc.option)
				assertFilterCreateRoundTrip(t, "/v1.47/containers/create", `{"HostConfig":{"SecurityOpt":[`+opts+`]}}`, allow, tc.denied)
				assertFilterCreateRoundTrip(t, "/v5.0.0/libpod/pods/create", `{"name":"p","security_opt":[`+opts+`]}`, allow, tc.denied)
			}
		})
	}
}

func TestOnlyAProcMountIsAllowedAtProc(t *testing.T) {
	allow := PolicyConfig{
		ContainerCreate:       ContainerCreateOptions{AllowAllCapabilities: true, AllowedBindMounts: []string{"/srv"}},
		LibpodContainerCreate: LibpodContainerCreateOptions{AllowedBindMounts: []string{"/srv"}},
	}
	for _, tc := range []struct {
		dest   string
		denied bool
	}{
		{"/proc", true}, {"/proc/", true}, {"//proc", true}, {"/x/../proc", true},
		{"/host/proc", false}, {"/proc2", false}, {"/data", false},
	} {
		t.Run(tc.dest, func(t *testing.T) {
			dest := strconv.Quote(tc.dest)
			for _, body := range []string{
				`{"HostConfig":{"Binds":["/srv:` + tc.dest + `:ro"]}}`,
				`{"HostConfig":{"Binds":["data:` + tc.dest + `"]}}`,
				`{"HostConfig":{"Tmpfs":{` + dest + `:"noexec,nosuid,nodev"}}}`,
				`{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/srv","Target":` + dest + `,"ReadOnly":true}]}}`,
				`{"HostConfig":{"Mounts":[{"Type":"volume","Source":"data","Target":` + dest + `}]}}`,
				`{"Volumes":{` + dest + `:{}}}`,
			} {
				assertFilterCreateRoundTrip(t, "/v1.47/containers/create", body, allow, tc.denied)
			}
			for _, fields := range []string{
				`"mounts":[{"type":"cgroup","source":"cgroup","destination":` + dest + `,"options":["ro"]}]`,
				`"mounts":[{"type":"tmpfs","source":"tmpfs","destination":` + dest + `,"options":["noexec","nosuid","nodev"]}]`,
				`"mounts":[{"type":"bind","source":"/srv","destination":` + dest + `,"options":["ro"]}]`,
				`"volumes":[{"Name":"data","Dest":` + dest + `,"Options":["ro"]}]`,
				`"overlay_volumes":[{"source":"/srv","destination":` + dest + `}]`,
				`"image_volumes":[{"Source":"alpine","Destination":` + dest + `}]`,
			} {
				assertFilterCreateRoundTrip(t, "/v5.0.0/libpod/containers/create", `{"systemd":"false",`+fields+`}`, allow, tc.denied)
				assertFilterCreateRoundTrip(t, "/v5.0.0/libpod/pods/create", `{"name":"p",`+fields+`}`, allow, tc.denied)
			}
			proc := `"mounts":[{"type":"proc","source":"proc","destination":` + dest + `,"options":["nosuid"]}]`
			assertFilterCreateRoundTrip(t, "/v5.0.0/libpod/containers/create", `{"systemd":"false",`+proc+`}`, allow, false)
			assertFilterCreateRoundTrip(t, "/v5.0.0/libpod/pods/create", `{"name":"p",`+proc+`}`, allow, false)
		})
	}
}

func TestLibpodSystemdPropertyAnnotationIsDenied(t *testing.T) {
	const body = `{"systemd":"false","annotations":{"org.systemd.property.Slice":"'other.slice'"}}`
	assertFilterCreateRoundTrip(t, "/libpod/containers/create", body, PolicyConfig{}, true)
	assertFilterCreateRoundTrip(t, "/libpod/containers/create", body, PolicyConfig{LibpodContainerCreate: LibpodContainerCreateOptions{AllowRuntimeAnnotations: true}}, false)
}

func TestMountSourceMutationDeniedByDefault(t *testing.T) {
	for _, body := range []string{
		`{"HostConfig":{"Binds":["/srv/data:/d:U"]}}`,
		`{"HostConfig":{"Binds":["/srv/data:/d:ro,z"]}}`,
		`{"HostConfig":{"Binds":["volume:/d:Z"]}}`,
		`{"Volumes":{"/srv/data:/d:U":{}}}`,
	} {
		assertFilterCreateRoundTrip(t, "/v1.47/containers/create", body, PolicyConfig{ContainerCreate: ContainerCreateOptions{AllowedBindMounts: []string{"/srv/data"}}}, true)
	}
	for _, fields := range []string{
		`"mounts":[{"type":"bind","source":"/srv/data","destination":"/d","options":["U"]}]`,
		`"mounts":[{"type":"none","source":"/srv/data","destination":"/d","options":["rbind","z"]}]`,
		`"mounts":[{"type":"tmpfs","source":"/srv/data","destination":"/d","options":["Z"]}]`,
		`"overlay_volumes":[{"source":"/srv/data","destination":"/d","options":["U"]}]`,
		`"volumes":[{"Name":"data","Dest":"/d","Options":["U"]}]`,
	} {
		assertFilterCreateRoundTrip(t, "/v5.0.0/libpod/containers/create", `{"systemd":"false",`+fields+`}`, PolicyConfig{LibpodContainerCreate: LibpodContainerCreateOptions{AllowedBindMounts: []string{"/srv/data"}}}, true)
	}
	assertFilterCreateRoundTrip(t, "/libpod/containers/create", `{"systemd":"false","mounts":[{"type":"tmpfs","source":"tmpfs","destination":"/d","options":["U","noexec","nosuid","nodev"]}]}`, PolicyConfig{}, false)
}
