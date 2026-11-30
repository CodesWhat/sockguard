package filter

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// TestLocalVolumeBindDevices pins the detection rule on its own: which local
// driver options maps name a host path the daemon will bind-mount, and which
// are ordinary volumes the bind allowlist must leave alone.
func TestLocalVolumeBindDevices(t *testing.T) {
	tests := []struct {
		name    string
		driver  string
		options map[string]string
		want    []string
	}{
		{
			name:    "type none with o bind",
			driver:  "local",
			options: map[string]string{"type": "none", "o": "bind", "device": "/host/path"},
			want:    []string{"/host/path"},
		},
		{
			name:    "empty driver defaults to local",
			options: map[string]string{"type": "none", "o": "bind", "device": "/host/path"},
			want:    []string{"/host/path"},
		},
		{
			name:    "driver name is case-insensitive",
			driver:  "Local",
			options: map[string]string{"type": "none", "o": "bind", "device": "/host/path"},
			want:    []string{"/host/path"},
		},
		{
			name:    "o bind alone without a type",
			driver:  "local",
			options: map[string]string{"o": "bind", "device": "/host/path"},
			want:    []string{"/host/path"},
		},
		{
			name:    "type none alone without an o",
			driver:  "local",
			options: map[string]string{"type": "none", "device": "/host/path"},
			want:    []string{"/host/path"},
		},
		{
			name:    "type bind spelled directly",
			driver:  "local",
			options: map[string]string{"type": "bind", "device": "/host/path"},
			want:    []string{"/host/path"},
		},
		{
			name:    "rbind token among other options",
			driver:  "local",
			options: map[string]string{"type": "ext4", "o": "rw,rbind,noatime", "device": "/host/path"},
			want:    []string{"/host/path"},
		},
		{
			name:    "option keys are case-insensitive",
			driver:  "local",
			options: map[string]string{"Type": "none", "O": "bind", "Device": "/host/path"},
			want:    []string{"/host/path"},
		},
		{
			name:    "every device spelling is reported, sorted",
			driver:  "local",
			options: map[string]string{"o": "bind", "device": "/host/second", "Device": "/host/first"},
			want:    []string{"/host/first", "/host/second"},
		},
		{
			name:    "tmpfs options are not a bind",
			driver:  "local",
			options: map[string]string{"type": "tmpfs", "o": "size=100m,uid=1000", "device": "tmpfs"},
		},
		{
			name:    "nfs address containing bind is not a bind token",
			driver:  "local",
			options: map[string]string{"type": "nfs", "o": "addr=bind.example.com,rw", "device": ":/exports/data"},
		},
		{
			name:    "size-only quota options are not a bind",
			driver:  "local",
			options: map[string]string{"size": "10g"},
		},
		{
			name:    "non-local driver is untouched",
			driver:  "rexray",
			options: map[string]string{"type": "none", "o": "bind", "device": "/host/path"},
		},
		{
			name:    "bind requested without a device",
			driver:  "local",
			options: map[string]string{"type": "none", "o": "bind"},
		},
		{
			name:   "no options at all",
			driver: "local",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := localVolumeBindDevices(tt.driver, tt.options)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("localVolumeBindDevices() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

// TestContainerCreateVolumeMountInlineBind proves a HostConfig.Mounts entry of
// Type "volume" whose VolumeOptions.DriverConfig asks the local driver for a
// bind is checked against AllowedBindMounts exactly as a Type "bind" mount is,
// and that the ordinary volume, tmpfs and third-party-driver cases still pass
// through untouched.
func TestContainerCreateVolumeMountInlineBind(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		wantReason string
	}{
		{
			name: "allowlisted device passes",
			body: `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"none","o":"bind","device":"/safe/data"}}}}]}}`,
		},
		{
			name:       "device outside the allowlist is denied",
			body:       `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"none","o":"bind","device":"/"}}}}]}}`,
			wantReason: `container create denied: bind mount source "/" is noncanonical or not allowlisted`,
		},
		{
			name:       "traversal out of the allowlist is denied by its submitted spelling",
			body:       `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"none","o":"bind","device":"/safe/../etc"}}}}]}}`,
			wantReason: `container create denied: bind mount source "/safe/../etc" is noncanonical or not allowlisted`,
		},
		{
			name:       "noncanonical path to an exact grant is denied",
			body:       `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"none","o":"bind","device":"/etc/../safe/data"}}}}]}}`,
			wantReason: `container create denied: bind mount source "/etc/../safe/data" is noncanonical or not allowlisted`,
		},
		{
			name:       "relative device is denied rather than skipped",
			body:       `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"o":"bind","device":"etc"}}}}]}}`,
			wantReason: `container create denied: bind mount source "etc" is noncanonical or not allowlisted`,
		},
		{
			name:       "empty driver name is still the local driver",
			body:       `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Options":{"type":"none","o":"bind","device":"/denied"}}}}]}}`,
			wantReason: `container create denied: bind mount source "/denied" is noncanonical or not allowlisted`,
		},
		{
			name:       "rbind is a bind",
			body:       `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"o":"rw,rbind","device":"/denied"}}}}]}}`,
			wantReason: `container create denied: bind mount source "/denied" is noncanonical or not allowlisted`,
		},
		{
			name: "non-bind local options are untouched",
			body: `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"tmpfs","o":"size=100m,noexec,nosuid,nodev","device":"tmpfs"}}}}]}}`,
		},
		{
			name: "non-local driver is untouched",
			body: `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"rexray","Options":{"type":"none","o":"bind","device":"/denied"}}}}]}}`,
		},
		{
			name: "plain named volume without a driver config is untouched",
			body: `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"vol"}]}}`,
		},
		{
			name: "allowlisted bind mount still passes",
			body: `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/safe/data"}]}}`,
		},
		{
			name:       "denied bind mount still denies",
			body:       `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/denied"}]}}`,
			wantReason: `container create denied: bind mount source "/denied" is noncanonical or not allowlisted`,
		},
		{
			name: "allowlisted Binds entry is unaffected",
			body: `{"HostConfig":{"Binds":["/safe/data:/data:ro"]}}`,
		},
		{
			name:       "denied Binds entry still denies",
			body:       `{"HostConfig":{"Binds":["/denied:/data:ro"]}}`,
			wantReason: `container create denied: bind mount source "/denied" is not allowlisted`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := newContainerCreatePolicy(ContainerCreateOptions{AllowedBindMounts: []string{"/safe/data"}})
			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(tt.body))

			reason, err := policy.inspect(testLogger(), req, "/containers/create")
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.wantReason {
				t.Fatalf("reason = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

// TestServiceMountInlineBind is the swarm half of the same bypass. A
// ContainerSpec mount of Type "volume" whose VolumeOptions.DriverConfig asks
// the local driver for a bind reaches the host path a Type "bind" mount would,
// so POST /services/create and POST /services/{id}/update check its device
// against service.allowed_bind_mounts exactly as they check a bind source.
func TestServiceMountInlineBind(t *testing.T) {
	tests := []struct {
		name       string
		path       string
		body       string
		wantReason string
	}{
		{
			name: "allowlisted device passes on create",
			path: "/services/create",
			body: `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"none","o":"bind","device":"/safe/data"}}}}]}}}`,
		},
		{
			name:       "device outside the allowlist is denied on create",
			path:       "/services/create",
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"none","o":"bind","device":"/"}}}}]}}}`,
			wantReason: `service denied: bind mount source "/" is noncanonical or not allowlisted`,
		},
		{
			name:       "device outside the allowlist is denied on update",
			path:       "/v1.53/services/web/update?version=7",
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"o":"rw,rbind","device":"/var/run"}}}}]}}}`,
			wantReason: `service denied: bind mount source "/var/run" is noncanonical or not allowlisted`,
		},
		{
			name: "non-bind local options are untouched",
			path: "/services/create",
			body: `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"tmpfs","o":"size=100m,noexec,nosuid,nodev","device":"tmpfs"}}}}]}}}`,
		},
		{
			name: "non-local driver is untouched",
			path: "/services/create",
			body: `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"rexray","Options":{"type":"none","o":"bind","device":"/var/run"}}}}]}}}`,
		},
		{
			name: "plain named volume without a driver config is untouched",
			path: "/services/create",
			body: `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Mounts":[{"Type":"volume","Source":"vol"}]}}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := newServicePolicy(ServiceOptions{AllowOfficial: true, AllowedBindMounts: []string{"/safe/data"}})
			req := httptest.NewRequest(http.MethodPost, tt.path, strings.NewReader(tt.body))

			reason, err := policy.inspect(testLogger(), req, NormalizePath(req.URL.Path))
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.wantReason {
				t.Fatalf("reason = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

// TestVolumeCreateInlineBind covers the pre-created half of the same bypass:
// POST /volumes/create with the local driver and bind driver options makes a
// named volume that mounts a host path, which a later container-create then
// references by name and the bind allowlist never sees.
func TestVolumeCreateInlineBind(t *testing.T) {
	tests := []struct {
		name       string
		opts       VolumeOptions
		body       string
		wantReason string
	}{
		{
			name:       "driver options stay denied outright when the knob is off",
			opts:       VolumeOptions{AllowedBindMounts: []string{"/safe/data"}},
			body:       `{"Name":"vol","Driver":"local","DriverOpts":{"type":"none","o":"bind","device":"/safe/data"}}`,
			wantReason: "volume create denied: driver options are not allowed",
		},
		{
			name: "allowlisted device passes",
			opts: VolumeOptions{AllowDriverOpts: true, AllowedBindMounts: []string{"/safe/data"}},
			body: `{"Name":"vol","Driver":"local","DriverOpts":{"type":"none","o":"bind","device":"/safe/data"}}`,
		},
		{
			name:       "device outside the allowlist is denied",
			opts:       VolumeOptions{AllowDriverOpts: true, AllowedBindMounts: []string{"/safe/data"}},
			body:       `{"Name":"vol","Driver":"local","DriverOpts":{"type":"none","o":"bind","device":"/var/run"}}`,
			wantReason: `volume create denied: bind mount source "/var/run" is noncanonical or not allowlisted`,
		},
		{
			name:       "the Opts spelling is checked too",
			opts:       VolumeOptions{AllowDriverOpts: true, AllowedBindMounts: []string{"/safe/data"}},
			body:       `{"Name":"vol","Opts":{"type":"none","o":"bind","device":"/var/run"}}`,
			wantReason: `volume create denied: bind mount source "/var/run" is noncanonical or not allowlisted`,
		},
		{
			name:       "an empty allowlist denies every device",
			opts:       VolumeOptions{AllowDriverOpts: true},
			body:       `{"Name":"vol","Driver":"local","DriverOpts":{"type":"none","o":"bind","device":"/safe/data"}}`,
			wantReason: `volume create denied: bind mount source "/safe/data" is noncanonical or not allowlisted`,
		},
		{
			name: "non-bind local options are untouched",
			opts: VolumeOptions{AllowDriverOpts: true, AllowedBindMounts: []string{"/safe/data"}},
			body: `{"Name":"vol","Driver":"local","DriverOpts":{"type":"tmpfs","o":"size=100m,noexec,nosuid,nodev","device":"tmpfs"}}`,
		},
		{
			name: "non-local driver is untouched",
			opts: VolumeOptions{AllowCustomDrivers: true, AllowDriverOpts: true, AllowedBindMounts: []string{"/safe/data"}},
			body: `{"Name":"vol","Driver":"rexray","DriverOpts":{"type":"none","o":"bind","device":"/var/run"}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := newVolumePolicy(tt.opts)
			req := httptest.NewRequest(http.MethodPost, "/volumes/create", strings.NewReader(tt.body))

			reason, err := policy.inspect(testLogger(), req, NormalizePath(req.URL.Path))
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.wantReason {
				t.Fatalf("reason = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

// TestLibpodVolumeCreateInlineBind is TestVolumeCreateInlineBind's libpod
// counterpart: Podman's local driver takes the same type/o/device options
// under the "Options" wire key, so the same allowlist applies there.
func TestLibpodVolumeCreateInlineBind(t *testing.T) {
	tests := []struct {
		name       string
		opts       VolumeOptions
		body       string
		wantReason string
	}{
		{
			name: "allowlisted device passes",
			opts: VolumeOptions{AllowDriverOpts: true, AllowedBindMounts: []string{"/safe/data"}},
			body: `{"Name":"vol","Driver":"local","Options":{"type":"none","o":"bind","device":"/safe/data"}}`,
		},
		{
			name:       "device outside the allowlist is denied",
			opts:       VolumeOptions{AllowDriverOpts: true, AllowedBindMounts: []string{"/safe/data"}},
			body:       `{"Name":"vol","Driver":"local","Options":{"type":"none","o":"bind","device":"/var/run"}}`,
			wantReason: `libpod volume create denied: bind mount source "/var/run" is noncanonical or not allowlisted`,
		},
		{
			name: "non-bind local options are untouched",
			opts: VolumeOptions{AllowDriverOpts: true, AllowedBindMounts: []string{"/safe/data"}},
			body: `{"Name":"vol","Driver":"local","Options":{"type":"tmpfs","o":"size=100m,noexec,nosuid,nodev"}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := newVolumePolicy(tt.opts)
			req := httptest.NewRequest(http.MethodPost, "/libpod/volumes/create", strings.NewReader(tt.body))

			reason, err := policy.inspectLibpod(testLogger(), req, NormalizePath(req.URL.Path))
			if err != nil {
				t.Fatalf("inspectLibpod() error = %v", err)
			}
			if reason != tt.wantReason {
				t.Fatalf("reason = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

// TestNewVolumePolicyKeepsExactAllowedBindMounts proves the
// volume policy pre-processes its allowlist the same way
// newContainerCreatePolicy does, so the two cannot drift into disagreeing
// about what "/srv/data/" or a repeated entry means.
func TestNewVolumePolicyKeepsExactAllowedBindMounts(t *testing.T) {
	policy := newVolumePolicy(VolumeOptions{
		AllowedBindMounts: []string{"/srv/data/", "/srv/data", "relative", "", "/var/lib/../lib/sockguard"},
	})

	want := []string{"/srv/data"}
	if !reflect.DeepEqual(policy.allowedBindMounts, want) {
		t.Fatalf("allowedBindMounts = %#v, want %#v", policy.allowedBindMounts, want)
	}
}

// TestLocalVolumeDeviceMounts pins the second half of the same policy: a
// local driver options map that names a real kernel filesystem over a /dev
// path is mounting the host's own storage, which is not a bind and so is
// invisible to every check above, but reaches the same data an allowlisted
// bind is there to bound.
func TestLocalVolumeDeviceMounts(t *testing.T) {
	allowed := []string{"/dev/sdb1", "/dev/mapper/vg0-data", "/safe/disk.img", "/safe/loopback", "/safe/ovl", "/safe/a", "/safe/a:b", "/safe/d", "/safe/l", "/safe/l1", "/safe/l2", "/safe/u", "/safe/w"}

	tests := []struct {
		name       string
		driver     string
		options    map[string]string
		wantReason string
	}{
		{
			name:       "ext4 over a raw block device is denied",
			driver:     "local",
			options:    map[string]string{"type": "ext4", "device": "/dev/sda1"},
			wantReason: `volume create denied: local volume device "/dev/sda1" is noncanonical or not allowlisted`,
		},
		{
			name:       "xfs over a raw block device is denied",
			driver:     "local",
			options:    map[string]string{"type": "xfs", "device": "/dev/nvme0n1p2"},
			wantReason: `volume create denied: local volume device "/dev/nvme0n1p2" is noncanonical or not allowlisted`,
		},
		{
			name:       "btrfs over a raw block device is denied",
			driver:     "local",
			options:    map[string]string{"type": "btrfs", "device": "/dev/vg0/data"},
			wantReason: `volume create denied: local volume device "/dev/vg0/data" is noncanonical or not allowlisted`,
		},
		{
			name:       "vfat over a raw block device is denied",
			driver:     "local",
			options:    map[string]string{"type": "vfat", "device": "/dev/sdc1"},
			wantReason: `volume create denied: local volume device "/dev/sdc1" is noncanonical or not allowlisted`,
		},
		{
			name:       "an empty driver name is still the local driver",
			options:    map[string]string{"type": "ext4", "device": "/dev/sda1"},
			wantReason: `volume create denied: local volume device "/dev/sda1" is noncanonical or not allowlisted`,
		},
		{
			name:       "noncanonical option keys are refused",
			driver:     "Local",
			options:    map[string]string{"Type": "ext4", "Device": "/dev/sda1"},
			wantReason: `volume create denied: local mount options require canonical type, device, and o keys`,
		},
		{
			name:       "a doubled leading slash is denied by its submitted spelling",
			driver:     "local",
			options:    map[string]string{"type": "ext4", "device": "//dev/sda1"},
			wantReason: `volume create denied: local volume device "//dev/sda1" is noncanonical or not allowlisted`,
		},
		{
			name:       "a dot segment is denied by its submitted spelling",
			driver:     "local",
			options:    map[string]string{"type": "ext4", "device": "/dev/./sda1"},
			wantReason: `volume create denied: local volume device "/dev/./sda1" is noncanonical or not allowlisted`,
		},
		{
			name:       "a traversal back into dev is denied by its submitted spelling",
			driver:     "local",
			options:    map[string]string{"type": "ext4", "device": "/dev/../dev/sda1"},
			wantReason: `volume create denied: local volume device "/dev/../dev/sda1" is noncanonical or not allowlisted`,
		},
		{
			name:       "a relative device resolves against the daemon working directory",
			driver:     "local",
			options:    map[string]string{"type": "ext4", "device": "dev/sda1"},
			wantReason: `volume create denied: local volume device "dev/sda1" is noncanonical or not allowlisted`,
		},
		{
			name:       "dev itself is a device path",
			driver:     "local",
			options:    map[string]string{"type": "ext4", "device": "/dev"},
			wantReason: `volume create denied: local volume device "/dev" is noncanonical or not allowlisted`,
		},
		{
			name:       "a device token inside o is checked too",
			driver:     "local",
			options:    map[string]string{"type": "btrfs", "o": "rw,device=/dev/sdd,noatime", "device": "/safe/loopback"},
			wantReason: `volume create denied: local volume device "/dev/sdd" is noncanonical or not allowlisted`,
		},
		{
			name:       "the o device token is case-insensitive",
			driver:     "local",
			options:    map[string]string{"type": "ext4", "o": "rw,Device=/dev/sdd"},
			wantReason: `volume create denied: local volume device "/dev/sdd" is noncanonical or not allowlisted`,
		},
		{
			name:       "conflicting device keys are refused",
			driver:     "local",
			options:    map[string]string{"type": "ext4", "device": "/dev/sdz", "Device": "/dev/sda"},
			wantReason: `volume create denied: local mount options require canonical type, device, and o keys`,
		},
		{
			name:       "conflicting type keys are refused",
			driver:     "local",
			options:    map[string]string{"type": "tmpfs", "Type": "ext4", "device": "/dev/sda1"},
			wantReason: `volume create denied: local mount options require canonical type, device, and o keys`,
		},
		{
			name:       "a device with no type is denied because the daemon would reject the bind-less mount anyway",
			driver:     "local",
			options:    map[string]string{"device": "/dev/sda1"},
			wantReason: `volume create denied: local volume device "/dev/sda1" is noncanonical or not allowlisted`,
		},
		{
			name:       "an empty type is the absent-type case",
			driver:     "local",
			options:    map[string]string{"type": "", "device": "/dev/sda1"},
			wantReason: `volume create denied: local volume device "/dev/sda1" is noncanonical or not allowlisted`,
		},
		{
			name:       "a sibling of an allowlisted device is still denied",
			driver:     "local",
			options:    map[string]string{"type": "ext4", "device": "/dev/sdb10"},
			wantReason: `volume create denied: local volume device "/dev/sdb10" is noncanonical or not allowlisted`,
		},
		{
			name:       "a bind of a device node keeps the bind wording",
			driver:     "local",
			options:    map[string]string{"type": "none", "o": "bind", "device": "/dev/sda1"},
			wantReason: `volume create denied: bind mount source "/dev/sda1" is noncanonical or not allowlisted`,
		},
		{
			name:    "an allowlisted block device passes",
			driver:  "local",
			options: map[string]string{"type": "ext4", "device": "/dev/sdb1"},
		},
		{
			name:    "an explicitly granted device under /dev passes",
			driver:  "local",
			options: map[string]string{"type": "ext4", "device": "/dev/mapper/vg0-data"},
		},
		{
			name:       "nfs rejects a host device",
			driver:     "local",
			options:    map[string]string{"type": "nfs", "device": "/dev/sda1"},
			wantReason: `volume create denied: unsupported nfs volume source or mount options`,
		},
		{
			name:       "nfs4 rejects a host device",
			driver:     "local",
			options:    map[string]string{"type": "nfs4", "device": "/dev/sda1"},
			wantReason: `volume create denied: unsupported nfs4 volume source or mount options`,
		},
		{
			name:       "cifs rejects a host device",
			driver:     "local",
			options:    map[string]string{"type": "cifs", "device": "/dev/sda1"},
			wantReason: `volume create denied: unsupported cifs volume source or mount options`,
		},
		{
			name:       "smb3 rejects a host device",
			driver:     "local",
			options:    map[string]string{"type": "smb3", "device": "/dev/sda1"},
			wantReason: `volume create denied: unsupported smb3 volume source or mount options`,
		},
		{
			name:       "tmpfs rejects a host device",
			driver:     "local",
			options:    map[string]string{"type": "tmpfs", "o": "size=100m", "device": "/dev/sda1"},
			wantReason: `volume create denied: unsupported tmpfs volume source or mount options`,
		},
		{
			name:    "an nfs addr option is not a device token",
			driver:  "local",
			options: map[string]string{"type": "nfs", "o": "addr=1.2.3.4,rw", "device": ":/exports/data"},
		},
		{
			name:       "a traversal out of dev is still checked as the path it lands on",
			driver:     "local",
			options:    map[string]string{"type": "ext4", "device": "/dev/../elsewhere"},
			wantReason: `volume create denied: local volume device "/dev/../elsewhere" is noncanonical or not allowlisted`,
		},
		{
			name:       "a device outside dev is checked too, not left to the daemon",
			driver:     "local",
			options:    map[string]string{"type": "ext4", "device": "/srv/disk.img"},
			wantReason: `volume create denied: local volume device "/srv/disk.img" is noncanonical or not allowlisted`,
		},
		{
			name:    "an explicitly granted device outside /dev passes",
			driver:  "local",
			options: map[string]string{"type": "ext4", "device": "/safe/disk.img"},
		},
		{
			name:    "a non-local driver is untouched",
			driver:  "rexray",
			options: map[string]string{"type": "ext4", "device": "/dev/sda1"},
		},
		{
			name:    "a size-only quota map names no device",
			driver:  "local",
			options: map[string]string{"size": "10g"},
		},

		// Pseudo-filesystems ignore the device entirely and mount host
		// kernel state, so the type allowlist has to catch them by not
		// naming them rather than by anything the device says. Host /proc
		// alone carries /proc/1/root, which is the host's root filesystem.
		{
			name:       "proc mounts host kernel state and is denied",
			driver:     "local",
			options:    map[string]string{"type": "proc", "device": "proc"},
			wantReason: `volume create denied: local volume device "proc" is noncanonical or not allowlisted`,
		},
		{
			name:       "sysfs is denied",
			driver:     "local",
			options:    map[string]string{"type": "sysfs", "device": "sysfs"},
			wantReason: `volume create denied: local volume device "sysfs" is noncanonical or not allowlisted`,
		},
		{
			name:       "cgroup is denied",
			driver:     "local",
			options:    map[string]string{"type": "cgroup", "device": "cgroup"},
			wantReason: `volume create denied: local volume device "cgroup" is noncanonical or not allowlisted`,
		},
		{
			name:       "debugfs with the conventional none device is denied",
			driver:     "local",
			options:    map[string]string{"type": "debugfs", "device": "none"},
			wantReason: `volume create denied: local volume device "none" is noncanonical or not allowlisted`,
		},
		{
			name:       "a filesystem name this build has never heard of is denied",
			driver:     "local",
			options:    map[string]string{"type": "somefsfromthefuture", "device": "whatever"},
			wantReason: `volume create denied: local volume device "whatever" is noncanonical or not allowlisted`,
		},
		{
			name:       "9p is not on the remote allowlist, so its tag is checked as a path",
			driver:     "local",
			options:    map[string]string{"type": "9p", "device": "hostshare", "o": "trans=virtio"},
			wantReason: `volume create denied: local volume device "hostshare" is noncanonical or not allowlisted`,
		},
		{
			name:       "a second spelling of the type key cannot launder a pseudo-filesystem",
			driver:     "local",
			options:    map[string]string{"type": "nfs", "Type": "proc", "device": "proc"},
			wantReason: `volume create denied: local mount options require canonical type, device, and o keys`,
		},

		// overlay names its host paths in the mount data, not in the mount
		// source, so a check that reads only "device" sees nothing while the
		// kernel mounts the host's root.
		{
			name:       "an overlay lowerdir of the host root is denied",
			driver:     "local",
			options:    map[string]string{"type": "overlay", "device": "/safe/ovl", "o": "lowerdir=/,upperdir=/safe/u,workdir=/safe/w"},
			wantReason: `volume create denied: local volume lowerdir path "/" is noncanonical or not allowlisted`,
		},
		{
			name:       "an overlay upperdir outside the allowlist is denied",
			driver:     "local",
			options:    map[string]string{"type": "overlay", "device": "/safe/ovl", "o": "lowerdir=/safe/l,upperdir=/etc,workdir=/safe/w"},
			wantReason: `volume create denied: local volume upperdir path "/etc" is noncanonical or not allowlisted`,
		},
		{
			name:       "an overlay workdir outside the allowlist is denied",
			driver:     "local",
			options:    map[string]string{"type": "overlay", "device": "/safe/ovl", "o": "lowerdir=/safe/l,upperdir=/safe/u,workdir=/var/tmp"},
			wantReason: `volume create denied: local volume workdir path "/var/tmp" is noncanonical or not allowlisted`,
		},
		{
			name:       "one bad entry in a colon-separated lowerdir list is enough",
			driver:     "local",
			options:    map[string]string{"type": "overlay", "device": "/safe/ovl", "o": "lowerdir=/safe/a:/etc"},
			wantReason: `volume create denied: local volume lowerdir path "/etc" is noncanonical or not allowlisted`,
		},
		{
			name:       "the kernel's append spellings are checked too",
			driver:     "local",
			options:    map[string]string{"type": "overlay", "device": "/safe/ovl", "o": "lowerdir=/safe/a,lowerdir+=/,datadir+=/safe/d"},
			wantReason: `volume create denied: local volume lowerdir+ path "/" is noncanonical or not allowlisted`,
		},
		{
			name:       "an overlay directory is checked whatever the type claims to be",
			driver:     "local",
			options:    map[string]string{"type": "nfs", "device": "nfs-server:/exports", "o": "addr=10.0.0.1,lowerdir=/"},
			wantReason: `volume create denied: local volume lowerdir path "/" is noncanonical or not allowlisted`,
		},
		{
			name:    "an overlay entirely inside the allowlist passes",
			driver:  "local",
			options: map[string]string{"type": "overlay", "device": "/safe/ovl", "o": "lowerdir=/safe/l1:/safe/l2,upperdir=/safe/u,workdir=/safe/w"},
		},
		{
			name:    "an escaped colon stays one path instead of splitting into two",
			driver:  "local",
			options: map[string]string{"type": "overlay", "device": "/safe/ovl", "o": `lowerdir=/safe/a\:b`},
		},
		{
			name:    "a real nfs export is untouched by the type allowlist",
			driver:  "local",
			options: map[string]string{"type": "nfs", "device": "nfs-server:/exports", "o": "addr=10.0.0.1,rw,nolock"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := denyLocalVolumeBindDeviceReason(tt.driver, tt.options, allowed, "volume create")
			if got != tt.wantReason {
				t.Fatalf("denyLocalVolumeBindDeviceReason() = %q, want %q", got, tt.wantReason)
			}
		})
	}
}

// TestContainerCreateVolumeMountBlockDevice is the container-create surface of
// the device check: a Mounts entry of Type "volume" whose
// VolumeOptions.DriverConfig hands the local driver a filesystem type and a
// /dev path mounts the host's own storage, and is checked against the same
// AllowedBindMounts a bind source is.
func TestContainerCreateVolumeMountBlockDevice(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		wantReason string
	}{
		{
			name:       "an ext4 block device outside the allowlist is denied",
			body:       `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"ext4","device":"/dev/sda1"}}}}]}}`,
			wantReason: `container create denied: local volume device "/dev/sda1" is noncanonical or not allowlisted`,
		},
		{
			name:       "a device with no type is denied because the daemon would reject the bind-less mount anyway",
			body:       `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"device":"/dev/sda1"}}}}]}}`,
			wantReason: `container create denied: local volume device "/dev/sda1" is noncanonical or not allowlisted`,
		},
		{
			name:       "a btrfs member device inside o is denied",
			body:       `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"btrfs","o":"device=/dev/sdd"}}}}]}}`,
			wantReason: `container create denied: local volume device "/dev/sdd" is noncanonical or not allowlisted`,
		},
		{
			name: "an allowlisted block device passes",
			body: `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"ext4","device":"/dev/sdb1"}}}}]}}`,
		},
		{
			name: "an nfs export is untouched",
			body: `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"nfs","o":"addr=1.2.3.4","device":":/exports/data"}}}}]}}`,
		},
		{
			name: "a non-local driver is untouched",
			body: `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"rexray","Options":{"type":"ext4","device":"/dev/sda1"}}}}]}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := newContainerCreatePolicy(ContainerCreateOptions{AllowedBindMounts: []string{"/safe", "/dev/sdb1"}})
			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(tt.body))

			reason, err := policy.inspect(testLogger(), req, "/containers/create")
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.wantReason {
				t.Fatalf("reason = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

// TestServiceMountBlockDevice is the swarm surface of the device check, on
// both POST /services/create and POST /services/{id}/update.
func TestServiceMountBlockDevice(t *testing.T) {
	tests := []struct {
		name       string
		path       string
		body       string
		wantReason string
	}{
		{
			name:       "an ext4 block device is denied on create",
			path:       "/services/create",
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"ext4","device":"/dev/sda1"}}}}]}}}`,
			wantReason: `service denied: local volume device "/dev/sda1" is noncanonical or not allowlisted`,
		},
		{
			name:       "an xfs block device is denied on update",
			path:       "/v1.53/services/web/update?version=7",
			body:       `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"xfs","device":"/dev/nvme0n1p2"}}}}]}}}`,
			wantReason: `service denied: local volume device "/dev/nvme0n1p2" is noncanonical or not allowlisted`,
		},
		{
			name: "an allowlisted block device passes",
			path: "/services/create",
			body: `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"ext4","device":"/dev/sdb1"}}}}]}}}`,
		},
		{
			name: "an nfs export is untouched",
			path: "/services/create",
			body: `{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:latest","Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"nfs","o":"addr=1.2.3.4","device":":/exports/data"}}}}]}}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := newServicePolicy(ServiceOptions{AllowOfficial: true, AllowedBindMounts: []string{"/safe", "/dev/sdb1"}})
			req := httptest.NewRequest(http.MethodPost, tt.path, strings.NewReader(tt.body))

			reason, err := policy.inspect(testLogger(), req, NormalizePath(req.URL.Path))
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.wantReason {
				t.Fatalf("reason = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

// TestVolumeCreateBlockDevice covers the pre-created half: a volume made with
// a filesystem type over a /dev path is mounted by name later, which the bind
// allowlist never sees at that point.
func TestVolumeCreateBlockDevice(t *testing.T) {
	tests := []struct {
		name       string
		opts       VolumeOptions
		body       string
		wantReason string
	}{
		{
			name:       "driver options stay denied outright when the knob is off",
			opts:       VolumeOptions{AllowedBindMounts: []string{"/safe"}},
			body:       `{"Name":"vol","Driver":"local","DriverOpts":{"type":"ext4","device":"/dev/sda1"}}`,
			wantReason: "volume create denied: driver options are not allowed",
		},
		{
			name:       "an ext4 block device is denied",
			opts:       VolumeOptions{AllowDriverOpts: true, AllowedBindMounts: []string{"/safe"}},
			body:       `{"Name":"vol","Driver":"local","DriverOpts":{"type":"ext4","device":"/dev/sda1"}}`,
			wantReason: `volume create denied: local volume device "/dev/sda1" is noncanonical or not allowlisted`,
		},
		{
			name:       "the Opts spelling is checked too",
			opts:       VolumeOptions{AllowDriverOpts: true, AllowedBindMounts: []string{"/safe"}},
			body:       `{"Name":"vol","Opts":{"type":"xfs","device":"/dev/sda1"}}`,
			wantReason: `volume create denied: local volume device "/dev/sda1" is noncanonical or not allowlisted`,
		},
		{
			name:       "an empty allowlist denies every block device",
			opts:       VolumeOptions{AllowDriverOpts: true},
			body:       `{"Name":"vol","Driver":"local","DriverOpts":{"type":"ext4","device":"/dev/sdb1"}}`,
			wantReason: `volume create denied: local volume device "/dev/sdb1" is noncanonical or not allowlisted`,
		},
		{
			name: "an allowlisted block device passes",
			opts: VolumeOptions{AllowDriverOpts: true, AllowedBindMounts: []string{"/dev/sdb1"}},
			body: `{"Name":"vol","Driver":"local","DriverOpts":{"type":"ext4","device":"/dev/sdb1"}}`,
		},
		{
			name: "an nfs export is untouched",
			opts: VolumeOptions{AllowDriverOpts: true, AllowedBindMounts: []string{"/safe"}},
			body: `{"Name":"vol","Driver":"local","DriverOpts":{"type":"nfs","o":"addr=1.2.3.4","device":":/exports/data"}}`,
		},
		{
			name: "a non-local driver is untouched",
			opts: VolumeOptions{AllowCustomDrivers: true, AllowDriverOpts: true, AllowedBindMounts: []string{"/safe"}},
			body: `{"Name":"vol","Driver":"rexray","DriverOpts":{"type":"ext4","device":"/dev/sda1"}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := newVolumePolicy(tt.opts)
			req := httptest.NewRequest(http.MethodPost, "/volumes/create", strings.NewReader(tt.body))

			reason, err := policy.inspect(testLogger(), req, NormalizePath(req.URL.Path))
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.wantReason {
				t.Fatalf("reason = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

// TestLibpodVolumeCreateBlockDevice is TestVolumeCreateBlockDevice's libpod
// counterpart: Podman's local driver takes the same type/device options under
// the "Options" wire key.
func TestLibpodVolumeCreateBlockDevice(t *testing.T) {
	tests := []struct {
		name       string
		opts       VolumeOptions
		body       string
		wantReason string
	}{
		{
			name:       "an xfs block device is denied",
			opts:       VolumeOptions{AllowDriverOpts: true, AllowedBindMounts: []string{"/safe"}},
			body:       `{"Name":"vol","Driver":"local","Options":{"type":"xfs","device":"/dev/nvme0n1"}}`,
			wantReason: `libpod volume create denied: local volume device "/dev/nvme0n1" is noncanonical or not allowlisted`,
		},
		{
			name:       "a device with no type is denied because the daemon would reject the bind-less mount anyway",
			opts:       VolumeOptions{AllowDriverOpts: true, AllowedBindMounts: []string{"/safe"}},
			body:       `{"Name":"vol","Driver":"local","Options":{"device":"/dev/sda1"}}`,
			wantReason: `libpod volume create denied: local volume device "/dev/sda1" is noncanonical or not allowlisted`,
		},
		{
			name: "an allowlisted block device passes",
			opts: VolumeOptions{AllowDriverOpts: true, AllowedBindMounts: []string{"/dev/sdb1"}},
			body: `{"Name":"vol","Driver":"local","Options":{"type":"ext4","device":"/dev/sdb1"}}`,
		},
		{
			name: "an nfs export is untouched",
			opts: VolumeOptions{AllowDriverOpts: true, AllowedBindMounts: []string{"/safe"}},
			body: `{"Name":"vol","Driver":"local","Options":{"type":"nfs","o":"addr=1.2.3.4","device":":/exports/data"}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := newVolumePolicy(tt.opts)
			req := httptest.NewRequest(http.MethodPost, "/libpod/volumes/create", strings.NewReader(tt.body))

			reason, err := policy.inspectLibpod(testLogger(), req, NormalizePath(req.URL.Path))
			if err != nil {
				t.Fatalf("inspectLibpod() error = %v", err)
			}
			if reason != tt.wantReason {
				t.Fatalf("reason = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

// TestLocalVolumeHostFilesystemEntryPoints replays the pseudo-filesystem and
// overlay cases through every route that reaches the shared helper, because
// the three carry the options map in three different fields and a check that
// only ran on one of them would leave the other two open: container create
// takes it as Mounts[].VolumeOptions.DriverConfig.Options, Docker volume
// create as DriverOpts, and the libpod twin as Options. Container create is
// the one that needs no opt-in — it has no allow_driver_opts gate in front of
// it — so it is the surface that matters most.
func TestLocalVolumeHostFilesystemEntryPoints(t *testing.T) {
	allowed := []string{"/dev/sdb1", "/safe/ovl", "/safe/l", "/safe/u", "/safe/w"}

	tests := []struct {
		name       string
		options    string
		wantSuffix string
	}{
		{
			name:       "proc",
			options:    `{"type":"proc","device":"proc"}`,
			wantSuffix: ` denied: local volume device "proc" is noncanonical or not allowlisted`,
		},
		{
			name:       "sysfs",
			options:    `{"type":"sysfs","device":"sysfs"}`,
			wantSuffix: ` denied: local volume device "sysfs" is noncanonical or not allowlisted`,
		},
		{
			name:       "cgroup",
			options:    `{"type":"cgroup","device":"cgroup"}`,
			wantSuffix: ` denied: local volume device "cgroup" is noncanonical or not allowlisted`,
		},
		{
			name:       "debugfs",
			options:    `{"type":"debugfs","device":"none"}`,
			wantSuffix: ` denied: local volume device "none" is noncanonical or not allowlisted`,
		},
		{
			name:       "overlay lowerdir of the host root",
			options:    `{"type":"overlay","device":"/safe/ovl","o":"lowerdir=/,upperdir=/safe/u,workdir=/safe/w"}`,
			wantSuffix: ` denied: local volume lowerdir path "/" is noncanonical or not allowlisted`,
		},
		{
			name:       "overlay whose device is not allowlisted either",
			options:    `{"type":"overlay","device":"overlay","o":"lowerdir=/,upperdir=/safe/u,workdir=/safe/w"}`,
			wantSuffix: ` denied: local volume device "overlay" is noncanonical or not allowlisted`,
		},
		{
			name:       "ext4 over a raw block device",
			options:    `{"type":"ext4","device":"/dev/sda1"}`,
			wantSuffix: ` denied: local volume device "/dev/sda1" is noncanonical or not allowlisted`,
		},
		{
			name:       "a second type key cannot launder a pseudo-filesystem",
			options:    `{"type":"nfs","Type":"proc","device":"proc"}`,
			wantSuffix: ` denied: local mount options require canonical type, device, and o keys`,
		},
		{
			name:    "a real nfs export still passes",
			options: `{"type":"nfs","device":"nfs-server:/exports","o":"addr=10.0.0.1,rw"}`,
		},
		{
			name:    "an allowlisted block device still passes",
			options: `{"type":"ext4","device":"/dev/sdb1"}`,
		},
		{
			name:    "an overlay entirely inside the allowlist still passes",
			options: `{"type":"overlay","device":"/safe/ovl","o":"lowerdir=/safe/l,upperdir=/safe/u,workdir=/safe/w"}`,
		},
		{
			name:    "a tmpfs quota volume still passes",
			options: `{"type":"tmpfs","o":"size=100m,noexec,nosuid,nodev"}`,
		},
	}

	surfaces := []struct {
		name    string
		subject string
		body    func(options string) string
		inspect func(t *testing.T, body string) (string, error)
	}{
		{
			name:    "containers/create",
			subject: "container create",
			body: func(options string) string {
				return `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":` + options + `}}}]}}`
			},
			inspect: func(t *testing.T, body string) (string, error) {
				t.Helper()
				policy := newContainerCreatePolicy(ContainerCreateOptions{AllowedBindMounts: allowed})
				req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(body))
				return policy.inspect(testLogger(), req, "/containers/create")
			},
		},
		{
			name:    "volumes/create",
			subject: "volume create",
			body: func(options string) string {
				return `{"Name":"vol","Driver":"local","DriverOpts":` + options + `}`
			},
			inspect: func(t *testing.T, body string) (string, error) {
				t.Helper()
				policy := newVolumePolicy(VolumeOptions{AllowDriverOpts: true, AllowedBindMounts: allowed})
				req := httptest.NewRequest(http.MethodPost, "/volumes/create", strings.NewReader(body))
				return policy.inspect(testLogger(), req, NormalizePath(req.URL.Path))
			},
		},
		{
			name:    "libpod/volumes/create",
			subject: "libpod volume create",
			body: func(options string) string {
				return `{"Name":"vol","Driver":"local","Options":` + options + `}`
			},
			inspect: func(t *testing.T, body string) (string, error) {
				t.Helper()
				policy := newVolumePolicy(VolumeOptions{AllowDriverOpts: true, AllowedBindMounts: allowed})
				req := httptest.NewRequest(http.MethodPost, "/libpod/volumes/create", strings.NewReader(body))
				return policy.inspectLibpod(testLogger(), req, NormalizePath(req.URL.Path))
			},
		},
	}

	for _, surface := range surfaces {
		t.Run(surface.name, func(t *testing.T) {
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					want := ""
					if tt.wantSuffix != "" {
						want = surface.subject + tt.wantSuffix
					}
					got, err := surface.inspect(t, surface.body(tt.options))
					if err != nil {
						t.Fatalf("inspect() error = %v", err)
					}
					if got != want {
						t.Fatalf("reason = %q, want %q", got, want)
					}
				})
			}
		})
	}
}

// TestSplitOverlayDirList pins the one piece of parsing this file does that
// the kernel also does: an overlayfs directory list splits on ":" only where
// the separator is unescaped, so a path carrying a literal colon stays one
// path and is compared against the allowlist as the directory the kernel
// actually mounts.
func TestSplitOverlayDirList(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  []string
	}{
		{name: "a single path", value: "/lower", want: []string{"/lower"}},
		{name: "a two-entry list", value: "/a:/b", want: []string{"/a", "/b"}},
		{name: "an escaped colon stays one path", value: `/a\:b`, want: []string{"/a:b"}},
		{name: "an escaped backslash", value: `/a\\:/b`, want: []string{`/a\`, "/b"}},
		{name: "a trailing backslash escapes nothing", value: `/a\`, want: []string{`/a\`}},
		{name: "an empty entry is still an entry", value: "/a::/b", want: []string{"/a", "", "/b"}},
		{name: "an empty value", value: "", want: []string{""}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := splitOverlayDirList(tt.value); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("splitOverlayDirList(%q) = %#v, want %#v", tt.value, got, tt.want)
			}
		})
	}
}

func TestContainerCreateInlineTmpfsPrivilegePolicy(t *testing.T) {
	for _, tc := range []struct {
		name       string
		options    string
		allow      bool
		wantReason string
	}{
		{name: "restricted tmpfs", options: "noexec,nosuid,nodev"},
		{name: "exec overrides noexec", options: "noexec,nosuid,nodev,exec", wantReason: "local tmpfs volume options enable"},
		{name: "suid overrides nosuid", options: "noexec,nosuid,nodev,suid", wantReason: "local tmpfs volume options enable"},
		{name: "dev overrides nodev", options: "noexec,nosuid,nodev,dev", wantReason: "local tmpfs volume options enable"},
		{name: "kernel defaults are privileged", options: "size=16m", wantReason: "unless o lists noexec,nosuid,nodev"},
		{name: "explicit privilege grant", options: "exec,suid,dev", allow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"data","Target":"/data","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"tmpfs","device":"tmpfs","o":"` + tc.options + `"}}}}]}}`
			policy := newContainerCreatePolicy(ContainerCreateOptions{AllowTmpfsPrivilegedOptions: tc.allow})
			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(body))
			reason, err := policy.inspect(testLogger(), req, "/containers/create")
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if tc.wantReason == "" {
				if reason != "" {
					t.Fatalf("inspect() denied allowed inline tmpfs: %s", reason)
				}
			} else if !strings.Contains(reason, tc.wantReason) {
				t.Fatalf("inspect() reason = %q, want %q", reason, tc.wantReason)
			}
		})
	}
}

func TestContainerCreateTmpfsDriverSelection(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, driver string
		deny         bool
	}{
		{name: "default local driver", deny: true},
		{name: "explicit local driver", driver: "local", deny: true},
		{name: "other driver", driver: "custom"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body := `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"data","Target":"/data","VolumeOptions":{"DriverConfig":{"Name":"` + tt.driver + `","Options":{"type":"tmpfs","o":"exec,suid,dev"}}}}]}}`
			policy := newContainerCreatePolicy(ContainerCreateOptions{})
			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(body))
			reason, err := policy.inspect(testLogger(), req, "/containers/create")
			if err != nil {
				t.Fatal(err)
			}
			if tt.deny {
				if !strings.Contains(reason, "local tmpfs volume options enable") {
					t.Fatalf("local driver reason=%q, want tmpfs privilege refusal", reason)
				}
			} else if reason != "" {
				t.Fatalf("non-local driver received local-driver refusal: %s", reason)
			}
		})
	}
}

func TestLocalVolumeOverlaySinglePathsUseExactGrants(t *testing.T) {
	for _, tt := range []struct{ options, path string }{
		{`upperdir=/fixtures/name:part`, `/fixtures/name:part`},
		{`workdir=/fixtures/name\:part`, `/fixtures/name:part`},
		{`lowerdir+=/fixtures/name:part`, `/fixtures/name:part`},
		{`datadir+=/fixtures/name:part`, `/fixtures/name:part`},
	} {
		t.Run(tt.options, func(t *testing.T) {
			options := map[string]string{"type": "overlay", "device": "/fixtures/device", "o": tt.options}
			if got := denyLocalVolumeBindDeviceReason("local", options, []string{"/fixtures/device", tt.path}, "volume create"); got != "" {
				t.Fatalf("denied an explicitly granted path: %q", got)
			}
		})
	}
}

func TestLocalVolumeHostBackedMountRequiresPrimarySource(t *testing.T) {
	for _, tt := range []struct{ name, fsType, options string }{
		{"bind", "none", "bind"},
		{"block filesystem", "ext4", ""},
		{"overlay", "overlay", "lowerdir=/fixtures/layer"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			options := map[string]string{"type": tt.fsType, "o": tt.options}
			if got := denyLocalVolumeBindDeviceReason("local", options, []string{"/fixtures/layer"}, "volume create"); got == "" {
				t.Fatal("permitted a host-backed mount without a primary source")
			}
		})
	}
}

func TestLocalVolumeOverlayDenialOrder(t *testing.T) {
	for _, tt := range []struct{ options, want string }{
		{"lowerdir=/z:/a", `volume create denied: local volume lowerdir path "/a" is noncanonical or not allowlisted`},
		{"upperdir=/a,lowerdir=/z", `volume create denied: local volume lowerdir path "/z" is noncanonical or not allowlisted`},
	} {
		t.Run(tt.options, func(t *testing.T) {
			got := denyLocalVolumeBindDeviceReason("local", map[string]string{"type": "overlay", "device": "/safe/overlay", "o": tt.options}, []string{"/safe/overlay"}, "volume create")
			if got != tt.want {
				t.Fatalf("denial=%q, want %q", got, tt.want)
			}
		})
	}
}
