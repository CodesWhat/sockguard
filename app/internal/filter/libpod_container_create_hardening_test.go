package filter

import "testing"

// libpod_container_create_hardening_test.go covers the four requirements the
// libpod create enforces since they were wired to the same keys as
// container_create: require_no_new_privileges, require_drop_all_capabilities,
// required_labels and deny_selinux_label_override. The parity harness holds
// them against the compat side; this file pins the libpod behavior itself.

func TestLibpodContainerCreateRequireNoNewPrivileges(t *testing.T) {
	const want = "libpod container create denied: no-new-privileges is required (set no_new_privileges to true)"
	policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true, RequireNoNewPrivileges: true})
	tests := []struct {
		name string
		body string
		want string
	}{
		{"absent", `{"image":"alpine"}`, want},
		{"false", `{"image":"alpine","no_new_privileges":false}`, want},
		{"true", `{"image":"alpine","no_new_privileges":true}`, ""},
		{"upper-case key", `{"image":"alpine","No_New_Privileges":true}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := inspectLibpod(t, policy, []byte(tt.body)); got != tt.want {
				t.Fatalf("reason = %q, want %q", got, tt.want)
			}
		})
	}
	off := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true})
	if got := inspectLibpod(t, off, []byte(`{"image":"alpine"}`)); got != "" {
		t.Fatalf("denied without require_no_new_privileges: %q", got)
	}
}

func TestLibpodContainerCreateRequireDropAllCapabilities(t *testing.T) {
	const want = `libpod container create denied: cap_drop must include "ALL"`
	policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true, RequireDropAllCapabilities: true})
	tests := []struct {
		name string
		body string
		want string
	}{
		{"absent", `{"image":"alpine"}`, want},
		{"empty", `{"image":"alpine","cap_drop":[]}`, want},
		{"partial", `{"image":"alpine","cap_drop":["NET_RAW"]}`, want},
		{"all", `{"image":"alpine","cap_drop":["ALL"]}`, ""},
		{"lower-case all", `{"image":"alpine","cap_drop":[" all "]}`, ""},
		{"all with others", `{"image":"alpine","cap_drop":["NET_RAW","ALL"]}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := inspectLibpod(t, policy, []byte(tt.body)); got != tt.want {
				t.Fatalf("reason = %q, want %q", got, tt.want)
			}
		})
	}
	off := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true})
	if got := inspectLibpod(t, off, []byte(`{"image":"alpine"}`)); got != "" {
		t.Fatalf("denied without require_drop_all_capabilities: %q", got)
	}
}

func TestLibpodContainerCreateRequiredLabels(t *testing.T) {
	policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true, RequiredLabels: []string{"owner", " team "}})
	tests := []struct {
		name string
		body string
		want string
	}{
		{"no labels", `{"image":"alpine"}`, `libpod container create denied: required label "owner" is missing or empty`},
		{"null labels", `{"image":"alpine","labels":null}`, `libpod container create denied: required label "owner" is missing or empty`},
		{"blank value", `{"image":"alpine","labels":{"owner":"  ","team":"a"}}`, `libpod container create denied: required label "owner" is missing or empty`},
		{"second label missing", `{"image":"alpine","labels":{"owner":"a"}}`, `libpod container create denied: required label "team" is missing or empty`},
		{"both present", `{"image":"alpine","labels":{"owner":"a","team":"b"}}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := inspectLibpod(t, policy, []byte(tt.body)); got != tt.want {
				t.Fatalf("reason = %q, want %q", got, tt.want)
			}
		})
	}
	off := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true})
	if got := inspectLibpod(t, off, []byte(`{"image":"alpine"}`)); got != "" {
		t.Fatalf("denied without required_labels: %q", got)
	}
}

func TestLibpodContainerCreateDenySelinuxLabelOverride(t *testing.T) {
	override := func(entry string) string {
		return `libpod container create denied: selinux label override "` + entry + `" is not allowed (set deny_selinux_label_override: false to permit)`
	}
	const disable = "libpod container create denied: selinux disable is not allowed"
	tests := []struct {
		name string
		opts LibpodContainerCreateOptions
		body string
		want string
	}{
		{"type override denied", LibpodContainerCreateOptions{DenySelinuxLabelOverride: true}, `{"image":"alpine","selinux_opts":["type:spc_t"]}`, override("type:spc_t")},
		{"level override denied", LibpodContainerCreateOptions{DenySelinuxLabelOverride: true}, `{"image":"alpine","selinux_opts":["level:s0:c1,c2"]}`, override("level:s0:c1,c2")},
		{"user and role denied", LibpodContainerCreateOptions{DenySelinuxLabelOverride: true}, `{"image":"alpine","selinux_opts":["user:system_u","role:system_r"]}`, override("user:system_u")},
		{"disable alone passes the override gate", LibpodContainerCreateOptions{DenySelinuxLabelOverride: true}, `{"image":"alpine","selinux_opts":["disable"]}`, ""},
		{"disable then override denied", LibpodContainerCreateOptions{DenySelinuxLabelOverride: true}, `{"image":"alpine","selinux_opts":["disable","type:spc_t"]}`, override("type:spc_t")},
		{"no opts", LibpodContainerCreateOptions{DenySelinuxLabelOverride: true}, `{"image":"alpine"}`, ""},
		{"blank entry ignored", LibpodContainerCreateOptions{DenySelinuxLabelOverride: true}, `{"image":"alpine","selinux_opts":[" "]}`, ""},
		{"label_nested denied", LibpodContainerCreateOptions{DenySelinuxLabelOverride: true}, `{"image":"alpine","label_nested":true}`, override("nested")},
		{"label_nested false passes", LibpodContainerCreateOptions{DenySelinuxLabelOverride: true}, `{"image":"alpine","label_nested":false}`, ""},
		{"label_nested passes under deny_selinux_disable only", LibpodContainerCreateOptions{DenySelinuxDisable: true}, `{"image":"alpine","label_nested":true}`, ""},
		{"label_nested passes by default", LibpodContainerCreateOptions{}, `{"image":"alpine","label_nested":true}`, ""},
		{"override passes by default", LibpodContainerCreateOptions{}, `{"image":"alpine","selinux_opts":["type:spc_t"]}`, ""},
		{"disable gate unchanged", LibpodContainerCreateOptions{DenySelinuxDisable: true}, `{"image":"alpine","selinux_opts":["disable"]}`, disable},
		{"disable gate leaves override alone", LibpodContainerCreateOptions{DenySelinuxDisable: true}, `{"image":"alpine","selinux_opts":["type:spc_t"]}`, ""},
		{"both gates, disable first", LibpodContainerCreateOptions{DenySelinuxDisable: true, DenySelinuxLabelOverride: true}, `{"image":"alpine","selinux_opts":["disable"]}`, disable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.opts.AllowSystemdMode = true
			if got := inspectLibpod(t, newLibpodContainerCreatePolicy(tt.opts), []byte(tt.body)); got != tt.want {
				t.Fatalf("reason = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLibpodContainerCreateDenyNamespacePathMode(t *testing.T) {
	const want = "libpod container create denied: network namespace path mode is not allowed"
	tests := []struct {
		name string
		opts LibpodContainerCreateOptions
		body string
		want string
	}{
		{"path denied with host open", LibpodContainerCreateOptions{AllowHostNetwork: true, DenyNamespacePathMode: true}, `{"image":"alpine","netns":{"nsmode":"path","value":"/proc/1/ns/net"}}`, want},
		{"host still passes", LibpodContainerCreateOptions{AllowHostNetwork: true, DenyNamespacePathMode: true}, `{"image":"alpine","netns":{"nsmode":"host"}}`, ""},
		{"path passes without the knob", LibpodContainerCreateOptions{AllowHostNetwork: true}, `{"image":"alpine","netns":{"nsmode":"path","value":"/proc/1/ns/net"}}`, ""},
		{"host gate keeps its own reason", LibpodContainerCreateOptions{DenyNamespacePathMode: true}, `{"image":"alpine","netns":{"nsmode":"path","value":"/proc/1/ns/net"}}`, "libpod container create denied: network namespace joined by path is not allowed"},
		{"other namespaces are not covered", LibpodContainerCreateOptions{AllowHostPID: true, DenyNamespacePathMode: true}, `{"image":"alpine","pidns":{"nsmode":"path","value":"/proc/1/ns/pid"}}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.opts.AllowSystemdMode = true
			if got := inspectLibpod(t, newLibpodContainerCreatePolicy(tt.opts), []byte(tt.body)); got != tt.want {
				t.Fatalf("reason = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLibpodContainerCreateAppArmorDefaultSynonyms(t *testing.T) {
	const notListed = `libpod container create denied: apparmor profile "default" is not in the allowed list`
	tests := []struct {
		name    string
		allowed []string
		body    string
		want    string
	}{
		{"unset, docker-default listed", []string{"docker-default"}, `{"image":"alpine"}`, ""},
		{"unset, runtime/default listed", []string{"runtime/default"}, `{"image":"alpine"}`, ""},
		{"unset, default listed", []string{"default"}, `{"image":"alpine"}`, ""},
		{"unset, other profile listed", []string{"my-profile"}, `{"image":"alpine"}`, notListed},
		{"explicit docker-default still has to be listed", []string{"runtime/default"}, `{"image":"alpine","apparmor_profile":"docker-default"}`, `libpod container create denied: apparmor profile "docker-default" is not in the allowed list`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowedAppArmorProfiles: tt.allowed, AllowSystemdMode: true})
			if got := inspectLibpod(t, policy, []byte(tt.body)); got != tt.want {
				t.Fatalf("reason = %q, want %q", got, tt.want)
			}
		})
	}
}
