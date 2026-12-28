package config

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func fieldsRule(id string, set ContainerFieldsMutationConfig, surfaces ...string) MutationRuleConfig {
	return MutationRuleConfig{ID: id, Surfaces: surfaces, SetContainerFields: &set}
}

func TestValidateMutationSetContainerFields(t *testing.T) {
	text := func(s string) *string { return &s }
	restart := func(name string, count int) *ContainerRestartPolicyMutationConfig {
		return &ContainerRestartPolicyMutationConfig{Name: name, MaximumRetryCount: count}
	}
	options := func(n int) map[string]string {
		out := map[string]string{}
		for i := range n {
			out["o"+strings.Repeat("x", i)] = "v"
		}
		return out
	}
	tests := []struct {
		name string
		set  ContainerFieldsMutationConfig
		want string // empty means valid
	}{
		{"user", ContainerFieldsMutationConfig{User: text("1000:1000")}, ""},
		{"cleared security_opt", ContainerFieldsMutationConfig{SecurityOpt: []string{}}, ""},
		{"most security_opt", ContainerFieldsMutationConfig{SecurityOpt: slices.Repeat([]string{"a"}, 32)}, ""},
		{"most log options", ContainerFieldsMutationConfig{LogConfig: &ContainerLogMutationConfig{Type: "json-file", Config: options(32)}}, ""},
		{"on-failure count", ContainerFieldsMutationConfig{RestartPolicy: restart("on-failure", 3)}, ""},
		{"restart no", ContainerFieldsMutationConfig{RestartPolicy: restart("no", 0)}, ""},
		{"restart unless-stopped", ContainerFieldsMutationConfig{RestartPolicy: restart("unless-stopped", 0)}, ""},
		{"longest string", ContainerFieldsMutationConfig{User: text(strings.Repeat("a", 4096))}, ""},
		{"dots in a name", ContainerFieldsMutationConfig{CgroupParent: text("/a..b")}, ""},

		{"nothing set", ContainerFieldsMutationConfig{}, "set_container_fields must contain at least one field"},
		{"empty user", ContainerFieldsMutationConfig{User: text("")}, "user is required"},
		{"padded user", ContainerFieldsMutationConfig{User: text(" 1000")}, "user must not contain whitespace"},
		{"inner space", ContainerFieldsMutationConfig{NetworkMode: text("my net")}, "network_mode must not contain whitespace"},
		{"empty network", ContainerFieldsMutationConfig{NetworkMode: text("")}, "network_mode is required"},
		{"control", ContainerFieldsMutationConfig{User: text("a\x01")}, "control characters"},
		{"NUL", ContainerFieldsMutationConfig{CgroupParent: text("/a\x00")}, "control characters"},
		{"too long", ContainerFieldsMutationConfig{User: text(strings.Repeat("a", 4097))}, "exceeds 4096 bytes"},
		{"empty cgroup", ContainerFieldsMutationConfig{CgroupParent: text("")}, "cgroup_parent is required"},
		{"dotdot cgroup", ContainerFieldsMutationConfig{CgroupParent: text("/a/../b")}, "'..' component"},
		{"empty security_opt entry", ContainerFieldsMutationConfig{SecurityOpt: []string{""}}, "security_opt[0] is required"},
		{"too many security_opt", ContainerFieldsMutationConfig{SecurityOpt: slices.Repeat([]string{"a"}, 33)}, "at most 32 entries"},
		{"restart name", ContainerFieldsMutationConfig{RestartPolicy: restart("sometimes", 0)}, "restart_policy.name"},
		{"restart unnamed", ContainerFieldsMutationConfig{RestartPolicy: restart("", 0)}, "restart_policy.name"},
		{"negative count", ContainerFieldsMutationConfig{RestartPolicy: restart("on-failure", -1)}, "must not be negative"},
		{"count with always", ContainerFieldsMutationConfig{RestartPolicy: restart("always", 1)}, "on-failure only"},
		{"log without type", ContainerFieldsMutationConfig{LogConfig: &ContainerLogMutationConfig{}}, "log_config.type is required"},
		{"too many log options", ContainerFieldsMutationConfig{LogConfig: &ContainerLogMutationConfig{Type: "a", Config: options(33)}}, "at most 32 entries"},
		{"empty option name", ContainerFieldsMutationConfig{LogConfig: &ContainerLogMutationConfig{Type: "a", Config: map[string]string{"": "v"}}}, "option name is required"},
		{"option control", ContainerFieldsMutationConfig{LogConfig: &ContainerLogMutationConfig{Type: "a", Config: map[string]string{"k": "a\n"}}}, "control characters"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Defaults()
			cfg.Mutations.Rules = []MutationRuleConfig{fieldsRule("r", tt.set, "container_create")}
			if tt.want == "" {
				if errs := validateMutationsConfig(&cfg); len(errs) != 0 {
					t.Fatalf("rejected: %v", errs)
				}
				return
			}
			assertValidationErrorContains(t, &cfg, tt.want)
		})
	}
}

func TestValidateMutationSetContainerFieldsSurfacesAndOverlaps(t *testing.T) {
	user, other := "1000", "agents"
	set := ContainerFieldsMutationConfig{User: &user}
	for _, surface := range []string{"service_create", "service_update"} {
		t.Run(surface, func(t *testing.T) {
			cfg := Defaults()
			cfg.Mutations.Rules = []MutationRuleConfig{fieldsRule("r", set, surface)}
			assertValidationErrorContains(t, &cfg, "applies to container_create and libpod_container_create only")
		})
	}

	for _, mode := range []string{"enforce", "warn", "audit"} {
		t.Run("overlap with "+mode, func(t *testing.T) {
			cfg := Defaults()
			second := fieldsRule("b", set, "container_create")
			second.Mode = mode
			cfg.Mutations.Rules = []MutationRuleConfig{fieldsRule("a", set, "container_create"), second}
			assertValidationErrorContains(t, &cfg, "set_container_fields.user overlaps mutations.rules[0]")
		})
	}

	cfg := Defaults()
	cfg.Mutations.Rules = []MutationRuleConfig{
		fieldsRule("a", set, "container_create"),
		fieldsRule("b", ContainerFieldsMutationConfig{NetworkMode: &other}, "container_create"),
	}
	if errs := validateMutationsConfig(&cfg); len(errs) != 0 {
		t.Fatalf("rules setting different fields rejected: %v", errs)
	}

	both := fieldsRule("r", set, "container_create")
	both.InjectLabels = &InjectLabelsMutationConfig{Labels: map[string]string{"a": "b"}}
	cfg.Mutations.Rules = []MutationRuleConfig{both}
	assertValidationErrorContains(t, &cfg, "exactly one of inject_labels, remap_image, remap_bind_source or set_container_fields is required, got both")
}

func setFieldsYAML(body string) []byte {
	return []byte("mutations:\n  rules:\n    - id: r\n      surfaces: [container_create]\n      set_container_fields:\n" + body)
}

func TestLoadMutationSetContainerFields(t *testing.T) {
	cfg, err := LoadBytes(setFieldsYAML(`        user: "1000:1000"
        network_mode: agents
        security_opt: ["no-new-privileges:true"]
        restart_policy: { name: on-failure, maximum_retry_count: 3 }
        log_config: { type: json-file, config: { max-size: 10m, Tag: a, tag: b, com.Example.Opt: c } }
        cgroup_parent: /agents
`))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if errs := validateMutationsConfig(cfg); len(errs) != 0 {
		t.Fatalf("invalid: %v", errs)
	}
	got := cfg.Mutations.Rules[0].SetContainerFields
	wantOptions := map[string]string{"max-size": "10m", "Tag": "a", "tag": "b", "com.Example.Opt": "c"}
	if !reflect.DeepEqual(got.LogConfig.Config, wantOptions) {
		t.Fatalf("log options = %#v, want %#v", got.LogConfig.Config, wantOptions)
	}
	if *got.User != "1000:1000" || *got.NetworkMode != "agents" || *got.CgroupParent != "/agents" ||
		got.RestartPolicy.Name != "on-failure" || got.RestartPolicy.MaximumRetryCount != 3 {
		t.Fatalf("decoded = %+v", got)
	}
	opts := cfg.Mutations.ToFilterOptions().Rules[0].SetContainerFields
	if opts.RestartPolicy.MaximumRetryCount != 3 || opts.LogConfig.Type != "json-file" || *opts.User != "1000:1000" {
		t.Fatalf("filter options = %+v", opts)
	}

	cfg, err = LoadBytes(setFieldsYAML("        restart_policy: { name: no }\n"))
	if err != nil || cfg.Mutations.Rules[0].SetContainerFields.RestartPolicy.Name != "no" {
		t.Fatalf("unquoted no: %v", err)
	}
}

func TestLoadMutationSetContainerFieldsStrict(t *testing.T) {
	tests := map[string]string{
		"unknown field":            "        usr: a\n",
		"unknown restart key":      "        restart_policy: { name: always, retries: 1 }\n",
		"unknown log key":          "        log_config: { type: a, options: {} }\n",
		"number as user":           "        user: 1000\n",
		"number as log option":     "        log_config: { type: a, config: { max-file: 3 } }\n",
		"shadowed option spelling": "        log_config: { type: a, config: { Tag: 3, tag: b } }\n",
		"string as count":          "        restart_policy: { name: on-failure, maximum_retry_count: \"3\" }\n",
		"fractional count":         "        restart_policy: { name: on-failure, maximum_retry_count: 2.5 }\n",
		"string as list":           "        security_opt: a\n",
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadBytes(setFieldsYAML(body)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// Unset and [] mean different things for security_opt, and every comparison of
// two configs has to keep them apart.
func TestMutationSecurityOptEmptyIsNotUnset(t *testing.T) {
	load := func(body string) *Config {
		t.Helper()
		cfg, err := LoadBytes(setFieldsYAML("        user: a\n" + body))
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		return cfg
	}
	unset, empty := load(""), load("        security_opt: []\n")
	if unset.Mutations.Rules[0].SetContainerFields.SecurityOpt != nil {
		t.Fatal("unset security_opt is not nil")
	}
	if got := empty.Mutations.Rules[0].SetContainerFields.SecurityOpt; got == nil || len(got) != 0 {
		t.Fatalf("security_opt: [] decoded as %#v", got)
	}
	if empty.Mutations.ToFilterOptions().Rules[0].SetContainerFields.SecurityOpt == nil {
		t.Fatal("filter options lost the empty list")
	}

	const path = "mutations.rules[0].set_container_fields.security_opt"
	for _, tc := range []struct {
		before, after *Config
		kind          string
	}{{unset, empty, "added"}, {empty, unset, "removed"}} {
		got := PolicyChanges(AdminProjection(tc.before), AdminProjection(tc.after))
		if want := []PolicyChange{{path, tc.kind}}; !reflect.DeepEqual(got, want) {
			t.Fatalf("changes = %v, want %v", got, want)
		}
	}
	if got := PolicyChanges(empty, load("        security_opt: []\n")); len(got) != 0 {
		t.Fatalf("equal configs report %v", got)
	}

	// The policy version digest is taken over this encoding.
	before, _ := json.Marshal(AdminProjection(unset))
	after, _ := json.Marshal(AdminProjection(empty))
	if string(before) == string(after) {
		t.Fatal("unset and [] encode alike")
	}
}

func TestValidateMutationSetContainerFieldsLibpod(t *testing.T) {
	text := func(s string) *string { return &s }
	const secret = "fixture-private-value"
	tests := []struct {
		name string
		set  ContainerFieldsMutationConfig
		want string
	}{
		{"pod network", ContainerFieldsMutationConfig{NetworkMode: text("pod")}, `network_mode "pod" cannot be applied to libpod_container_create`},
		{"network options", ContainerFieldsMutationConfig{NetworkMode: text("agents:ip=10.0.0.5")}, "per-network options"},
		{"network list", ContainerFieldsMutationConfig{NetworkMode: text("a,b")}, "lists of networks"},
		{"empty container", ContainerFieldsMutationConfig{NetworkMode: text("container:")}, "needs a value"},
		{"label nested", ContainerFieldsMutationConfig{SecurityOpt: []string{"no-new-privileges", "label=nested"}}, `security_opt[1] "label=nested" cannot be applied`},
		{"unknown security opt", ContainerFieldsMutationConfig{SecurityOpt: []string{"writable-cgroups=true"}}, `security_opt[0] "writable-cgroups=true" cannot be applied`},
		{"inline seccomp", ContainerFieldsMutationConfig{SecurityOpt: []string{`seccomp={}`}}, "not an inline profile"},
		{"driver option", ContainerFieldsMutationConfig{LogConfig: &ContainerLogMutationConfig{Type: "k8s-file", Config: map[string]string{"driver": secret}}}, "set type instead"},
		{"bad size", ContainerFieldsMutationConfig{LogConfig: &ContainerLogMutationConfig{Type: "k8s-file", Config: map[string]string{"max-size": "big"}}}, "max-size must be a size"},
		{"expressible", ContainerFieldsMutationConfig{
			NetworkMode: text("pasta:-T,80"),
			SecurityOpt: []string{"no-new-privileges:true", "seccomp=unconfined", "label:disable"},
			LogConfig:   &ContainerLogMutationConfig{Type: "k8s-file", Config: map[string]string{"max-size": "10m", "path": "/l"}},
		}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Defaults()
			// A compat-only rule takes the same value.
			cfg.Mutations.Rules = []MutationRuleConfig{fieldsRule("r", tt.set, "container_create")}
			if errs := validateMutationsConfig(&cfg); len(errs) != 0 {
				t.Fatalf("container_create rejected: %v", errs)
			}
			cfg.Mutations.Rules = []MutationRuleConfig{fieldsRule("r", tt.set, "container_create", "libpod_container_create")}
			errs := strings.Join(validateMutationsConfig(&cfg), "\n")
			switch {
			case tt.want == "" && errs != "":
				t.Fatalf("rejected: %s", errs)
			case !strings.Contains(errs, tt.want):
				t.Fatalf("errors %q do not contain %q", errs, tt.want)
			case strings.Contains(errs, secret):
				t.Fatalf("errors repeat a log option value: %s", errs)
			}
		})
	}
}
