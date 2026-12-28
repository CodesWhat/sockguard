package filter

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// mutation_fields_libpod.go maps set_container_fields onto the SpecGenerator
// body of POST /libpod/containers/create. The config values are read the way
// the Podman CLI reads the matching flag (pkg/specgenutil/specgen.go and
// ParseNetworkFlag in pkg/specgen/namespaces.go, v4.9 and v5.8), because the
// daemon takes the already-split fields.

const libpodDefaultNetworkName = "default"

// libpodNetworkChoice is one network_mode value in SpecGenerator terms.
type libpodNetworkChoice struct {
	nsmode string
	value  string
	// keep is the Networks entry whose client settings survive.
	keep string
	// join adds the keep entry when the client didn't send it.
	join bool
	// options is SpecGenerator.NetworkOptions, set for pasta and slirp4netns.
	options map[string]any
}

func parseLibpodNetworkMode(mode string) (libpodNetworkChoice, error) {
	name, rest, hasRest := strings.Cut(mode, ":")
	switch {
	case mode == "pod":
		return libpodNetworkChoice{}, errors.New(`"pod" takes the network from a pod the client chooses`)
	case mode == "" || mode == libpodDefaultNetworkName || mode == "private":
		// Rootless Podman turns private into slirp4netns or pasta, and then
		// refuses any Networks entry (CompleteSpec and Validate in
		// pkg/specgen), so none is kept.
		return libpodNetworkChoice{nsmode: "private"}, nil
	case mode == "bridge":
		return libpodNetworkChoice{nsmode: "bridge", keep: libpodDefaultNetworkName}, nil
	case mode == "none" || mode == "host":
		return libpodNetworkChoice{nsmode: mode}, nil
	case name == "slirp4netns" || name == "pasta":
		choice := libpodNetworkChoice{nsmode: name}
		if hasRest {
			choice.options = map[string]any{name: stringValues(strings.Split(rest, ","))}
		}
		return choice, nil
	case (name == "container" || name == "ns") && hasRest:
		if rest == "" {
			return libpodNetworkChoice{}, fmt.Errorf("%q needs a value after the colon", name+":")
		}
		if name == "ns" {
			return libpodNetworkChoice{nsmode: "path", value: rest}, nil
		}
		return libpodNetworkChoice{nsmode: "container", value: rest}, nil
	case hasRest || strings.Contains(mode, ","):
		return libpodNetworkChoice{}, errors.New("per-network options and lists of networks are not supported")
	default:
		return libpodNetworkChoice{nsmode: "bridge", keep: mode, join: true}, nil
	}
}

// libpodSecurity is a security_opt list split into the SpecGenerator fields
// the Podman CLI fills from --security-opt.
type libpodSecurity struct {
	noNewPrivileges *bool
	apparmor        string
	seccomp         string
	selinux         []string
	mask            []string
	unmask          []string
	procOpts        []string
}

func (s *libpodSecurity) add(option string) error {
	separator := ":"
	if strings.Contains(option, "=") {
		separator = "="
	}
	key, value, hasValue := strings.Cut(option, separator)
	if key == "no-new-privileges" {
		enabled := true
		if hasValue {
			parsed, err := strconv.ParseBool(value)
			if err != nil {
				return errors.New("no-new-privileges takes true or false")
			}
			enabled = parsed
		}
		s.noNewPrivileges = &enabled
		return nil
	}
	if !hasValue || value == "" {
		return errors.New("expected a --security-opt form with a value")
	}
	switch key {
	case "apparmor":
		s.apparmor = value
	case "seccomp":
		if strings.HasPrefix(strings.TrimSpace(value), "{") {
			return errors.New("seccomp takes a profile path or unconfined here, not an inline profile")
		}
		s.seccomp = value
	case "label":
		// nested also needs a bind mount of /sys/fs/selinux, which the CLI
		// adds itself.
		if value == "nested" {
			return errors.New("label=nested is not supported")
		}
		s.selinux = append(s.selinux, value)
	case "mask":
		// Podman logs and skips a relative mask path, and a relative unmask
		// entry matches nothing.
		paths := strings.Split(value, ":")
		if slices.ContainsFunc(paths, isRelativePath) {
			return errors.New("mask takes absolute paths")
		}
		s.mask = append(s.mask, paths...)
	case "unmask":
		paths := strings.Split(value, ":")
		if slices.ContainsFunc(paths, func(p string) bool { return isRelativePath(p) && !strings.EqualFold(p, "all") }) {
			return errors.New("unmask takes absolute paths or ALL")
		}
		s.unmask = append(s.unmask, paths...)
	case "proc-opts":
		s.procOpts = strings.Split(value, ",")
	case "systempaths":
		if value != "unconfined" {
			return errors.New("systempaths only takes unconfined")
		}
		s.unmask = append(s.unmask, "ALL")
	default:
		return errors.New("not a --security-opt form Podman accepts")
	}
	return nil
}

func isRelativePath(p string) bool { return !strings.HasPrefix(p, "/") }

// libpodLogSize matches the sizes Podman's units.FromHumanSize takes for
// max-size. Its multipliers are decimal.
var libpodLogSize = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?) ?(?:[bB]|([kKmMgGtTpP])(?:[iI]?[bB])?)?$`)

func parseLibpodLogSize(value string) (int64, error) {
	match := libpodLogSize.FindStringSubmatch(value)
	if match == nil {
		return 0, errors.New("max-size must be a size such as 10m")
	}
	size, err := strconv.ParseFloat(match[1], 64)
	if err != nil {
		return 0, errors.New("max-size is out of range")
	}
	if unit := strings.ToLower(match[2]); unit != "" {
		size *= math.Pow(1000, float64(strings.Index("kmgtp", unit)+1))
	}
	if size >= math.MaxInt64 {
		return 0, errors.New("max-size is out of range")
	}
	return int64(size), nil
}

// libpodLogConfigurationValue builds log_configuration the way the CLI does from
// --log-driver and --log-opt: path and max-size have fields of their own and
// every other option stays in options.
func libpodLogConfigurationValue(logConfig LogConfigMutationOptions) (map[string]any, error) {
	value := map[string]any{"driver": logConfig.Type}
	options := make(map[string]any)
	seen := make(map[string]bool)
	for _, name := range slices.Sorted(maps.Keys(logConfig.Config)) {
		setting := logConfig.Config[name]
		switch lower := strings.ToLower(name); lower {
		case "driver":
			return nil, errors.New("a driver option replaces the log type; set type instead")
		case "path", "max-size":
			if seen[lower] {
				return nil, fmt.Errorf("%s is set twice", lower)
			}
			seen[lower] = true
			if lower == "path" {
				if setting != "" {
					value["path"] = setting
				}
				continue
			}
			size, err := parseLibpodLogSize(setting)
			if err != nil {
				return nil, err
			}
			if size > 0 {
				value["size"] = json.Number(strconv.FormatInt(size, 10))
			}
		default:
			options[name] = setting
		}
	}
	if len(options) > 0 {
		value["options"] = options
	}
	return value, nil
}

// CheckLibpodNetworkMode reports why network_mode can't be written to a libpod
// create, or nil when it can.
func CheckLibpodNetworkMode(mode string) error {
	_, err := parseLibpodNetworkMode(mode)
	return err
}

// CheckLibpodSecurityOpt is CheckLibpodNetworkMode for one security_opt entry.
func CheckLibpodSecurityOpt(option string) error {
	return new(libpodSecurity).add(option)
}

// CheckLibpodLogConfig is CheckLibpodNetworkMode for log_config.
func CheckLibpodLogConfig(logConfig LogConfigMutationOptions) error {
	_, err := libpodLogConfigurationValue(logConfig)
	return err
}

// mutationRefusal is a rule that refuses the request instead of rewriting it.
// Its text is fixed, so a client is told why without the body being repeated.
type mutationRefusal string

func (r mutationRefusal) Error() string { return string(r) }

// A container joining a pod gets the infra container's SELinux labels, merged
// into selinux_opts or copied from the pod when the list is empty (Inherit and
// createContainerOptions in pkg/specgen/generate/container_create.go).
const podDefeatsSecurityOpt = mutationRefusal("sets security_opt, which a container that joins a pod would not keep; create it without pod")

func applyLibpodContainerFields(doc map[string]any, fields ContainerFieldsMutationOptions) (bool, error) {
	if fields.SecurityOpt != nil {
		for key, value := range doc {
			if strings.EqualFold(key, "pod") && value != nil && value != "" {
				return false, podDefeatsSecurityOpt
			}
		}
	}

	changed := false
	force := func(name string, value any) {
		if forceFoldedValue(doc, name, value) {
			changed = true
		}
	}
	if fields.User != nil {
		force("user", *fields.User)
	}
	if fields.CgroupParent != nil {
		force("cgroup_parent", *fields.CgroupParent)
	}
	if policy := fields.RestartPolicy; policy != nil {
		force("restart_policy", policy.Name)
		if policy.MaximumRetryCount > 0 {
			force("restart_tries", json.Number(strconv.Itoa(policy.MaximumRetryCount)))
		} else if dropFoldedValues(doc, "restart_tries") {
			changed = true
		}
		wrote, err := dropLibpodHealthRestarts(doc)
		if err != nil {
			return false, fmt.Errorf("set_container_fields: %w", err)
		}
		changed = changed || wrote
	}
	if fields.LogConfig != nil {
		value, err := libpodLogConfigurationValue(*fields.LogConfig)
		if err != nil {
			return false, fmt.Errorf("set_container_fields: %w", err)
		}
		force("log_configuration", value)
	}
	if fields.NetworkMode != nil {
		wrote, err := forceLibpodNetwork(doc, *fields.NetworkMode)
		if err != nil {
			return false, fmt.Errorf("set_container_fields: %w", err)
		}
		changed = changed || wrote
	}
	if fields.SecurityOpt != nil {
		wrote, err := forceLibpodSecurity(doc, fields.SecurityOpt)
		if err != nil {
			return false, fmt.Errorf("set_container_fields: %w", err)
		}
		changed = changed || wrote
	}
	return changed, nil
}

// libpodOnFailureRestart is define.HealthCheckOnFailureActionRestart. The field
// is a plain int, so this number is the only spelling Podman decodes to it.
const libpodOnFailureRestart = json.Number("3")

// dropLibpodHealthRestarts removes the two health settings that restart a
// container whatever restart_policy says: the on-failure action "restart"
// (shouldRestart in libpod/container_internal.go) and a startup probe's retry
// limit (incrementStartupHCFailureCounter in libpod/healthcheck.go). Without a
// limit the startup probe keeps running until it succeeds.
func dropLibpodHealthRestarts(doc map[string]any) (bool, error) {
	changed := false
	for key, value := range doc {
		switch {
		case strings.EqualFold(key, "health_check_on_failure_action"):
			if value == libpodOnFailureRestart {
				delete(doc, key)
				changed = true
			}
		case strings.EqualFold(key, "startupHealthConfig") && value != nil:
			probe, ok := value.(map[string]any)
			if !ok {
				return false, errors.New("startupHealthConfig must be an object")
			}
			changed = dropFoldedValues(probe, "Retries") || changed
		}
	}
	return changed, nil
}

// forceLibpodNetwork writes netns and removes every other way the body picks a
// network: entries of Networks, the legacy cni_networks and network_options.
func forceLibpodNetwork(doc map[string]any, mode string) (bool, error) {
	choice, err := parseLibpodNetworkMode(mode)
	if err != nil {
		return false, err
	}
	netns := map[string]any{"nsmode": choice.nsmode}
	if choice.value != "" {
		netns["value"] = choice.value
	}
	changed := forceFoldedValue(doc, "netns", netns)
	if dropFoldedValues(doc, "cni_networks") {
		changed = true
	}
	if choice.options != nil {
		if forceFoldedValue(doc, "network_options", choice.options) {
			changed = true
		}
	} else if dropFoldedValues(doc, "network_options") {
		changed = true
	}

	joined := false
	spelling := "Networks"
	for key, value := range doc {
		if !strings.EqualFold(key, "Networks") {
			continue
		}
		spelling = key
		if value == nil {
			continue
		}
		networks, ok := value.(map[string]any)
		if !ok {
			return false, errors.New("the Networks value must be an object")
		}
		for name := range networks {
			if name != choice.keep {
				delete(networks, name)
				changed = true
				continue
			}
			joined = true
		}
	}
	if choice.join && !joined {
		networks, _ := doc[spelling].(map[string]any)
		if networks == nil {
			networks = make(map[string]any)
			doc[spelling] = networks
		}
		networks[choice.keep] = map[string]any{}
		changed = true
	}
	return changed, nil
}

// forceLibpodSecurity replaces every field --security-opt can set. A field the
// forced list leaves out is removed, along with the inline seccomp_profile and
// seccomp_policy, which would take over from seccomp_profile_path.
func forceLibpodSecurity(doc map[string]any, options []string) (bool, error) {
	var security libpodSecurity
	for _, option := range options {
		if err := security.add(option); err != nil {
			return false, err
		}
	}

	changed := false
	set := func(name string, present bool, value any) {
		if present {
			changed = forceFoldedValue(doc, name, value) || changed
			return
		}
		changed = dropFoldedValues(doc, name) || changed
	}
	noNewPrivileges := security.noNewPrivileges != nil
	set("no_new_privileges", noNewPrivileges, noNewPrivileges && *security.noNewPrivileges)
	set("apparmor_profile", security.apparmor != "", security.apparmor)
	set("seccomp_profile_path", security.seccomp != "", security.seccomp)
	set("selinux_opts", len(security.selinux) > 0, stringValues(security.selinux))
	set("mask", len(security.mask) > 0, stringValues(security.mask))
	set("unmask", len(security.unmask) > 0, stringValues(security.unmask))
	set("procfs_opts", len(security.procOpts) > 0, stringValues(security.procOpts))
	set("seccomp_profile", false, nil)
	set("label_nested", false, nil)
	// "default" is what the CLI sends when --seccomp-policy isn't given.
	changed = dropFoldedValues(doc, "seccomp_policy", "default") || changed

	wrote, err := forceLibpodSecurityAnnotations(doc, security)
	if err != nil {
		return false, err
	}
	return changed || wrote, nil
}

// forceLibpodSecurityAnnotations keeps the three annotations the CLI records
// for --security-opt in step with the forced values. Podman reads the label
// one back: without a type: in it, a systemd or KVM container's process type
// is replaced (processLabel in libpod/container_internal.go).
func forceLibpodSecurityAnnotations(doc map[string]any, security libpodSecurity) (bool, error) {
	wanted := map[string]string{
		"io.podman.annotations.apparmor": security.apparmor,
		"io.podman.annotations.label":    strings.Join(security.selinux, ",label="),
		"io.podman.annotations.seccomp":  security.seccomp,
	}
	spelling := "annotations"
	var annotations map[string]any
	for key, value := range doc {
		if !strings.EqualFold(key, "annotations") {
			continue
		}
		spelling = key
		if value == nil {
			continue
		}
		object, ok := value.(map[string]any)
		if !ok {
			return false, errors.New("annotations must be an object")
		}
		annotations = object
	}
	changed := false
	for name, want := range wanted {
		current, present := annotations[name]
		switch {
		case want == "" && present:
			delete(annotations, name)
		case want != "" && current != want:
			if annotations == nil {
				annotations = make(map[string]any)
				doc[spelling] = annotations
			}
			annotations[name] = want
		default:
			continue
		}
		changed = true
	}
	return changed, nil
}

// dropFoldedValues removes every spelling of name that holds more than the
// zero value or one of harmless, which Podman reads the same as an absent key.
func dropFoldedValues(doc map[string]any, name string, harmless ...string) bool {
	changed := false
	for key, value := range doc {
		if !strings.EqualFold(key, name) || isZeroDecodedValue(value) {
			continue
		}
		if text, ok := value.(string); ok && slices.Contains(harmless, text) {
			continue
		}
		delete(doc, key)
		changed = true
	}
	return changed
}

func isZeroDecodedValue(value any) bool {
	switch v := value.(type) {
	case nil:
		return true
	case bool:
		return !v
	case string:
		return v == ""
	case json.Number:
		return v == "0"
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	default:
		return false
	}
}

func stringValues(values []string) []any {
	out := make([]any, len(values))
	for i, value := range values {
		out[i] = value
	}
	return out
}
