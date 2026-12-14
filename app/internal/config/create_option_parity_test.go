package config

import (
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
)

// create_option_parity_test.go is the config half of the create parity
// ratchets (the field half is TestCreateFieldCoverage in internal/filter).
//
// request_body.container_create and request_body.libpod_container_create are
// separate sections that two operators configure independently. A knob added
// to one only is how the two inspectors drift, so every key must have a twin
// of the same name on the other side, or a configDrift row that says why not.
// The ratchet fails on a key with no twin and no row, on a row for a key that
// has a twin now (or no longer exists), and on a row with no reason. A row
// leaves when the other section gets the key.

type configSide string

const (
	sideCompat configSide = "container_create"
	sideLibpod configSide = "libpod_container_create"
)

// configDriftKey names one key that exists on a single side.
type configDriftKey struct {
	// Side is the section that has the key.
	Side configSide
	Key  string
}

func (k configDriftKey) String() string { return string(k.Side) + "." + k.Key }

// mapstructureKeys lists the top-level mapstructure names of a config struct.
func mapstructureKeys(t *testing.T, typ reflect.Type) []string {
	t.Helper()
	var keys []string
	for field := range typ.Fields() {
		name, _, _ := strings.Cut(field.Tag.Get("mapstructure"), ",")
		if name == "" || name == "-" {
			t.Fatalf("%s.%s has no mapstructure name", typ.Name(), field.Name)
		}
		keys = append(keys, name)
	}
	slices.Sort(keys)
	return keys
}

// createOptionDriftProblems compares two key sets with the recorded drift. A
// key present on one side only needs a row; a row needs a key that is still
// one-sided and a reason.
func createOptionDriftProblems(compat, libpod []string, drift map[configDriftKey]string) []string {
	compatSet := map[string]bool{}
	for _, key := range compat {
		compatSet[key] = true
	}
	libpodSet := map[string]bool{}
	for _, key := range libpod {
		libpodSet[key] = true
	}

	var problems []string
	for _, key := range compat {
		if libpodSet[key] {
			continue
		}
		row := configDriftKey{Side: sideCompat, Key: key}
		if _, ok := drift[row]; !ok {
			problems = append(problems, fmt.Sprintf("new unpaired key %s: libpod_container_create has no %q and configDrift has no row for it", row, key))
		}
	}
	for _, key := range libpod {
		if compatSet[key] {
			continue
		}
		row := configDriftKey{Side: sideLibpod, Key: key}
		if _, ok := drift[row]; !ok {
			problems = append(problems, fmt.Sprintf("new unpaired key %s: container_create has no %q and configDrift has no row for it", row, key))
		}
	}
	for row, reason := range drift {
		own, other := compatSet, libpodSet
		if row.Side == sideLibpod {
			own, other = libpodSet, compatSet
		}
		switch {
		case !own[row.Key]:
			problems = append(problems, fmt.Sprintf("stale configDrift row %s: the key no longer exists, so delete the row", row))
		case other[row.Key]:
			problems = append(problems, fmt.Sprintf("stale configDrift row %s: the other section has the key now, so delete the row", row))
		}
		if strings.TrimSpace(reason) == "" {
			problems = append(problems, fmt.Sprintf("configDrift row %s has an empty reason", row))
		}
	}
	sort.Strings(problems)
	return problems
}

func createOptionKeys(t *testing.T) (compat, libpod []string) {
	t.Helper()
	return mapstructureKeys(t, reflect.TypeFor[ContainerCreateRequestBodyConfig]()),
		mapstructureKeys(t, reflect.TypeFor[LibpodContainerCreateRequestBodyConfig]())
}

func TestCreateOptionParity(t *testing.T) {
	compat, libpod := createOptionKeys(t)
	if len(compat) == 0 || len(libpod) == 0 {
		t.Fatalf("read %d compat and %d libpod keys", len(compat), len(libpod))
	}
	for _, problem := range createOptionDriftProblems(compat, libpod, configDrift) {
		t.Error(problem)
	}
}

// TestCreateOptionParityRatchetBites proves the ratchet fails, on modified
// copies of the key lists and the drift map. The real configDrift is never
// edited.
func TestCreateOptionParityRatchetBites(t *testing.T) {
	compat, libpod := createOptionKeys(t)
	if len(configDrift) == 0 {
		t.Fatal("configDrift is empty; the two sections are expected to differ")
	}
	if problems := createOptionDriftProblems(compat, libpod, configDrift); len(problems) != 0 {
		t.Fatalf("ratchet is not green on the real map, so the bite checks below mean nothing: %v", problems)
	}

	t.Run("deleting any row fails", func(t *testing.T) {
		for row := range configDrift {
			trimmed := cloneConfigDrift(configDrift)
			delete(trimmed, row)
			problems := createOptionDriftProblems(compat, libpod, trimmed)
			if len(problems) != 1 || !strings.Contains(problems[0], "new unpaired key "+row.String()) {
				t.Errorf("deleting %s: problems = %v, want one new-unpaired-key failure", row, problems)
			}
		}
	})

	t.Run("a new compat key with no twin fails", func(t *testing.T) {
		problems := createOptionDriftProblems(append(slices.Clone(compat), "synthetic_new_knob"), libpod, configDrift)
		if len(problems) != 1 || !strings.Contains(problems[0], "new unpaired key container_create.synthetic_new_knob") {
			t.Errorf("problems = %v", problems)
		}
	})

	t.Run("a new libpod key with no twin fails", func(t *testing.T) {
		problems := createOptionDriftProblems(compat, append(slices.Clone(libpod), "synthetic_new_knob"), configDrift)
		if len(problems) != 1 || !strings.Contains(problems[0], "new unpaired key libpod_container_create.synthetic_new_knob") {
			t.Errorf("problems = %v", problems)
		}
	})

	t.Run("a stale row for a key that gained a twin fails", func(t *testing.T) {
		for row := range configDrift {
			twinned := slices.Clone(compat)
			other := slices.Clone(libpod)
			if row.Side == sideCompat {
				other = append(other, row.Key)
			} else {
				twinned = append(twinned, row.Key)
			}
			problems := createOptionDriftProblems(twinned, other, configDrift)
			if len(problems) != 1 || !strings.Contains(problems[0], "stale configDrift row "+row.String()) {
				t.Errorf("giving %s a twin: problems = %v, want one stale-row failure", row, problems)
			}
		}
	})

	t.Run("a row for a key that is gone fails", func(t *testing.T) {
		padded := cloneConfigDrift(configDrift)
		padded[configDriftKey{Side: sideCompat, Key: "synthetic_removed_knob"}] = "was removed"
		problems := createOptionDriftProblems(compat, libpod, padded)
		if len(problems) != 1 || !strings.Contains(problems[0], "stale configDrift row container_create.synthetic_removed_knob") {
			t.Errorf("problems = %v", problems)
		}
	})

	t.Run("an empty reason fails", func(t *testing.T) {
		for row := range configDrift {
			blanked := cloneConfigDrift(configDrift)
			blanked[row] = " "
			problems := createOptionDriftProblems(compat, libpod, blanked)
			if len(problems) != 1 || !strings.Contains(problems[0], "configDrift row "+row.String()+" has an empty reason") {
				t.Errorf("blanking %s: problems = %v, want one empty-reason failure", row, problems)
			}
		}
	})
}

func cloneConfigDrift(m map[configDriftKey]string) map[configDriftKey]string {
	out := make(map[configDriftKey]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// configDrift records every key that exists on one side of the create config
// only, with the reason. It can only shrink.
var configDrift = map[configDriftKey]string{
	// container_create only.
	{sideCompat, "allow_host_cgroupns_on_cgroup_v1"}: "cgroup v1 opt-in for recreate tools that replay HostConfig.CgroupnsMode host. Libpod's cgroupns host gate has no cgroup version probe, so the same replayed value is denied there (parity corpus: ns-host-cgroup under cgroup-v1-optin).",
	{sideCompat, "allowed_device_requests"}:          "structured GPU allowlist (driver, capabilities, count, device IDs) over HostConfig.DeviceRequests. SpecGenerator's gpus is a list of strings, so libpod has allowed_gpus, an exact-match list, instead (parity corpus: device-gpu-request).",
	{sideCompat, "allowed_volume_drivers"}:           "allowlists HostConfig.VolumeDriver and Mounts[].VolumeOptions.DriverConfig.Name. SpecGenerator volumes carry options, not a driver name, and the native named-volume options are held by the overlay and host-path gates, so there is nothing to pair (design: probably not applicable).",
	{sideCompat, "deny_namespace_path_mode"}:         "denies NetworkMode ns:<path> even with allow_host_network on. Libpod has no such key, so netns nsmode path passes whenever allow_host_network is open (parity corpus: ns-path-net under deny-ns-path-mode, design 13e).",
	{sideCompat, "require_internal_networks"}:        "requires every joined network to be internal. Libpod has no key, and the libpod create route is refused outright while the compat-section option is set, because it has no internal-network check (parity corpus: networks-none-internal, design 13f).",

	// libpod_container_create only.
	{sideLibpod, "allow_custom_id_mappings"}:      "gates idmappings and --userns=auto, which are SpecGenerator fields with no Docker-compat create equivalent.",
	{sideLibpod, "allow_env_host"}:                "gates env_host, which copies the Podman daemon's environment into the container. The Docker-compat Env is only what the body lists.",
	{sideLibpod, "allow_host_uts"}:                "permits utsns nsmode host and path. Compat always denies HostConfig.UTSMode host and ns:<path> and has no opt-in (parity corpus: ns-host-uts under allow-host-uts).",
	{sideLibpod, "allowed_secrets"}:               "allowlists the Source of each secrets[] entry and each secret_env value. Docker's container create has no secret field outside Swarm services, which have their own surface, so there is nothing to pair.",
	{sideLibpod, "allow_systemd_mode"}:            "gates the systemd field, which SpecGenerator sends as true by default. There is no Docker Engine API analog.",
	{sideLibpod, "allow_unified_cgroup_settings"}: "gates the raw cgroup v2 unified map. The Docker-compat create has no analog.",
	{sideLibpod, "allowed_cdi_devices"}:           "exact-match allowlist for fully qualified CDI names in devices[]. Compat carries CDI names as DeviceRequests with driver cdi, which allowed_device_requests holds (parity corpus: device-cdi-name).",
	{sideLibpod, "allowed_gpus"}:                  "exact-match allowlist for gpus entries. Compat holds DeviceRequests with the structured allowed_device_requests instead (parity corpus: device-gpu-request).",
}
