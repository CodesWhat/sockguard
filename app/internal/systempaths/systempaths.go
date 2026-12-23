// Package systempaths decides which HostConfig.MaskedPaths and ReadonlyPaths
// lists a Docker-compatible create may carry. The create policy and the
// approval rendering both read it, so an approver is told about exactly the
// lists the policy refuses.
package systempaths

import (
	"slices"
	"strings"
)

// The paths of Docker's default masked and read-only sets that a list has to
// keep. The engine fills its sets into HostConfig on create and returns them
// from inspect, so a recreate that replays what inspect returned passes while it
// can't drop one of these.
var (
	requiredMasked = []string{
		"/proc/asound", "/proc/acpi", "/proc/kcore", "/proc/keys",
		"/proc/latency_stats", "/proc/timer_list", "/proc/timer_stats",
		"/proc/sched_debug", "/proc/scsi", "/sys/firmware",
	}
	requiredReadonly = []string{
		"/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger",
	}
)

// optionalMasked are defaults that newer engines added, along with the per-CPU
// directories isCPUThermalThrottle matches. They aren't required, because
// containers created on older engines legitimately lack them. Engine 20.10.27,
// 23.0.8 and 24.0.7 added powercap.
var optionalMasked = []string{"/proc/interrupts", "/sys/devices/virtual/powercap"}

// Refusal is why a list is refused.
type Refusal struct {
	// Path is the first required default the list leaves out or, with Unknown
	// set, the first entry that isn't a Docker default. The latter is client
	// text.
	Path    string
	Unknown bool
}

// CheckMasked judges a MaskedPaths list that was sent. It has to hold every
// required default and nothing but Docker's defaults, matched exactly, in any
// order and with repeats, because extra entries can change how the runtime
// applies the list. A default a later engine adds is refused until it is listed
// here.
//
// An absent or null field takes the daemon's defaults, so it isn't checked.
func CheckMasked(list []string) (Refusal, bool) {
	if refusal, refused := checkRequired(list, requiredMasked); refused {
		return refusal, true
	}
	for _, path := range list {
		if !slices.Contains(requiredMasked, path) && !slices.Contains(optionalMasked, path) && !isCPUThermalThrottle(path) {
			return Refusal{Path: path, Unknown: true}, true
		}
	}
	return Refusal{}, false
}

// CheckReadonly judges a ReadonlyPaths list that was sent. It has to hold every
// required default. Extra entries are allowed: runc applies ReadonlyPaths before
// MaskedPaths, and an entry only bind-mounts a path over itself and makes that
// mount read-only, so an extra one can't uncover or unmask anything.
func CheckReadonly(list []string) (Refusal, bool) {
	return checkRequired(list, requiredReadonly)
}

// checkRequired refuses a list that leaves out one of required.
func checkRequired(list, required []string) (Refusal, bool) {
	for _, path := range required {
		if !slices.Contains(list, path) {
			return Refusal{Path: path}, true
		}
	}
	return Refusal{}, false
}

// isCPUThermalThrottle reports whether path is
// /sys/devices/system/cpu/cpuN/thermal_throttle, N being ASCII digits.
func isCPUThermalThrottle(path string) bool {
	rest, ok := strings.CutPrefix(path, "/sys/devices/system/cpu/cpu")
	if !ok {
		return false
	}
	number, ok := strings.CutSuffix(rest, "/thermal_throttle")
	return ok && number != "" && strings.Trim(number, "0123456789") == ""
}
