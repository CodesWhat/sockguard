package filter

import (
	"math"
	"math/bits"
	"strconv"
	"strings"
)

// A positive ceiling requires a finite hard limit. Zero leaves the resource
// under the existing require_* policy.
type resourceCeilings struct {
	memoryBytes, memorySwapBytes, pids, nanoCPUs, logBufferBytes int64
}

func (c resourceCeilings) denyResources(h containerCreateHostConfig, subject string) (reason, violation string) {
	if c.memoryBytes > 0 && (h.Memory <= 0 || h.Memory > c.memoryBytes) {
		return subject + " denied: memory must be bounded by max_memory_bytes", "memory"
	}
	if c.memorySwapBytes > 0 && !withinMemorySwapCeiling(h.Memory, h.MemorySwap, c.memorySwapBytes) {
		return subject + " denied: combined memory and swap must be bounded by max_memory_swap_bytes", "memory_swap"
	}
	if c.nanoCPUs > 0 && !withinCPUCeiling(h, c.nanoCPUs) {
		return subject + " denied: a hard CPU limit within max_nano_cpus is required", "hard_cpu"
	}
	if c.pids > 0 && (h.PidsLimit == nil || *h.PidsLimit <= 0 || *h.PidsLimit > c.pids) {
		return subject + " denied: process count must be bounded by max_pids", "pids"
	}
	return "", ""
}

func withinMemorySwapCeiling(memory, total, ceiling int64) bool {
	if memory <= 0 {
		return false
	}
	if total == 0 {
		// The daemon defaults to twice memory. Avoid doubling a caller-supplied integer.
		return memory <= ceiling/2
	}
	return total >= memory && total <= ceiling
}

func withinCPUCeiling(h containerCreateHostConfig, ceiling int64) bool {
	if ceiling <= 0 || h.NanoCpus < 0 || h.NanoCpus > ceiling || h.CpuQuota < 0 || h.CpuPeriod < 0 {
		return false
	}
	if h.CpuQuota == 0 {
		return h.NanoCpus > 0
	}
	period := h.CpuPeriod
	if period == 0 {
		period = 100_000
	}
	// Compare quota/period to ceiling/1e9 exactly, even for 64-bit inputs.
	qHi, qLo := bits.Mul64(uint64(h.CpuQuota), 1_000_000_000)
	cHi, cLo := bits.Mul64(uint64(ceiling), uint64(period))
	return qHi < cHi || (qHi == cHi && qLo <= cLo)
}

func (c resourceCeilings) denyLogBuffer(options map[string]string, subject string) (reason, violation string) {
	if c.logBufferBytes <= 0 {
		return "", ""
	}
	raw, ok := options["max-buffer-size"]
	if !ok && options["mode"] != "non-blocking" {
		return "", ""
	}
	size := int64(1_000_000) // Moby's default non-blocking ring buffer.
	if ok {
		size = logBufferBytes(raw)
	}
	if size <= 0 || size > c.logBufferBytes {
		return subject + " denied: log buffer must be bounded by max_log_buffer_bytes", "log_buffer"
	}
	return "", ""
}

// Use whole binary units for explicit sizes. Reject ambiguous values instead
// of rounding a fractional size down when checking the ceiling.
func logBufferBytes(raw string) int64 {
	s := strings.TrimSpace(strings.ToLower(raw))
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	n, err := strconv.ParseInt(s[:i], 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	suffix := strings.TrimSpace(s[i:])
	if suffix == "" || suffix == "b" {
		return n
	}
	unit := strings.IndexByte("kmgtp", suffix[0])
	if unit < 0 {
		return 0
	}
	switch suffix[1:] {
	case "", "b", "ib":
		shift := 10 * (unit + 1)
		if bits.Len64(uint64(n))+shift <= 63 {
			return n << shift
		}
	}
	return 0
}

// OCI derives the swap allowance from typed limits before applying memory.max.
// Unlike Docker, an unset OCI swap limit does not imply twice the memory limit.
func nativeCombinedLimit(typed libpodMemoryResourceLimit, memory int64, unified map[string]string) int64 {
	var swap int64
	if raw, ok := unified["memory.swap.max"]; ok {
		n, valid := parseCgroupSwapMax(raw)
		if !valid {
			return -1
		}
		swap = n
	} else {
		if typed.Limit <= 0 || typed.Swap < typed.Limit {
			return -1
		}
		swap = typed.Swap - typed.Limit
	}
	if memory <= 0 || swap > math.MaxInt64-memory {
		return -1
	}
	return memory + swap
}

// A single cpu.max value changes only the quota. An explicit invalid period
// must not be interpreted as an omitted period with the daemon default.
func nativeCPUCeiling(value string, period int64) (int64, int64) {
	parts := strings.Fields(value)
	switch len(parts) {
	case 1:
		if period >= 0 {
			return parseCgroupLimit(parts[0]), period
		}
	case 2:
		if explicit := parseCgroupLimit(parts[1]); explicit > 0 {
			return parseCgroupLimit(parts[0]), explicit
		}
	}
	return 0, 0
}
