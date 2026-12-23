package systempaths

import (
	"slices"
	"testing"
)

func TestCheckMasked(t *testing.T) {
	const cpu = "/sys/devices/system/cpu/"
	with := func(extra ...string) []string { return append(slices.Clone(requiredMasked), extra...) }

	for _, path := range []string{
		"/proc/interrupts", "/sys/devices/virtual/powercap",
		cpu + "cpu0/thermal_throttle", cpu + "cpu15/thermal_throttle",
		"/proc/asound",
	} {
		if refusal, refused := CheckMasked(with(path)); refused {
			t.Errorf("CheckMasked with %q = %+v, want allowed", path, refusal)
		}
	}

	for _, path := range []string{
		"", "/dev", "/x/../proc/kcore", "/proc/kcore/", "/proc/kcore2", "/proc/interrupts/",
		"/proc/self/root/proc/kcore", cpu + "cpu/thermal_throttle", cpu + "cpu0/../x",
		cpu + "cpu0/../cpu1/thermal_throttle", cpu + "cpu\u0663/thermal_throttle",
		cpu + "cpu0/thermal_throttle/", cpu + "cpu0", "/x" + cpu + "cpu0/thermal_throttle",
	} {
		want := Refusal{Path: path, Unknown: true}
		for _, list := range [][]string{with(path), append([]string{path}, requiredMasked...)} {
			if refusal, refused := CheckMasked(list); !refused || refusal != want {
				t.Errorf("CheckMasked with %q = %+v, %v, want %+v", path, refusal, refused, want)
			}
		}
	}

	for i, path := range requiredMasked {
		list := slices.Delete(slices.Clone(requiredMasked), i, i+1)
		if refusal, refused := CheckMasked(list); !refused || refusal != (Refusal{Path: path}) {
			t.Errorf("CheckMasked without %q = %+v, %v", path, refusal, refused)
		}
	}
}

func TestCheckReadonly(t *testing.T) {
	if refusal, refused := CheckReadonly(append([]string{"/dev", ""}, requiredReadonly...)); refused {
		t.Errorf("CheckReadonly with extras = %+v, want allowed", refusal)
	}
	for i, path := range requiredReadonly {
		list := slices.Delete(slices.Clone(requiredReadonly), i, i+1)
		if refusal, refused := CheckReadonly(list); !refused || refusal != (Refusal{Path: path}) {
			t.Errorf("CheckReadonly without %q = %+v, %v", path, refusal, refused)
		}
	}
}
