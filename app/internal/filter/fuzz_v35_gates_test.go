package filter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"strings"
	"testing"
)

// swapMaxClass classifies a memory.swap.max value without strconv: it is the
// reference FuzzParseCgroupSwapMax holds parseCgroupSwapMax to. A value is
// bounded when, after trimming, it is an optional sign plus ASCII digits that
// lands in [0, MaxInt64]. "max", negatives (except -0), non-numbers and
// anything past int64 are unbounded.
func swapMaxClass(value string) (n int64, bounded bool) {
	s := strings.TrimSpace(value)
	neg := false
	if s != "" && (s[0] == '+' || s[0] == '-') {
		neg = s[0] == '-'
		s = s[1:]
	}
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		return 0, false
	}
	if neg && v.Sign() != 0 {
		return 0, false
	}
	if !v.IsInt64() {
		return 0, false
	}
	return v.Int64(), true
}

// FuzzParseCgroupSwapMax holds parseCgroupSwapMax to the reference
// classification above: "max", negative and unparsable values report
// ok=false (unbounded), 0 and positive integers report ok=true with the
// parsed value.
func FuzzParseCgroupSwapMax(f *testing.F) {
	for _, seed := range []string{
		"max", "0", "1", "-1", "-0", "+0", "+5", " 7 ", "\t12\n", "", " ", "abc", "1_000",
		"9223372036854775807", "9223372036854775808", "-9223372036854775808",
		"99999999999999999999999", "0x10", "1e3", "1.5", "MAX", "max ", "０", "٣",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, value string) {
		wantN, wantBounded := swapMaxClass(value)
		gotN, gotBounded := parseCgroupSwapMax(value)
		if gotBounded != wantBounded {
			t.Fatalf("parseCgroupSwapMax(%q) bounded=%v, reference bounded=%v", value, gotBounded, wantBounded)
		}
		if gotBounded && gotN != wantN {
			t.Fatalf("parseCgroupSwapMax(%q) = %d, reference %d", value, gotN, wantN)
		}
		if !gotBounded && gotN != 0 {
			t.Fatalf("parseCgroupSwapMax(%q) returned %d alongside ok=false", value, gotN)
		}
		if gotBounded && gotN < 0 {
			t.Fatalf("parseCgroupSwapMax(%q) reported a negative value as bounded: %d", value, gotN)
		}
	})
}

func fuzzCreateDenied(inspect func(*http.Request) (string, error), path string, body []byte) bool {
	req := newJSONInspectorFuzzRequest(http.MethodPost, path, "", body)
	defer drainFuzzRequestBody(req)
	reason, err := inspect(req)
	return denied(reason, err)
}

// FuzzRequireMemorySwapLimit checks require_memory_swap_limit (with
// require_memory_limit) against a reference on the three places a swap value
// can arrive: HostConfig.MemorySwap on the Docker create, libpod
// resource_limits.memory.swap, and libpod's unified "memory.swap.max" string,
// which overrides the typed field. Docker: denied iff Memory <= 0 or
// MemorySwap < 0. Libpod: denied iff limit <= 0, or the effective swap is
// unbounded (typed swap < 0, or a unified value swapMaxClass calls unbounded
// or whose sum with the limit leaves int64). With the swap gate off only the
// memory limit decides.
func FuzzRequireMemorySwapLimit(f *testing.F) {
	f.Add(int64(1<<30), int64(0), "max", true)
	f.Add(int64(1<<30), int64(-1), "0", false)
	f.Add(int64(1<<30), int64(2<<30), "1024", true)
	f.Add(int64(1<<30), int64(-1), "-1", true)
	f.Add(int64(1<<30), int64(5), " 7 ", true)
	f.Add(int64(0), int64(0), "0", true)
	f.Add(int64(-1), int64(-1), "max", false)
	f.Add(int64(math.MaxInt64), int64(0), "1", true)
	f.Add(int64(1), int64(0), "9223372036854775807", true)
	f.Add(int64(1<<20), int64(0), "9223372036854775808", true)

	dockerOn := newContainerCreatePolicy(ContainerCreateOptions{RequireMemoryLimit: true, RequireMemorySwapLimit: true})
	dockerOff := newContainerCreatePolicy(ContainerCreateOptions{RequireMemoryLimit: true})
	libpodOn := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{RequireMemoryLimit: true, RequireMemorySwapLimit: true, AllowUnifiedCgroupSettings: true, AllowSystemdMode: true})
	libpodOff := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{RequireMemoryLimit: true, AllowUnifiedCgroupSettings: true, AllowSystemdMode: true})

	dockerInspect := func(p containerCreatePolicy) func(*http.Request) (string, error) {
		return func(r *http.Request) (string, error) { return p.inspect(nil, r, "/containers/create") }
	}
	libpodInspect := func(p libpodContainerCreatePolicy) func(*http.Request) (string, error) {
		return func(r *http.Request) (string, error) { return p.inspect(nil, r, "/libpod/containers/create") }
	}

	f.Fuzz(func(t *testing.T, limit, swap int64, unified string, hasUnified bool) {
		dockerBody := []byte(fmt.Sprintf(`{"HostConfig":{"Memory":%d,"MemorySwap":%d}}`, limit, swap))
		if got, want := fuzzCreateDenied(dockerInspect(dockerOn), "/containers/create", dockerBody), limit <= 0 || swap < 0; got != want {
			t.Fatalf("docker gate on: memory=%d swap=%d denied=%v, want %v", limit, swap, got, want)
		}
		if got, want := fuzzCreateDenied(dockerInspect(dockerOff), "/containers/create", dockerBody), limit <= 0; got != want {
			t.Fatalf("docker gate off: memory=%d swap=%d denied=%v, want %v", limit, swap, got, want)
		}

		create := map[string]any{"resource_limits": map[string]any{"memory": map[string]any{"limit": limit, "swap": swap}}}
		if hasUnified {
			create["unified"] = map[string]string{"memory.swap.max": unified}
		}
		libpodBody, err := json.Marshal(create)
		if err != nil {
			t.Fatal(err)
		}

		unbounded := swap < 0
		if hasUnified {
			n, bounded := swapMaxClass(unified)
			unbounded = !bounded || (limit > 0 && n > math.MaxInt64-limit)
		}
		if got, want := fuzzCreateDenied(libpodInspect(libpodOn), "/libpod/containers/create", libpodBody), limit <= 0 || unbounded; got != want {
			t.Fatalf("libpod gate on: body=%s denied=%v, want %v", libpodBody, got, want)
		}
		if got, want := fuzzCreateDenied(libpodInspect(libpodOff), "/libpod/containers/create", libpodBody), limit <= 0; got != want {
			t.Fatalf("libpod gate off: body=%s denied=%v, want %v", libpodBody, got, want)
		}
	})
}

// fuzzFoldValues returns every value in m whose key matches name the way
// encoding/json matches struct fields (case-insensitively). A body with two
// case variants hands the daemon one of them, so the reference keeps all.
func fuzzFoldValues(m map[string]any, name string) []any {
	var out []any
	for k, v := range m {
		if strings.EqualFold(k, name) {
			out = append(out, v)
		}
	}
	return out
}

func fuzzFoldObjects(m map[string]any, name string) []map[string]any {
	var out []map[string]any
	for _, v := range fuzzFoldValues(m, name) {
		if obj, ok := v.(map[string]any); ok {
			out = append(out, obj)
		}
	}
	return out
}

// fuzzOomViolates reports whether any case variant of key carries a negative
// integer. known=false means a value the daemon would reject on decode, so no
// verdict is asserted for it.
func fuzzOomViolates(m map[string]any, key string) (violated, known bool) {
	known = true
	for _, v := range fuzzFoldValues(m, key) {
		switch val := v.(type) {
		case nil:
		case json.Number:
			n, err := val.Int64()
			if err != nil {
				known = false
			} else if n < 0 {
				violated = true
			}
		default:
			known = false
		}
	}
	return violated, known
}

func fuzzDecodeMap(body []byte) (map[string]any, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, false
	}
	if dec.More() {
		return nil, false
	}
	return m, true
}

type fuzzCreateGateVerdict struct {
	violated bool
	known    bool
}

// fuzzDockerCreateGates evaluates the three Docker create gates on a body
// decoded independently of the filter's own structs.
func fuzzDockerCreateGates(m map[string]any, allowed map[string]bool) (oom, storage, driver fuzzCreateGateVerdict) {
	oom.known, storage.known, driver.known = true, true, true
	checkName := func(v any) {
		switch name := v.(type) {
		case nil:
		case string:
			if name != "" && !allowed[name] {
				driver.violated = true
			}
		default:
			driver.known = false
		}
	}
	for _, hc := range fuzzFoldObjects(m, "HostConfig") {
		v, k := fuzzOomViolates(hc, "OomScoreAdj")
		oom.violated = oom.violated || v
		oom.known = oom.known && k

		for _, so := range fuzzFoldValues(hc, "StorageOpt") {
			switch val := so.(type) {
			case nil:
			case map[string]any:
				if len(val) > 0 {
					storage.violated = true
				}
			default:
				storage.known = false
			}
		}
		for _, vd := range fuzzFoldValues(hc, "VolumeDriver") {
			checkName(vd)
		}
		for _, mounts := range fuzzFoldValues(hc, "Mounts") {
			list, ok := mounts.([]any)
			if !ok {
				driver.known = false
				continue
			}
			for _, entry := range list {
				mount, ok := entry.(map[string]any)
				if !ok {
					driver.known = false
					continue
				}
				for _, vo := range fuzzFoldObjects(mount, "VolumeOptions") {
					for _, dc := range fuzzFoldObjects(vo, "DriverConfig") {
						for _, name := range fuzzFoldValues(dc, "Name") {
							checkName(name)
						}
					}
				}
			}
		}
	}
	return oom, storage, driver
}

// FuzzContainerCreateFieldGates drives deny_negative_oom_score_adj,
// allow_storage_opts: false and allowed_volume_drivers with arbitrary JSON
// bodies, case-variant and duplicate keys included. Oracle: with a gate on,
// the request is denied if an independent encoding/json map decode (keys
// folded as the daemon folds them, every case variant considered) violates
// it, and is allowed if it doesn't and the same request passes with the gates
// off. A gate never lets through what the gates-off policy denies, and with
// the gates off nothing extra is denied.
func FuzzContainerCreateFieldGates(f *testing.F) {
	f.Add([]byte(`{"HostConfig":{"OomScoreAdj":-1}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"OomScoreAdj":0}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"oomscoreadj":-500}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"OomScoreAdj":-5,"OomScoreAdj":3}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"OomScoreAdj":-5,"oomScoreAdj":3}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"OomScoreAdj":3,"OOMSCOREADJ":-5}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"OomScoreAdj":-0}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"OomScoreAdj":null}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"StorageOpt":{"size":"1G"}}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"storageopt":{"size":"1G"}}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"StorageOpt":{}}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"StorageOpt":null}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"StorageOpt":{"size":"1G"},"STORAGEOPT":{}}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"VolumeDriver":"local"}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"VolumeDriver":"evil"}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"VolumeDriver":"Local"}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"VolumeDriver":"extra"}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"VolumeDriver":"evil","volumedriver":"local"}}`), "extra")
	f.Add([]byte(`{"hostconfig":{"VolumeDriver":"evil"}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"Mounts":[{"Type":"volume","Source":"v","Target":"/v","VolumeOptions":{"DriverConfig":{"Name":"evil"}}}]}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"Mounts":[{"Type":"volume","Source":"v","Target":"/v","volumeoptions":{"driverconfig":{"name":"evil"}}}]}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"Mounts":[{"Type":"volume","Source":"v","Target":"/v","VolumeOptions":{"DriverConfig":{"Name":"local"}}}]}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"Mounts":[{"Type":"volume","Source":"v","Target":"/v","VolumeOptions":{"DriverConfig":{"Name":"local","name":"evil"}}}]}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"Mounts":[{"Type":"volume","Source":"v","Target":"/v","VolumeOptions":{"DriverConfig":{"Name":""}}}]}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"VolumeDriver":"local","Mounts":[{"Type":"volume","Source":"v","Target":"/v","VolumeOptions":{"DriverConfig":{"Name":"extra"}}}]}}`), "extra")
	f.Add([]byte(`{"HostConfig":{"OomScoreAdj":-1,"StorageOpt":{"a":"b"},"VolumeDriver":"evil"}}`), "")
	f.Add([]byte(`{`), "extra")

	const (
		gateOom = 1 << iota
		gateStorage
		gateDriver
	)
	build := func(mask int, extra string) containerCreatePolicy {
		opts := ContainerCreateOptions{}
		opts.DenyNegativeOomScoreAdj = mask&gateOom != 0
		opts.DenyStorageOpts = mask&gateStorage != 0
		if mask&gateDriver != 0 {
			opts.AllowedVolumeDrivers = []string{"local", extra}
		}
		return newContainerCreatePolicy(opts)
	}

	f.Fuzz(func(t *testing.T, body []byte, extra string) {
		body = truncateParserFuzzBytes(body, fuzzLibpodBodyCap)
		decide := func(p containerCreatePolicy) bool {
			return fuzzCreateDenied(func(r *http.Request) (string, error) {
				return p.inspect(nil, r, "/containers/create")
			}, "/containers/create", body)
		}

		baselineDenied := decide(build(0, extra))
		m, decoded := fuzzDecodeMap(body)
		var oom, storage, driver fuzzCreateGateVerdict
		if decoded {
			oom, storage, driver = fuzzDockerCreateGates(m, map[string]bool{"local": true, extra: extra != ""})
		}
		gates := []struct {
			bit int
			v   fuzzCreateGateVerdict
		}{{gateOom, oom}, {gateStorage, storage}, {gateDriver, driver}}

		for mask := 1; mask < 8; mask++ {
			got := decide(build(mask, extra))
			if baselineDenied {
				if !got {
					t.Fatalf("gates %03b allowed a body the gates-off policy denies: %s", mask, body)
				}
				continue
			}
			if !decoded {
				continue
			}
			violated, known := false, true
			for _, g := range gates {
				if mask&g.bit == 0 {
					continue
				}
				violated = violated || g.v.violated
				known = known && g.v.known
			}
			switch {
			case violated && !got:
				t.Fatalf("BYPASS: gates %03b (extra=%q) allowed a body an independent decode violates: %s", mask, extra, body)
			case !violated && known && got:
				t.Fatalf("gates %03b (extra=%q) denied a body an independent decode satisfies: %s", mask, extra, body)
			}
		}
	})
}

// FuzzLibpodCreateOomScoreAdj holds libpod's deny_negative_oom_score_adj to
// the same independent-decode oracle, on SpecGenerator's "oom_score_adj".
func FuzzLibpodCreateOomScoreAdj(f *testing.F) {
	f.Add([]byte(`{"oom_score_adj":-1}`))
	f.Add([]byte(`{"oom_score_adj":0}`))
	f.Add([]byte(`{"oom_score_adj":500}`))
	f.Add([]byte(`{"OOM_SCORE_ADJ":-1000}`))
	f.Add([]byte(`{"Oom_Score_Adj":-1}`))
	f.Add([]byte(`{"oom_score_adj":-5,"oom_score_adj":2}`))
	f.Add([]byte(`{"oom_score_adj":-5,"OOM_score_adj":2}`))
	f.Add([]byte(`{"oom_score_adj":3,"OOM_SCORE_ADJ":-3}`))
	f.Add([]byte(`{"oom_score_adj":null}`))
	f.Add([]byte(`{"oom_score_adj":-0}`))
	f.Add([]byte(`{"oom_score_adj":-1.5}`))
	f.Add([]byte(`{"oom_score_adj":"-1"}`))
	f.Add([]byte(`{"oom_score_adj":-99999999999999999999}`))
	f.Add([]byte(`{`))

	on := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{DenyNegativeOomScoreAdj: true, AllowSystemdMode: true})
	off := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{AllowSystemdMode: true})

	f.Fuzz(func(t *testing.T, body []byte) {
		body = truncateParserFuzzBytes(body, fuzzLibpodBodyCap)
		decide := func(p libpodContainerCreatePolicy) bool {
			return fuzzCreateDenied(func(r *http.Request) (string, error) {
				return p.inspect(nil, r, "/libpod/containers/create")
			}, "/libpod/containers/create", body)
		}
		baselineDenied := decide(off)
		got := decide(on)
		if baselineDenied {
			if !got {
				t.Fatalf("gate on allowed a body the gate-off policy denies: %s", body)
			}
			return
		}
		m, ok := fuzzDecodeMap(body)
		if !ok {
			return
		}
		violated, known := fuzzOomViolates(m, "oom_score_adj")
		switch {
		case violated && !got:
			t.Fatalf("BYPASS: libpod gate allowed a negative oom_score_adj: %s", body)
		case !violated && known && got:
			t.Fatalf("libpod gate denied a body an independent decode satisfies: %s", body)
		}
	})
}
