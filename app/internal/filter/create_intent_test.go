package filter

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// create_intent_test.go pins the two lowerers in create_intent.go against the
// parity corpus (create_parity_corpus_test.go). The round trip is: decode each
// side of every corpus pair with its own shape's decoder, lower it, and require
// the two intents to be equal on every dimension, bar the shape-only
// differences listed in intentShapeDifferences. That table is a ratchet like
// knownDrift: a new difference fails, and so does a row that no longer differs.
//
// The rest is the invariants the migration leans on. Lowering has to be
// idempotent across pool reuse, a reset has to leave nothing behind, a lowerer
// has to alias the decoded request instead of copying it, and compat lowering
// has to allocate nothing.

// intentDim is one dimension of an intent, rendered as text so two intents can
// be compared dimension by dimension and a failure names the dimension.
type intentDim struct {
	Name string
	Text string
}

// intentDims renders it. With full false the rendering leaves out what is
// spelled differently by design in the two shapes and is never compared across
// them: the shape itself, each entry's origin, the mount type string and the
// raw namespace mode. Idempotence compares the full rendering.
func intentDims(it *createIntent, full bool) []intentDim {
	var dims []intentDim
	add := func(name, format string, args ...any) {
		dims = append(dims, intentDim{Name: name, Text: fmt.Sprintf(format, args...)})
	}
	if full {
		add("Shape", "%s", it.Shape)
	}
	add("Image", "%q", it.Image)
	add("Launch", "cmd=%q entrypoint=%q env=%q health=%q|%q envhost=%t proxy=%t secrets=%q merge=%q",
		it.Launch.Cmd, it.Launch.Entrypoint, it.Launch.Env, it.Launch.Health[0], it.Launch.Health[1],
		it.Launch.HostEnvSources.EnvHost, it.Launch.HostEnvSources.HTTPProxy,
		string(it.Launch.HostEnvSources.Secrets), it.Launch.HostEnvSources.Merge)
	add("Privileged", "%t", it.Privileged)
	for i, name := range []string{"net", "pid", "ipc", "user", "uts", "cgroup"} {
		ns := it.NS[i]
		if full {
			add("NS."+name, "%s ref=%q raw=%q", ns.Mode, ns.Ref, ns.Raw)
		} else {
			add("NS."+name, "%s ref=%q", ns.Mode, ns.Ref)
		}
	}
	add("PodJoin", "%q", it.PodJoin)

	mounts := make([]string, 0, len(it.Mounts))
	for _, m := range it.Mounts {
		text := fmt.Sprintf("%s src=%q dest=%q opts=%q subpath=%q driver=%q%q tmpfs=%q consistency=%q",
			m.Kind, m.Source, m.Dest, m.Options, m.Subpath, m.DriverName, renderStringMap(m.DriverOpts), m.TmpfsOpts, m.Consistency)
		if full {
			text += fmt.Sprintf(" type=%q origin=%d", m.Type, m.Origin)
		} else if m.Kind == mountOther {
			text += fmt.Sprintf(" type=%q", m.Type)
		}
		mounts = append(mounts, text)
	}
	add("Mounts", "%q", mounts)

	paths := make([]string, 0, len(it.HostPaths))
	for _, p := range it.HostPaths {
		paths = append(paths, fmt.Sprintf("%s %q overlay=%t", p.Kind, p.Path, p.Overlay))
	}
	add("HostPaths", "%q", paths)

	devices := make([]string, 0, len(it.Devices))
	for _, d := range it.Devices {
		text := fmt.Sprintf("%q cdi=%t", d.HostPath, d.CDI)
		if full {
			text += fmt.Sprintf(" origin=%d", d.Origin)
		}
		devices = append(devices, text)
	}
	add("Devices", "%q", devices)
	add("DeviceRequests", "%+v", it.DeviceRequests)
	add("GPUs", "%q", it.GPUs)
	add("CgroupRules", "%q", it.CgroupRules)
	add("CapAdd", "%q", it.CapAdd)
	add("CapDrop", "%q", it.CapDrop)
	add("Sec", "seccomp=%+v apparmor=%+v selinux=%q nnp=%s syspaths=%t writable=%t procopt=%t/%q",
		it.Sec.Seccomp.Entries, it.Sec.AppArmor.Entries, it.Sec.SELinux, it.Sec.NoNewPrivs,
		it.Sec.SystemPathsUnconfined, it.Sec.WritableCgroups, it.Sec.ProcOptRefused, it.Sec.RefusedProcOpt)
	add("User", "%q", it.User)
	add("ReadonlyRootfs", "%t", it.ReadonlyRootfs)
	add("Res", "mem=%d swap=%d quota=%d period=%d shares=%d nano=%d pids=%s",
		it.Res.Mem, it.Res.Swap, it.Res.CPUQuota, it.Res.CPUPeriod, it.Res.CPUShares, it.Res.NanoCPUs,
		renderPtr(it.Res.Pids))
	s := it.Scalars
	add("Scalars", "sysctls=%s volumesfrom=%q cgroupparent=%q groups=%q hosts=%q runtime=%q oom=%s storage=%s annotations=%s labels=%s logdriver=%q logopts=%s",
		renderStringMap(s.Sysctls), s.VolumesFrom, s.CgroupParent, s.Groups, s.ExtraHosts, s.Runtime,
		renderPtr(s.OOMScoreAdj), renderStringMap(s.StorageOpts), renderStringMap(s.Annotations),
		renderStringMap(s.Labels), s.LogDriver, renderStringMap(s.LogOpts))

	endpoints := make([]string, 0, len(it.Endpoints))
	for _, e := range it.Endpoints {
		endpoints = append(endpoints, fmt.Sprintf("%q ips=%q prefix=%t linklocal=%q mac=%t aliases=%q links=%q opts=%d gwprio=%d",
			e.Network, e.StaticIPs, e.StaticPrefix, e.LinkLocalIPs, e.HasMAC, e.Aliases, e.Links, e.DriverOpts, e.GwPriority))
	}
	add("Endpoints", "%q", endpoints)
	ports := make([]string, 0, len(it.Ports))
	for _, p := range it.Ports {
		ports = append(ports, p.HostIP)
	}
	add("Ports", "%q", ports)
	add("Nets", "%q", it.Nets)
	return dims
}

func renderStringMap(m map[string]string) string {
	entries := make([]string, 0, len(m))
	for k, v := range m {
		entries = append(entries, k+"="+v)
	}
	sort.Strings(entries)
	return fmt.Sprintf("%q", entries)
}

func renderPtr[T int | int64](p *T) string {
	if p == nil {
		return "nil"
	}
	return strconv.FormatInt(int64(*p), 10)
}

func dimsByName(dims []intentDim) map[string]string {
	out := make(map[string]string, len(dims))
	for _, d := range dims {
		out[d.Name] = d.Text
	}
	return out
}

// assertIntentEmpty fails unless every field of v is at its zero value, where
// an empty slice or map counts as zero: a reset keeps capacity on purpose.
func assertIntentEmpty(t *testing.T, v reflect.Value, path string) {
	t.Helper()
	switch v.Kind() {
	case reflect.Struct:
		for i := range v.NumField() {
			assertIntentEmpty(t, v.Field(i), path+"."+v.Type().Field(i).Name)
		}
	case reflect.Array:
		for i := range v.Len() {
			assertIntentEmpty(t, v.Index(i), fmt.Sprintf("%s[%d]", path, i))
		}
	case reflect.Slice, reflect.Map:
		if v.Len() != 0 {
			t.Errorf("%s holds %d entries after a reset", path, v.Len())
		}
	default:
		if !v.IsZero() {
			t.Errorf("%s is %v after a reset, want zero", path, v)
		}
	}
}

// ---------------------------------------------------------------------------
// Decoding helpers: the same decode each inspector does.
// ---------------------------------------------------------------------------

func decodeCompatForIntent(t *testing.T, name, body string) *containerCreateRequest {
	t.Helper()
	req := new(containerCreateRequest)
	if err := json.Unmarshal([]byte(body), req); err != nil {
		t.Fatalf("%s: compat body does not decode: %v\n%s", name, err, body)
	}
	return req
}

func decodeLibpodForIntent(t *testing.T, name, body string) *libpodContainerCreateRequest {
	t.Helper()
	req := new(libpodContainerCreateRequest)
	if err := json.Unmarshal([]byte(body), req); err != nil {
		t.Fatalf("%s: libpod body does not decode: %v\n%s", name, err, body)
	}
	return req
}

// intentInput is one decoded body, ready to lower into any intent.
type intentInput struct {
	name  string
	shape createShape
	lower func(*createIntent)
}

func compatInput(t *testing.T, name, body string) intentInput {
	t.Helper()
	req := decodeCompatForIntent(t, name, body)
	return intentInput{name: name, shape: createShapeCompat, lower: func(it *createIntent) { lowerCompat(req, it) }}
}

func libpodInput(t *testing.T, name, body string) intentInput {
	t.Helper()
	req := decodeLibpodForIntent(t, name, body)
	return intentInput{name: name, shape: createShapeLibpod, lower: func(it *createIntent) { lowerLibpod(req, it) }}
}

func (in intentInput) fresh() *createIntent {
	it := new(createIntent)
	in.lower(it)
	return it
}

// ---------------------------------------------------------------------------
// Corpus round trip
// ---------------------------------------------------------------------------

// intentDiffKey names one dimension of one corpus pair.
type intentDiffKey struct {
	Pair string
	Dim  string
}

func (k intentDiffKey) String() string { return k.Pair + " / " + k.Dim }

// Each reason below is shared by every row that cites it.
const (
	diffBindOptions = `libpod spells every bind mount with the rbind option and compat has no such option, so the two option lists differ by that one entry. Compat gets an option list from a Binds suffix or BindOptions.Propagation, and rbind is neither.`
	diffCDIRequest  = `A CDI name is a DeviceRequest with driver cdi on compat and a devices[] path on libpod. The two land in different intent fields (DeviceRequests and Devices), the same split the CDI drift row records.`
	diffGPURequest  = `A GPU passthrough is a structured DeviceRequest on compat and a gpus[] string on libpod. The intent keeps both as the shape wrote them (DeviceRequests and GPUs), the same split the GPU allowlist drift rows record.`
	diffNetworkMode = `Compat attaches the container to a network by naming it in NetworkMode alone, with no EndpointsConfig entry. Libpod can only attach through the Networks map, so the same attachment is an endpoint there and only a network name here. Nets agrees.`
	diffLogPath     = `Compat carries the log path as the "path" option inside LogConfig.Config, so it is in LogOpts as well as in HostPaths. Libpod has a log_configuration.path field of its own and its options map doesn't hold it.`
)

// intentShapeDifferences records every dimension where the intents of a corpus
// pair differ only because the two shapes spell the same thing differently.
// Like knownDrift it can only shrink: the test fails on a difference with no
// row, on a row that no longer differs, and on a row with no reason.
var intentShapeDifferences = map[intentDiffKey]string{
	{"bind-allowed", "Mounts"}:                diffBindOptions,
	{"proc-other-mount", "Mounts"}:            "Libpod names a source for a tmpfs mount and HostConfig.Tmpfs has none.",
	{"bind-host-etc", "Mounts"}:               diffBindOptions,
	{"bind-mounts-form", "Mounts"}:            diffBindOptions,
	{"bind-propagation-default", "Mounts"}:    diffBindOptions,
	{"bind-propagation-explicit", "Mounts"}:   diffBindOptions,
	{"bind-relative", "Mounts"}:               diffBindOptions,
	{"bind-source-mutation", "Mounts"}:        diffBindOptions,
	{"bind-traversal", "Mounts"}:              diffBindOptions,
	{"device-cdi-name", "DeviceRequests"}:     diffCDIRequest,
	{"device-cdi-name", "Devices"}:            diffCDIRequest,
	{"device-gpu-request", "DeviceRequests"}:  diffGPURequest,
	{"device-gpu-request", "GPUs"}:            diffGPURequest,
	{"log-path", "Scalars"}:                   diffLogPath,
	{"networks-internal-listed", "Endpoints"}: diffNetworkMode,
	{"networks-not-internal", "Endpoints"}:    diffNetworkMode,
	{"order-image-mount-then-bind", "Mounts"}: diffBindOptions,
	{"order-sysctl-then-bind", "Mounts"}:      diffBindOptions,
}

// intentUnexercisedPairs lists the corpus pairs whose bodies the intent can't
// tell from the base body, with the reason, so the exercise check below fails
// on a pair that silently stopped reaching the intent.
var intentUnexercisedPairs = map[string]string{
	"seccomp-default-sentinel": "An empty body: the default profile is the absence of an entry on both shapes.",
	"apparmor-unset":           "An empty body: the default profile is the absence of an entry on both shapes.",
	"proc-options-plain":       "Only a refused /proc option is kept in the intent.",
	"ports-published":          "Neither decoded request names its ports, so the lowerers leave Ports empty until the exposure slice.",
	"ports-loopback":           "Neither decoded request names its ports, so the lowerers leave Ports empty until the exposure slice.",
	"ports-publish-all":        "Neither decoded request names its ports, so the lowerers leave Ports empty until the exposure slice.",
}

func corpusBodies(t *testing.T, pair parityPair) (compat, libpod string) {
	t.Helper()
	return mergeParityJSON(t, parityCompatBase, pair.compat), mergeParityJSON(t, parityLibpodBase, pair.libpod)
}

func TestCreateIntentRoundTripCorpus(t *testing.T) {
	baseCompat := compatInput(t, "compat base", parityCompatBase).fresh()
	baseLibpod := libpodInput(t, "libpod base", parityLibpodBase).fresh()
	baseCompatDims := dimsByName(intentDims(baseCompat, false))
	baseLibpodDims := dimsByName(intentDims(baseLibpod, false))
	for _, d := range intentDims(baseCompat, false) {
		if d.Text != baseLibpodDims[d.Name] {
			t.Errorf("the two base bodies lower differently on %s:\n  compat: %s\n  libpod: %s", d.Name, d.Text, baseLibpodDims[d.Name])
		}
	}

	observed := map[intentDiffKey]bool{}
	for _, pair := range parityCorpus {
		compatBody, libpodBody := corpusBodies(t, pair)
		compatDims := intentDims(compatInput(t, pair.name, compatBody).fresh(), false)
		libpodDims := intentDims(libpodInput(t, pair.name, libpodBody).fresh(), false)
		libpodByName := dimsByName(libpodDims)

		exercised := false
		for _, d := range compatDims {
			if d.Text != baseCompatDims[d.Name] || libpodByName[d.Name] != baseLibpodDims[d.Name] {
				exercised = true
			}
			if d.Text == libpodByName[d.Name] {
				continue
			}
			key := intentDiffKey{Pair: pair.name, Dim: d.Name}
			observed[key] = true
			if _, listed := intentShapeDifferences[key]; !listed {
				t.Errorf("pair %s lowers differently on %s and has no entry in intentShapeDifferences:\n  compat: %s\n  libpod: %s",
					pair.name, d.Name, d.Text, libpodByName[d.Name])
			}
		}
		if _, skip := intentUnexercisedPairs[pair.name]; !exercised && !skip {
			t.Errorf("pair %s lowers to the same intent as the base body on both shapes, so it exercises nothing; fix the lowerer or list it in intentUnexercisedPairs", pair.name)
		}
		if _, skip := intentUnexercisedPairs[pair.name]; exercised && skip {
			t.Errorf("pair %s is listed in intentUnexercisedPairs but now reaches the intent; delete the row", pair.name)
		}
	}

	for key, reason := range intentShapeDifferences {
		if strings.TrimSpace(reason) == "" {
			t.Errorf("intentShapeDifferences row %s has no reason", key)
		}
		if !observed[key] {
			t.Errorf("intentShapeDifferences row %s no longer differs; delete it", key)
		}
	}
	for pair, reason := range intentUnexercisedPairs {
		if strings.TrimSpace(reason) == "" {
			t.Errorf("intentUnexercisedPairs row %s has no reason", pair)
		}
	}
}

// TestCreateIntentCorpusValues pins what a few corpus pairs lower to, on both
// shapes at once, so the cross-shape equality can't pass by both sides being
// wrong the same way.
func TestCreateIntentCorpusValues(t *testing.T) {
	pairs := map[string]parityPair{}
	for _, pair := range parityCorpus {
		pairs[pair.name] = pair
	}
	cases := []struct {
		pair  string
		check func(t *testing.T, it *createIntent)
	}{
		{"privileged", func(t *testing.T, it *createIntent) {
			if !it.Privileged {
				t.Error("Privileged = false")
			}
		}},
		{"ns-host-case", func(t *testing.T, it *createIntent) {
			if got := it.NS[createNSPID]; got.Mode != nsHost {
				t.Errorf("PID = %+v, want host", got)
			}
		}},
		{"ns-path-net", func(t *testing.T, it *createIntent) {
			if got := it.NS[createNSNet]; got.Mode != nsPath || got.Ref != "/proc/1/ns/net" {
				t.Errorf("net = %+v, want path /proc/1/ns/net", got)
			}
		}},
		{"ns-share-cgroup", func(t *testing.T, it *createIntent) {
			if got := it.NS[createNSCgroup]; got.Mode != nsContainer || got.Ref != "x" {
				t.Errorf("cgroup = %+v, want container x", got)
			}
		}},
		{"ns-private-explicit", func(t *testing.T, it *createIntent) {
			if got := it.NS[createNSPID]; got.Mode != nsPrivate {
				t.Errorf("PID = %+v, want private", got)
			}
		}},
		{"ns-unknown-mode-ipc", func(t *testing.T, it *createIntent) {
			if got := it.NS[createNSIPC]; got.Mode != nsUnknown || got.Raw != "bogus" {
				t.Errorf("IPC = %+v, want unknown bogus", got)
			}
		}},
		{"seccomp-inline-allow-all", func(t *testing.T, it *createIntent) {
			entries := it.Sec.Seccomp.Entries
			if len(entries) != 1 || !entries[0].Inline || entries[0].Value != `{"defaultAction":"SCMP_ACT_ALLOW"}` {
				t.Errorf("seccomp = %+v, want one inline profile", entries)
			}
		}},
		{"apparmor-unlisted-profile", func(t *testing.T, it *createIntent) {
			if entries := it.Sec.AppArmor.Entries; len(entries) != 1 || entries[0].Value != "evil" || entries[0].Inline {
				t.Errorf("apparmor = %+v, want evil", entries)
			}
		}},
		{"selinux-label-nested", func(t *testing.T, it *createIntent) {
			if !slices.Equal(it.Sec.SELinux, []string{"nested"}) {
				t.Errorf("SELinux = %q, want [nested]", it.Sec.SELinux)
			}
		}},
		{"selinux-disable", func(t *testing.T, it *createIntent) {
			if !slices.Equal(it.Sec.SELinux, []string{"disable"}) {
				t.Errorf("SELinux = %q, want [disable]", it.Sec.SELinux)
			}
		}},
		{"nnp-missing", func(t *testing.T, it *createIntent) {
			if it.Sec.NoNewPrivs != triUnset {
				t.Errorf("NoNewPrivs = %s, want unset", it.Sec.NoNewPrivs)
			}
		}},
		{"system-paths-masked-override", func(t *testing.T, it *createIntent) {
			if !it.Sec.SystemPathsUnconfined {
				t.Error("SystemPathsUnconfined = false")
			}
		}},
		{"device-cgroup-rule-resource-limits", func(t *testing.T, it *createIntent) {
			if !slices.Equal(it.CgroupRules, []string{"c 1:3 rwm"}) {
				t.Errorf("CgroupRules = %q", it.CgroupRules)
			}
		}},
		{"device-cgroup-rule-wildcard", func(t *testing.T, it *createIntent) {
			if !slices.Equal(it.CgroupRules, []string{"a *:* rwm"}) {
				t.Errorf("CgroupRules = %q", it.CgroupRules)
			}
		}},
		{"limit-cpu-shares-only", func(t *testing.T, it *createIntent) {
			if it.Res.CPUShares != 512 || it.Res.CPUQuota != 0 {
				t.Errorf("Res = %+v, want shares 512 and no quota", it.Res)
			}
		}},
		{"oom-score-negative", func(t *testing.T, it *createIntent) {
			if it.Scalars.OOMScoreAdj == nil || *it.Scalars.OOMScoreAdj != -500 {
				t.Errorf("OOMScoreAdj = %s, want -500", renderPtr(it.Scalars.OOMScoreAdj))
			}
		}},
		{"launch-env", func(t *testing.T, it *createIntent) {
			if !slices.Equal(it.Launch.Env, []string{"SECRET=1"}) {
				t.Errorf("Env = %q", it.Launch.Env)
			}
		}},
		{"endpoint-static-ip", func(t *testing.T, it *createIntent) {
			if len(it.Endpoints) != 1 || it.Endpoints[0].Network != "proxy" || !slices.Equal(it.Endpoints[0].StaticIPs, []string{"10.0.0.5"}) {
				t.Errorf("Endpoints = %+v", it.Endpoints)
			}
		}},
		{"endpoint-static-mac", func(t *testing.T, it *createIntent) {
			if len(it.Endpoints) != 1 || !it.Endpoints[0].HasMAC {
				t.Errorf("Endpoints = %+v", it.Endpoints)
			}
		}},
		{"networks-listed", func(t *testing.T, it *createIntent) {
			if !slices.Equal(it.Nets, []string{"proxy"}) {
				t.Errorf("Nets = %q, want [proxy]", it.Nets)
			}
		}},
		{"networks-host", func(t *testing.T, it *createIntent) {
			if len(it.Nets) != 0 || it.NS[createNSNet].Mode != nsHost {
				t.Errorf("Nets = %q, net = %+v, want host and no network", it.Nets, it.NS[createNSNet])
			}
		}},
		{"log-path", func(t *testing.T, it *createIntent) {
			if len(it.HostPaths) != 1 || it.HostPaths[0].Kind != hostPathLogPath || it.HostPaths[0].Path != "/etc/cron.d/x" {
				t.Errorf("HostPaths = %+v", it.HostPaths)
			}
		}},
		{"tmpfs-exec", func(t *testing.T, it *createIntent) {
			if len(it.Mounts) != 1 || it.Mounts[0].Kind != mountTmpfs || it.Mounts[0].Dest != "/scratch" || !slices.Equal(it.Mounts[0].Options, []string{"rw", "exec"}) {
				t.Errorf("Mounts = %+v", it.Mounts)
			}
		}},
		{"bind-relative", func(t *testing.T, it *createIntent) {
			if len(it.Mounts) != 1 || it.Mounts[0].Kind != mountBind || it.Mounts[0].Source != "./data" {
				t.Errorf("Mounts = %+v", it.Mounts)
			}
		}},
	}
	for _, tc := range cases {
		pair, ok := pairs[tc.pair]
		if !ok {
			t.Errorf("corpus has no pair %q", tc.pair)
			continue
		}
		compatBody, libpodBody := corpusBodies(t, pair)
		t.Run(tc.pair+"/compat", func(t *testing.T) { tc.check(t, compatInput(t, tc.pair, compatBody).fresh()) })
		t.Run(tc.pair+"/libpod", func(t *testing.T) { tc.check(t, libpodInput(t, tc.pair, libpodBody).fresh()) })
	}
}

// ---------------------------------------------------------------------------
// Fixtures and seeds
// ---------------------------------------------------------------------------

// compatIntentSeeds are the FuzzContainerCreate f.Add seeds that decode. The
// malformed ones there are for the decoder, not for lowering.
var compatIntentSeeds = []string{
	`{"Image":"busybox:1.37","HostConfig":{"Privileged":true}}`,
	`{"Image":"busybox:1.37","HostConfig":{"NetworkMode":"host"}}`,
	`{"Image":"busybox:1.37","HostConfig":{"Binds":["/srv/unsafe:/data:rw"],"Mounts":[{"Type":"bind","Source":"/srv/also-unsafe","Target":"/config"}]}}`,
	`{"Image":"busybox:1.37","HostConfig":{"Binds":["/srv/sockguard/data:/data:rw","named-cache:/cache"],"Mounts":[{"Type":"bind","Source":"/srv/sockguard/config","Target":"/config"},{"Type":"volume","Source":"build-cache","Target":"/var/cache"}]}}`,
	`{"HostConfig":{"SecurityOpt":["label=disable"]}}`,
	`{"HostConfig":{"SecurityOpt":["label:disable"]}}`,
	`{"HostConfig":{"SecurityOpt":["label=user:system_u"]}}`,
	`{"HostConfig":{"SecurityOpt":["systempaths=unconfined"]}}`,
	`{"HostConfig":{"MaskedPaths":[]}}`,
	`{"HostConfig":{"ReadonlyPaths":[]}}`,
	`{"HostConfig":{"MaskedPaths":null}}`,
	`{"HostConfig":{"Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"none","o":"bind","device":"/"}}}}]}}`,
	`{"HostConfig":{"Mounts":[{"Type":"volume","Source":"vol","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"ext4","device":"/dev/sda1"}}}}]}}`,
	`{"HostConfig":{"LogConfig":{"Type":"syslog","Config":{"syslog-address":"tcp://evil.example:514"}}}}`,
	`{"HostConfig":{"LogConfig":{"Type":"json-file","Config":{"Driver":"gelf","GELF-ADDRESS":"udp://evil.example:12201"}}}}`,
	`{"HostConfig":{"LogConfig":{"Type":"json-file","Config":{"driver=fluentd":"x","max-size":"10m"}}}}`,
	`{"HostConfig":{"Binds":["/srv/sockguard/a:/a:rshared","/srv/sockguard/b:/b"]}}`,
	`{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/srv/sockguard","Target":"/d","BindOptions":{"Propagation":"Shared"}}]}}`,
	`{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/var/lib/docker/x","Target":"/d"}]}}`,
	`{"Volumes":{"/srv/sockguard:/v:rslave,ro":{}}}`,
	`{"Image":"busybox:1.37","HostConfig":{"Mounts":[{"Type":"volume","VolumeOptions":{"DriverConfig":{"Name":"local","Mystery":1}}}]}}`,
	`{"image":"busybox:1.37","hostconfig":{"NETWORKMODE":"bridge","Mystery":true}}`,
	`{"Image":"busybox:1.37","Mystery":0,"HostConfig":{"Mystery":null,"Other":"","More":[]}}`,
}

// fuzzCorpusSeeds reads the go test fuzz v1 files under
// testdata/fuzz/FuzzContainerCreate. Each holds one []byte value.
func fuzzCorpusSeeds(t *testing.T) map[string]string {
	t.Helper()
	dir := filepath.Join("testdata", "fuzz", "FuzzContainerCreate")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	seeds := map[string]string{}
	for _, entry := range entries {
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatalf("read fuzz seed %s: %v", entry.Name(), err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) != 2 || lines[0] != "go test fuzz v1" {
			t.Fatalf("fuzz seed %s is not a go test fuzz v1 file with one value", entry.Name())
		}
		literal, ok := strings.CutPrefix(lines[1], "[]byte(")
		literal, ok2 := strings.CutSuffix(literal, ")")
		if !ok || !ok2 {
			t.Fatalf("fuzz seed %s value %q is not a []byte literal", entry.Name(), lines[1])
		}
		body, err := strconv.Unquote(literal)
		if err != nil {
			t.Fatalf("fuzz seed %s: %v", entry.Name(), err)
		}
		seeds[entry.Name()] = body
	}
	return seeds
}

// libpodFixtureBodies reads every container create capture in testdata/libpod
// and testdata/libpod/specgen. pods/ holds pod create bodies and is not lowered.
func libpodFixtureBodies(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, dir := range []string{"testdata/libpod", "testdata/libpod/specgen"} {
		paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range paths {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read fixture %s: %v", path, err)
			}
			out[path] = string(raw)
		}
	}
	if len(out) == 0 {
		t.Fatal("no libpod fixtures found under testdata/libpod")
	}
	return out
}

// intentInputs is every body the idempotence and reset tests lower: both
// sides of each corpus pair, the libpod fixtures, and the compat seeds. A
// compat seed that doesn't decode is skipped and counted, so the test can't
// pass on an empty list.
func intentInputs(t *testing.T) []intentInput {
	t.Helper()
	var inputs []intentInput
	for _, pair := range parityCorpus {
		compatBody, libpodBody := corpusBodies(t, pair)
		inputs = append(inputs, compatInput(t, "compat "+pair.name, compatBody), libpodInput(t, "libpod "+pair.name, libpodBody))
	}
	for path, body := range libpodFixtureBodies(t) {
		inputs = append(inputs, libpodInput(t, path, body))
	}
	seeds := map[string]string{}
	for i, seed := range compatIntentSeeds {
		seeds[fmt.Sprintf("seed %d", i)] = seed
	}
	for name, seed := range fuzzCorpusSeeds(t) {
		seeds["fuzz "+name] = seed
	}
	decoded := 0
	names := make([]string, 0, len(seeds))
	for name := range seeds {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		req := new(containerCreateRequest)
		if json.Unmarshal([]byte(seeds[name]), req) != nil {
			continue
		}
		decoded++
		inputs = append(inputs, intentInput{name: "compat " + name, shape: createShapeCompat, lower: func(it *createIntent) { lowerCompat(req, it) }})
	}
	if decoded < len(compatIntentSeeds) {
		t.Fatalf("only %d compat seeds decoded, want at least the %d inline ones", decoded, len(compatIntentSeeds))
	}
	return inputs
}

// TestCreateIntentLibpodFixtures lowers every captured libpod body and checks
// the fields each capture exists to carry.
func TestCreateIntentLibpodFixtures(t *testing.T) {
	cases := map[string]func(t *testing.T, it *createIntent){
		"privileged.json": func(t *testing.T, it *createIntent) {
			if !it.Privileged {
				t.Error("Privileged = false")
			}
		},
		"host_network.json": func(t *testing.T, it *createIntent) { wantNS(t, it, createNSNet, nsHost, "") },
		"host_pid.json":     func(t *testing.T, it *createIntent) { wantNS(t, it, createNSPID, nsHost, "") },
		"host_ipc.json":     func(t *testing.T, it *createIntent) { wantNS(t, it, createNSIPC, nsHost, "") },
		"host_userns.json":  func(t *testing.T, it *createIntent) { wantNS(t, it, createNSUser, nsHost, "") },
		"host_uts.json":     func(t *testing.T, it *createIntent) { wantNS(t, it, createNSUTS, nsHost, "") },
		"host_cgroupns.json": func(t *testing.T, it *createIntent) {
			wantNS(t, it, createNSCgroup, nsHost, "")
		},
		"namespace_share_container_ref.json": func(t *testing.T, it *createIntent) {
			wantNS(t, it, createNSNet, nsContainer, "sg-nsshare-target")
		},
		"capabilities.json": func(t *testing.T, it *createIntent) {
			if !slices.Equal(it.CapAdd, []string{"SYS_ADMIN"}) || !slices.Equal(it.CapDrop, []string{"NET_RAW"}) {
				t.Errorf("CapAdd = %q, CapDrop = %q", it.CapAdd, it.CapDrop)
			}
		},
		"devices.json": func(t *testing.T, it *createIntent) {
			if len(it.Devices) != 1 || it.Devices[0].HostPath != "/dev/null" || it.Devices[0].CDI {
				t.Errorf("Devices = %+v, want /dev/null cut from /dev/null:/dev/xnull", it.Devices)
			}
		},
		"labels.json": func(t *testing.T, it *createIntent) {
			if it.Scalars.Labels["sockguard.owner"] != "team-a" {
				t.Errorf("Labels = %v", it.Scalars.Labels)
			}
		},
		"user.json": func(t *testing.T, it *createIntent) {
			if it.User != "1000:1000" {
				t.Errorf("User = %q", it.User)
			}
		},
		"read_only_filesystem.json": func(t *testing.T, it *createIntent) {
			if !it.ReadonlyRootfs {
				t.Error("ReadonlyRootfs = false")
			}
		},
		"sysctls.json": func(t *testing.T, it *createIntent) {
			if it.Scalars.Sysctls["net.ipv4.ip_forward"] != "1" {
				t.Errorf("Sysctls = %v", it.Scalars.Sysctls)
			}
		},
		"mounts_bind_tmpfs.json": func(t *testing.T, it *createIntent) {
			if len(it.Mounts) != 2 || it.Mounts[0].Kind != mountTmpfs || it.Mounts[1].Kind != mountBind || it.Mounts[1].Source != "/tmp/bindsrc" {
				t.Errorf("Mounts = %+v", it.Mounts)
			}
		},
		"volumes_named.json": func(t *testing.T, it *createIntent) {
			if len(it.Mounts) != 1 || it.Mounts[0].Kind != mountVolume || it.Mounts[0].Source != "sg-vol" || it.Mounts[0].Origin != createOriginVolumes {
				t.Errorf("Mounts = %+v", it.Mounts)
			}
		},
		"resource_limits.json": func(t *testing.T, it *createIntent) {
			if it.Res.Mem != 134217728 || it.Res.Swap != 268435456 || it.Res.CPUQuota != 150000 || it.Res.CPUPeriod != 100000 ||
				it.Res.Pids == nil || *it.Res.Pids != 100 {
				t.Errorf("Res = %+v", it.Res)
			}
		},
		"resource_limits_cpu_shares.json": func(t *testing.T, it *createIntent) {
			if it.Res.CPUShares == 0 {
				t.Errorf("Res = %+v, want shares", it.Res)
			}
		},
		"security_opts_seccomp_apparmor_selinux.json": func(t *testing.T, it *createIntent) {
			if len(it.Sec.Seccomp.Entries) != 1 || it.Sec.Seccomp.Entries[0].Value != "unconfined" ||
				len(it.Sec.AppArmor.Entries) != 1 || it.Sec.AppArmor.Entries[0].Value != "unconfined" ||
				!slices.Equal(it.Sec.SELinux, []string{"disable"}) {
				t.Errorf("Sec = %+v", it.Sec)
			}
		},
		"log_path.json": func(t *testing.T, it *createIntent) {
			if !slices.Contains(it.HostPaths, hostPathIntent{Kind: hostPathLogPath, Path: "/var/log/sg-ctr.log"}) {
				t.Errorf("HostPaths = %+v", it.HostPaths)
			}
		},
		"health_log_destination.json": func(t *testing.T, it *createIntent) {
			if !slices.Contains(it.HostPaths, hostPathIntent{Kind: hostPathHealthLog, Path: "/var/log"}) {
				t.Errorf("HostPaths = %+v", it.HostPaths)
			}
		},
		"specgen/cgroup_parent.json": func(t *testing.T, it *createIntent) {
			if it.Scalars.CgroupParent != "/sg-parent" {
				t.Errorf("CgroupParent = %q", it.Scalars.CgroupParent)
			}
		},
		"specgen/device_cgroup_rule.json": func(t *testing.T, it *createIntent) {
			if !slices.Equal(it.CgroupRules, []string{"c 1:3 rwm"}) {
				t.Errorf("CgroupRules = %q", it.CgroupRules)
			}
		},
		"specgen/gpus.json": func(t *testing.T, it *createIntent) {
			if !slices.Equal(it.GPUs, []string{"all"}) {
				t.Errorf("GPUs = %q", it.GPUs)
			}
		},
		"specgen/groups.json": func(t *testing.T, it *createIntent) {
			if !slices.Equal(it.Scalars.Groups, []string{"1001"}) {
				t.Errorf("Groups = %q", it.Scalars.Groups)
			}
		},
		"specgen/hostadd.json": func(t *testing.T, it *createIntent) {
			if !slices.Equal(it.Scalars.ExtraHosts, []string{"db:10.0.0.5"}) {
				t.Errorf("ExtraHosts = %q", it.Scalars.ExtraHosts)
			}
		},
		"specgen/oci_runtime.json": func(t *testing.T, it *createIntent) {
			if it.Scalars.Runtime != "runsc" {
				t.Errorf("Runtime = %q", it.Scalars.Runtime)
			}
		},
		"specgen/unmask.json": func(t *testing.T, it *createIntent) {
			if !it.Sec.SystemPathsUnconfined {
				t.Error("SystemPathsUnconfined = false")
			}
		},
		"specgen/volumes_from.json": func(t *testing.T, it *createIntent) {
			if !slices.Equal(it.Scalars.VolumesFrom, []string{"other-ctr"}) {
				t.Errorf("VolumesFrom = %q", it.Scalars.VolumesFrom)
			}
		},
	}
	checked := map[string]bool{}
	for path, body := range libpodFixtureBodies(t) {
		rel := strings.TrimPrefix(filepath.ToSlash(path), "testdata/libpod/")
		t.Run(rel, func(t *testing.T) {
			it := libpodInput(t, rel, body).fresh()
			if it.Shape != createShapeLibpod {
				t.Errorf("Shape = %s", it.Shape)
			}
			for i, ns := range it.NS {
				if ns.Mode > nsUnknown {
					t.Errorf("NS[%d] has mode %d, outside the enum", i, ns.Mode)
				}
			}
			if check, ok := cases[rel]; ok {
				checked[rel] = true
				check(t, it)
			}
		})
	}
	for rel := range cases {
		if !checked[rel] {
			t.Errorf("no fixture %s to check", rel)
		}
	}
}

func wantNS(t *testing.T, it *createIntent, kind int, mode nsMode, ref string) {
	t.Helper()
	if got := it.NS[kind]; got.Mode != mode || got.Ref != ref {
		t.Errorf("NS[%d] = %+v, want %s %q", kind, got, mode, ref)
	}
}

// TestCreateIntentCompatSeeds checks what the seeds that carry a security or
// host-path detail lower to.
func TestCreateIntentCompatSeeds(t *testing.T) {
	cases := []struct {
		body  string
		check func(t *testing.T, it *createIntent)
	}{
		{`{"HostConfig":{"SecurityOpt":["label=disable"]}}`, func(t *testing.T, it *createIntent) {
			if !slices.Equal(it.Sec.SELinux, []string{"disable"}) {
				t.Errorf("SELinux = %q", it.Sec.SELinux)
			}
		}},
		{`{"HostConfig":{"SecurityOpt":["label:disable"]}}`, func(t *testing.T, it *createIntent) {
			if !slices.Equal(it.Sec.SELinux, []string{"disable"}) {
				t.Errorf("SELinux = %q, want the colon form read like the equals form", it.Sec.SELinux)
			}
		}},
		{`{"HostConfig":{"SecurityOpt":["systempaths=unconfined"]}}`, func(t *testing.T, it *createIntent) {
			if !it.Sec.SystemPathsUnconfined {
				t.Error("SystemPathsUnconfined = false")
			}
		}},
		{`{"HostConfig":{"MaskedPaths":[]}}`, func(t *testing.T, it *createIntent) {
			if !it.Sec.SystemPathsUnconfined {
				t.Error("an empty MaskedPaths list is the unconfined override")
			}
		}},
		{`{"HostConfig":{"MaskedPaths":null}}`, func(t *testing.T, it *createIntent) {
			if it.Sec.SystemPathsUnconfined {
				t.Error("a null MaskedPaths is the daemon default")
			}
		}},
		{`{"HostConfig":{"SecurityOpt":["writable-cgroups"]}}`, func(t *testing.T, it *createIntent) {
			if !it.Sec.WritableCgroups {
				t.Error("WritableCgroups = false for the bare word")
			}
		}},
		{`{"HostConfig":{"SecurityOpt":["writable-cgroups=false"]}}`, func(t *testing.T, it *createIntent) {
			if it.Sec.WritableCgroups {
				t.Error("WritableCgroups = true for an explicit false")
			}
		}},
		{`{"HostConfig":{"SecurityOpt":["no-new-privileges:true","no-new-privileges=false"]}}`, func(t *testing.T, it *createIntent) {
			if it.Sec.NoNewPrivs != triFalse {
				t.Errorf("NoNewPrivs = %s, want false: any non-true entry wins", it.Sec.NoNewPrivs)
			}
		}},
		{`{"HostConfig":{"SecurityOpt":["no-new-privileges"]}}`, func(t *testing.T, it *createIntent) {
			if it.Sec.NoNewPrivs != triTrue {
				t.Errorf("NoNewPrivs = %s, want true for the bare word", it.Sec.NoNewPrivs)
			}
		}},
		{`{"HostConfig":{"SecurityOpt":["seccomp=unconfined","seccomp=/etc/app.json"]}}`, func(t *testing.T, it *createIntent) {
			if len(it.Sec.Seccomp.Entries) != 2 {
				t.Errorf("Seccomp = %+v, want every entry kept so each can be gated", it.Sec.Seccomp.Entries)
			}
		}},
		{`{"HostConfig":{"LogConfig":{"Type":"json-file","Config":{"path=/var/log/x":"y"}}}}`, func(t *testing.T, it *createIntent) {
			if !slices.Contains(it.HostPaths, hostPathIntent{Kind: hostPathLogPath, Path: "y"}) {
				t.Errorf("HostPaths = %+v, want the path= spelling read as a log path", it.HostPaths)
			}
		}},
		{`{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/srv","Target":"/d","BindOptions":{"Propagation":"Shared"}}]}}`, func(t *testing.T, it *createIntent) {
			if len(it.Mounts) != 1 || !slices.Equal(it.Mounts[0].Options, []string{"Shared"}) {
				t.Errorf("Mounts = %+v, want the propagation as an option", it.Mounts)
			}
		}},
		{`{"HostConfig":{"Binds":["/srv/a:/a:rshared,ro","named:/cache","/anon"]}}`, func(t *testing.T, it *createIntent) {
			if len(it.Mounts) != 3 ||
				it.Mounts[0].Kind != mountBind || !slices.Equal(it.Mounts[0].Options, []string{"rshared", "ro"}) ||
				it.Mounts[1].Kind != mountVolume || it.Mounts[1].Source != "named" ||
				it.Mounts[2].Kind != mountVolume || it.Mounts[2].Dest != "/anon" || it.Mounts[2].Source != "" {
				t.Errorf("Mounts = %+v", it.Mounts)
			}
		}},
		{`{"Volumes":{"/srv/sockguard:/v:rslave,ro":{}}}`, func(t *testing.T, it *createIntent) {
			if len(it.Mounts) != 1 || it.Mounts[0].Kind != mountBind || it.Mounts[0].Origin != createOriginConfigVolumes {
				t.Errorf("Mounts = %+v, want the ':/' key read as a bind", it.Mounts)
			}
		}},
		{`{"MacAddress":"02:42:ac:11:00:02"}`, func(t *testing.T, it *createIntent) {
			if len(it.Endpoints) != 1 || it.Endpoints[0].Network != "" || !it.Endpoints[0].HasMAC {
				t.Errorf("Endpoints = %+v, want the root MacAddress as the unnamed endpoint", it.Endpoints)
			}
		}},
		{`{"HostConfig":{"NetworkMode":"container:"}}`, func(t *testing.T, it *createIntent) {
			if got := it.NS[createNSNet]; got.Mode != nsUnknown || len(it.Nets) != 0 {
				t.Errorf("net = %+v, Nets = %q, want an unknown join and no network", got, it.Nets)
			}
		}},
		{`{"HostConfig":{"NetworkMode":"mynet"},"NetworkingConfig":{"EndpointsConfig":{"mynet":{},"other":{}}}}`, func(t *testing.T, it *createIntent) {
			if !slices.Equal(it.Nets, []string{"mynet", "other"}) || it.NS[createNSNet].Mode != nsPrivate {
				t.Errorf("Nets = %q, net = %+v, want the union once", it.Nets, it.NS[createNSNet])
			}
		}},
		{`{"HostConfig":{"NetworkMode":"bridge"}}`, func(t *testing.T, it *createIntent) {
			if it.NS[createNSNet].Mode != nsPrivate {
				t.Errorf("net = %+v, want private", it.NS[createNSNet])
			}
		}},
		{`{"HostConfig":{"PidMode":"ns:/proc/9/ns/pid"}}`, func(t *testing.T, it *createIntent) {
			wantNS(t, it, createNSPID, nsPath, "/proc/9/ns/pid")
		}},
		{`{"HostConfig":{"UTSMode":"container:peer"}}`, func(t *testing.T, it *createIntent) {
			wantNS(t, it, createNSUTS, nsContainer, "peer")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.body, func(t *testing.T) { tc.check(t, compatInput(t, "seed", tc.body).fresh()) })
	}
}

// ---------------------------------------------------------------------------
// Idempotence, reset and pooling
// ---------------------------------------------------------------------------

// TestCreateIntentLoweringIdempotentAcrossReuse lowers every input into one
// intent that is reset between bodies, in two orders, and requires each result
// to equal the same body lowered into a new intent: lower A, reset, lower B
// shows no residue from A.
func TestCreateIntentLoweringIdempotentAcrossReuse(t *testing.T) {
	inputs := intentInputs(t)
	if len(inputs) < 2*len(parityCorpus) {
		t.Fatalf("only %d inputs", len(inputs))
	}
	want := make([][]intentDim, len(inputs))
	for i, in := range inputs {
		want[i] = intentDims(in.fresh(), true)
	}

	order := make([]int, len(inputs))
	for i := range order {
		order[i] = i
	}
	for _, reversed := range []bool{false, true} {
		reuse := new(createIntent)
		seq := slices.Clone(order)
		if reversed {
			slices.Reverse(seq)
		}
		for _, i := range seq {
			reuse.resetForReuse()
			inputs[i].lower(reuse)
			got := intentDims(reuse, true)
			for j := range got {
				if got[j] != want[i][j] {
					t.Fatalf("%s lowered into a reused intent differs on %s (reversed=%t):\n  reused: %s\n  fresh:  %s",
						inputs[i].name, got[j].Name, reversed, got[j].Text, want[i][j].Text)
				}
			}
		}
		reuse.resetForReuse()
		assertIntentEmpty(t, reflect.ValueOf(reuse).Elem(), "createIntent")
	}

	// Lowering the same body twice into fresh intents agrees: nothing depends
	// on map order or on a clock.
	for i, in := range inputs {
		again := intentDims(in.fresh(), true)
		for j := range again {
			if again[j] != want[i][j] {
				t.Fatalf("%s lowers differently on a second run on %s:\n  first:  %s\n  second: %s",
					in.name, again[j].Name, want[i][j].Text, again[j].Text)
			}
		}
	}
}

func TestCreateIntentResetClearsEveryField(t *testing.T) {
	it := new(createIntent)
	for _, in := range intentInputs(t) {
		in.lower(it)
	}
	it.PodJoin = "pod"
	it.Ports = append(it.Ports, portIntent{HostIP: "0.0.0.0"})
	it.Sec.WritableCgroups = true
	if len(it.Mounts) == 0 || len(it.scratch) == 0 {
		t.Fatal("setup lowered nothing")
	}
	mountCap, scratchCap := cap(it.Mounts), cap(it.scratch)

	it.resetForReuse()
	assertIntentEmpty(t, reflect.ValueOf(it).Elem(), "createIntent")
	if cap(it.Mounts) != mountCap || cap(it.scratch) != scratchCap {
		t.Errorf("reset dropped capacity: mounts %d to %d, scratch %d to %d", mountCap, cap(it.Mounts), scratchCap, cap(it.scratch))
	}
}

func TestCreateIntentPoolReturnsCleanIntent(t *testing.T) {
	pair := parityCorpus[0]
	for _, p := range parityCorpus {
		if p.name == "bind-source-mutation" {
			pair = p
		}
	}
	compatBody, libpodBody := corpusBodies(t, pair)
	for range 8 {
		it := acquireCreateIntent()
		assertIntentEmpty(t, reflect.ValueOf(it).Elem(), "createIntent")
		compatInput(t, pair.name, compatBody).lower(it)
		releaseCreateIntent(it)

		it = acquireCreateIntent()
		assertIntentEmpty(t, reflect.ValueOf(it).Elem(), "createIntent")
		libpodInput(t, pair.name, libpodBody).lower(it)
		releaseCreateIntent(it)
	}

	big := new(createIntent)
	big.Mounts = make([]mountIntent, 0, createIntentReuseCap+1)
	if !big.oversizedForReuse() {
		t.Error("an intent holding more than the reuse cap is still poolable")
	}
	big = new(createIntent)
	big.scratch = make([]string, 0, createIntentScratchCap+1)
	if !big.oversizedForReuse() {
		t.Error("an intent with an oversized scratch buffer is still poolable")
	}
	releaseCreateIntent(nil)
}

// TestCreateIntentLowerersAliasTheRequest pins that a lowerer assigns instead
// of copying: the strings and slices of the intent are the request's own.
func TestCreateIntentLowerersAliasTheRequest(t *testing.T) {
	compat := decodeCompatForIntent(t, "alias", `{"Cmd":["a","b"],"Env":["K=V"],"Image":"img","HostConfig":{"CapAdd":["X"],"Binds":["/src:/dst:ro"],"DeviceRequests":[{"Driver":"cdi"}]}}`)
	it := new(createIntent)
	lowerCompat(compat, it)
	if &it.Launch.Cmd[0] != &compat.Cmd[0] || &it.Launch.Env[0] != &compat.Env[0] || &it.CapAdd[0] != &compat.HostConfig.CapAdd[0] ||
		&it.DeviceRequests[0] != &compat.HostConfig.DeviceRequests[0] {
		t.Error("compat lowering copied a slice it should alias")
	}
	if len(it.Mounts) != 1 || reflect.ValueOf(it.Mounts[0].Source).UnsafePointer() != reflect.ValueOf(compat.HostConfig.Binds[0]).UnsafePointer() {
		t.Error("compat lowering copied the bind source instead of slicing the string")
	}

	libpod := decodeLibpodForIntent(t, "alias", `{"command":["a","b"],"cap_add":["X"],"gpus":["all"],"labels":{"k":"v"},"image":"img"}`)
	it.resetForReuse()
	lowerLibpod(libpod, it)
	if &it.Launch.Cmd[0] != &libpod.Command[0] || &it.CapAdd[0] != &libpod.CapAdd[0] || &it.GPUs[0] != &libpod.GPUs[0] {
		t.Error("libpod lowering copied a slice it should alias")
	}
	if reflect.ValueOf(it.Scalars.Labels).Pointer() != reflect.ValueOf(libpod.Labels).Pointer() {
		t.Error("libpod lowering copied the labels map")
	}
}

// ---------------------------------------------------------------------------
// Allocations and benchmarks
// ---------------------------------------------------------------------------

// compatLowerBody is a body that reaches every compat lowering path that can
// allocate: binds with option lists, mounts with propagation, tmpfs, config
// volumes, security options, log paths and several networks.
const compatLowerBody = `{
	"Image":"alpine:3.19",
	"Cmd":["sh","-c","echo hi"],
	"Entrypoint":"/bin/sh",
	"Env":["A=1","B=2"],
	"User":"1000:1000",
	"Labels":{"app":"web","owner":"team"},
	"Healthcheck":{"Test":["CMD","true"]},
	"Volumes":{"/data":{},"/srv/cfg:/cfg:ro":{}},
	"MacAddress":"02:42:ac:11:00:02",
	"HostConfig":{
		"NetworkMode":"proxy",
		"PidMode":"container:peer",
		"IpcMode":"private",
		"UsernsMode":"host",
		"CgroupnsMode":"private",
		"UTSMode":"ns:/proc/1/ns/uts",
		"Binds":["/srv/data:/data:ro,rshared","named:/cache","/anon"],
		"Mounts":[
			{"Type":"bind","Source":"/srv/cfg","Target":"/cfg","BindOptions":{"Propagation":"rslave"}},
			{"Type":"volume","Source":"v","Target":"/v","VolumeOptions":{"Subpath":"s","DriverConfig":{"Name":"local","Options":{"o":"bind"}}}},
			{"Type":"tmpfs","Target":"/t","TmpfsOptions":{"Options":[["mode","1770"]]}}
		],
		"Tmpfs":{"/scratch":"rw,noexec,nosuid","/run":"rw"},
		"Devices":[{"PathOnHost":"/dev/fuse"}],
		"DeviceRequests":[{"Driver":"nvidia","Count":-1,"Capabilities":[["gpu"]]}],
		"DeviceCgroupRules":["c 1:3 rwm"],
		"SecurityOpt":["no-new-privileges:true","seccomp=default.json","apparmor=app","label=type:spc_t","systempaths=unconfined"],
		"CapAdd":["NET_BIND_SERVICE"],"CapDrop":["ALL"],
		"ReadonlyRootfs":true,
		"Memory":268435456,"MemorySwap":0,"NanoCpus":500000000,"CpuQuota":50000,"CpuPeriod":100000,"CpuShares":512,"PidsLimit":100,
		"Sysctls":{"net.ipv4.ip_forward":"1"},
		"VolumesFrom":["other"],"CgroupParent":"/p","GroupAdd":["44"],"ExtraHosts":["db:10.0.0.5"],
		"OomScoreAdj":-100,"StorageOpt":{"size":"1G"},"Runtime":"runsc","Annotations":{"team":"a"},
		"MaskedPaths":[],
		"LogConfig":{"Type":"json-file","Config":{"max-size":"10m","path":"/var/log/x"}}
	},
	"NetworkingConfig":{"EndpointsConfig":{
		"proxy":{"IPAMConfig":{"IPv4Address":"10.0.0.5","LinkLocalIPs":["169.254.1.1"]},"Aliases":["web"],"Links":["a:b"],"MacAddress":"02:42:ac:11:00:03","DriverOpts":{"k":"v"},"GwPriority":2},
		"backend":{}
	}}
}`

const libpodLowerBody = `{
	"image":"alpine:3.19",
	"command":["sh","-c","echo hi"],
	"entrypoint":["/bin/sh"],
	"env":{"A":"1","B":"2"},
	"user":"1000:1000",
	"labels":{"app":"web","owner":"team"},
	"healthconfig":{"Test":["CMD","true"]},
	"netns":{"nsmode":"bridge"},
	"pidns":{"nsmode":"container","value":"peer"},
	"ipcns":{"nsmode":"private"},
	"userns":{"nsmode":"host"},
	"utsns":{"nsmode":"path","value":"/proc/1/ns/uts"},
	"mounts":[
		{"type":"bind","source":"/srv/data","destination":"/data","options":["rbind","ro"]},
		{"type":"tmpfs","destination":"/scratch","options":["rw","noexec"]}
	],
	"volumes":[{"Name":"named","Dest":"/cache"}],
	"devices":[{"path":"/dev/fuse"}],
	"gpus":["all"],
	"device_cgroup_rule":[{"type":"c","major":1,"minor":3,"access":"rwm"}],
	"seccomp_profile_path":"default.json",
	"apparmor_profile":"app",
	"selinux_opts":["type:spc_t"],
	"no_new_privileges":true,
	"unmask":["ALL"],
	"cap_add":["NET_BIND_SERVICE"],"cap_drop":["ALL"],
	"read_only_filesystem":true,
	"resource_limits":{"memory":{"limit":268435456,"swap":0},"cpu":{"quota":50000,"period":100000,"shares":512},"pids":{"limit":100}},
	"sysctl":{"net.ipv4.ip_forward":"1"},
	"volumes_from":["other"],"cgroup_parent":"/p","groups":["44"],"hostadd":["db:10.0.0.5"],
	"oom_score_adj":-100,"storage_opts":{"size":"1G"},"oci_runtime":"runsc","annotations":{"team":"a"},
	"log_configuration":{"driver":"json-file","path":"/var/log/x"},
	"Networks":{"proxy":{"static_ips":["10.0.0.5"],"aliases":["web"],"options":{"k":"v"}},"backend":{}}
}`

// TestCreateIntentCompatLoweringAllocatesNothing is the hot-path gate: the
// compat inspector decodes into a pooled request, so lowering it into a
// pooled intent has to cost nothing once the intent has grown to fit. It
// holds one intent across runs instead of going through the pool, which the
// race detector makes drop entries at random.
func TestCreateIntentCompatLoweringAllocatesNothing(t *testing.T) {
	req := decodeCompatForIntent(t, "alloc", compatLowerBody)
	it := new(createIntent)
	lowerCompat(req, it)
	if len(it.Mounts) == 0 || len(it.Endpoints) == 0 || len(it.Sec.Seccomp.Entries) == 0 || len(it.HostPaths) == 0 {
		t.Fatalf("the allocation body doesn't reach the lowering paths it is for: %s", intentDims(it, true))
	}

	allocs := testing.AllocsPerRun(200, func() {
		it.resetForReuse()
		lowerCompat(req, it)
	})
	if allocs != 0 {
		t.Fatalf("lowering a compat body allocated %v times per run, want 0", allocs)
	}

	// Every body in the corpus, each on its own intent, after a warm-up.
	if raceBuild {
		return
	}
	for _, pair := range parityCorpus {
		compatBody, _ := corpusBodies(t, pair)
		req := decodeCompatForIntent(t, pair.name, compatBody)
		it := new(createIntent)
		lowerCompat(req, it)
		if allocs := testing.AllocsPerRun(50, func() {
			it.resetForReuse()
			lowerCompat(req, it)
		}); allocs != 0 {
			t.Errorf("lowering compat pair %s allocated %v times per run, want 0", pair.name, allocs)
		}
	}
}

func BenchmarkLowerCreateCompat(b *testing.B) {
	req := new(containerCreateRequest)
	if err := json.Unmarshal([]byte(compatLowerBody), req); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		it := acquireCreateIntent()
		lowerCompat(req, it)
		releaseCreateIntent(it)
	}
}

func BenchmarkLowerCreateLibpod(b *testing.B) {
	req := new(libpodContainerCreateRequest)
	if err := json.Unmarshal([]byte(libpodLowerBody), req); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		it := acquireCreateIntent()
		lowerLibpod(req, it)
		releaseCreateIntent(it)
	}
}

// TestCreateIntentSortsConfigVolumeTiesOnOptions pins that two Volumes specs
// sharing a source and destination come out in the same order every time,
// whatever order the map is walked in.
func TestCreateIntentSortsConfigVolumeTiesOnOptions(t *testing.T) {
	compat := decodeCompatForIntent(t, "volume-ties", `{"Volumes":{"vol:/data:rw":{},"vol:/data:ro":{},"vol:/data:z":{},"vol:/data":{},"vol:/data:ro,z":{}}}`)
	want := []string{"", "ro", "ro,z", "rw", "z"}
	for i := range 200 {
		it := new(createIntent)
		lowerCompat(compat, it)
		var got []string
		for _, m := range it.Mounts {
			got = append(got, strings.Join(m.Options, ","))
		}
		if !slices.Equal(got, want) {
			t.Fatalf("run %d: options order = %q, want %q", i, got, want)
		}
	}
}
