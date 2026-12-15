package filter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// A refused Dockerfile is named in the reason: "the Dockerfile" when the check
// has no file name for it, and the quoted name when it does.
// build_base_images.go `name != ""`.
func TestBaseImageDockerfileRefusalNamesTheFile(t *testing.T) {
	const dockerfile = "FROM scratch\nCOPY --fr\"om\"=evil.io/x /tool /tool\n"
	tests := []struct {
		name     string
		fileName string
		wantFile string
	}{
		{name: "no name", fileName: "", wantFile: "the Dockerfile"},
		{name: "named", fileName: "Containerfile", wantFile: `Dockerfile "Containerfile"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &baseImageChecks{}
			got := b.dockerfileDenyReason([]byte(dockerfile), tt.fileName)
			want := "build denied: " + tt.wantFile + " can't be held to request_body.image_pull: "
			if !strings.HasPrefix(got, want) {
				t.Fatalf("dockerfileDenyReason() = %q, want prefix %q", got, want)
			}
		})
	}
}

// An allowed build whose context an inspector spooled to disk is not holdable,
// and the refusal removes the spool: nothing is left behind in the temp dir.
// approval_hold.go `remove != nil` after the spooled-body check.
func TestApprovalHoldRemovesASpooledBodyItRefuses(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	h := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond})
	r := httptest.NewRequest(http.MethodPost, "/build?t=x", bytes.NewReader(mustBuildContextTar(t, "Dockerfile", "FROM scratch\n")))
	r.Header.Set("Content-Type", "application/json")
	res := h.do(r)
	if res.status() != http.StatusForbidden || res.reason() != reasonCodeApprovalNotHoldable {
		t.Fatalf("status %d, body %s, want 403 approval_not_holdable", res.status(), res.rec.Body.String())
	}
	if !strings.Contains(res.rec.Body.String(), notHoldableSpooled) {
		t.Fatalf("body %s, want the spooled-body refusal", res.rec.Body.String())
	}
	left, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Fatalf("temp dir holds %d leftover entries after the refusal, want 0", len(left))
	}
}

// A pod create's pod and networks fields are read as a string and an object. A
// value of another type sets the decode error that refuses the request, and a
// well-formed one leaves it unset.
// create_exposure.go `err != nil` on the pod and networks unmarshals.
func TestLowerLibpodPodExposureReportsADecodeError(t *testing.T) {
	tests := []struct {
		name    string
		req     libpodPodCreateRequest
		wantErr bool
		wantNet []string
		wantPod string
	}{
		{name: "pod string", req: libpodPodCreateRequest{Pod: json.RawMessage(`"web"`)}, wantPod: "web"},
		{name: "pod not a string", req: libpodPodCreateRequest{Pod: json.RawMessage(`1`)}, wantErr: true},
		{name: "networks object", req: libpodPodCreateRequest{Networks: json.RawMessage(`{"b":{},"a":{}}`)}, wantNet: []string{"a", "b"}},
		{name: "networks not an object", req: libpodPodCreateRequest{Networks: json.RawMessage(`["a"]`)}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var it createIntent
			lowerLibpodPodExposure(&tt.req, &it)
			if (it.DecodeErr != nil) != tt.wantErr {
				t.Fatalf("DecodeErr = %v, want error: %v", it.DecodeErr, tt.wantErr)
			}
			if it.PodJoin != tt.wantPod {
				t.Errorf("PodJoin = %q, want %q", it.PodJoin, tt.wantPod)
			}
			if !slices.Equal(it.Nets, tt.wantNet) {
				t.Errorf("Nets = %v, want %v", it.Nets, tt.wantNet)
			}
		})
	}
}

// The unknown-field log line is built for any number of names, none included.
// container_create_unknown_fields.go `len(names)+1` capacity.
func TestFormatContainerCreateUnknownFieldsWithNoNames(t *testing.T) {
	if got := formatContainerCreateUnknownFields(nil); got != "" {
		t.Fatalf("formatContainerCreateUnknownFields(nil) = %q, want empty", got)
	}
}

// A recycled create intent keeps what each owned slice grew to, up to the reuse
// cap: one at exactly the cap is kept, one past it is dropped. Each slice has
// its own comparison.
// create_intent.go oversizedForReuse.
func TestCreateIntentOversizedForReuseBoundaries(t *testing.T) {
	slots := []struct {
		name string
		set  func(it *createIntent, n int)
		cap  int
	}{
		{"Mounts", func(it *createIntent, n int) { it.Mounts = make([]mountIntent, 0, n) }, createIntentReuseCap},
		{"HostPaths", func(it *createIntent, n int) { it.HostPaths = make([]hostPathIntent, 0, n) }, createIntentReuseCap},
		{"Devices", func(it *createIntent, n int) { it.Devices = make([]deviceIntent, 0, n) }, createIntentReuseCap},
		{"Endpoints", func(it *createIntent, n int) { it.Endpoints = make([]endpointIntent, 0, n) }, createIntentReuseCap},
		{"Ports", func(it *createIntent, n int) { it.Ports = make([]portIntent, 0, n) }, createIntentReuseCap},
		{"Nets", func(it *createIntent, n int) { it.Nets = make([]string, 0, n) }, createIntentReuseCap},
		{"Seccomp entries", func(it *createIntent, n int) { it.Sec.Seccomp.Entries = make([]secProfile, 0, n) }, createIntentReuseCap},
		{"AppArmor entries", func(it *createIntent, n int) { it.Sec.AppArmor.Entries = make([]secProfile, 0, n) }, createIntentReuseCap},
		{"SELinux", func(it *createIntent, n int) { it.Sec.SELinux = make([]string, 0, n) }, createIntentReuseCap},
		{"Sec order", func(it *createIntent, n int) { it.Sec.Order = make([]secRef, 0, n) }, createIntentReuseCap},
		{"scratch", func(it *createIntent, n int) { it.scratch = make([]string, 0, n) }, createIntentScratchCap},
	}
	for _, slot := range slots {
		t.Run(slot.name, func(t *testing.T) {
			var at createIntent
			slot.set(&at, slot.cap)
			if at.oversizedForReuse() {
				t.Fatalf("oversizedForReuse() = true at a cap of %d, want false", slot.cap)
			}
			var over createIntent
			slot.set(&over, slot.cap+1)
			if !over.oversizedForReuse() {
				t.Fatalf("oversizedForReuse() = false at a cap of %d, want true", slot.cap+1)
			}
		})
	}
}

// The mount's Subpath is the volume's own, and the image's only when the
// volume names none.
// create_intent.go lowerCompatMounts `mount.Subpath == ""`.
func TestLowerCompatMountsSubpathPrefersTheVolumeOne(t *testing.T) {
	tests := []struct {
		name        string
		mount       string
		wantSubpath string
		wantVolume  string
		wantImage   string
	}{
		{name: "volume only", mount: `{"Type":"volume","Source":"v","Target":"/a","VolumeOptions":{"Subpath":"vsub"}}`, wantSubpath: "vsub", wantVolume: "vsub"},
		{name: "image only", mount: `{"Type":"image","Source":"i","Target":"/a","ImageOptions":{"Subpath":"isub"}}`, wantSubpath: "isub", wantImage: "isub"},
		{name: "both", mount: `{"Type":"volume","Source":"v","Target":"/a","VolumeOptions":{"Subpath":"vsub"},"ImageOptions":{"Subpath":"isub"}}`, wantSubpath: "vsub", wantVolume: "vsub", wantImage: "isub"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var req containerCreateRequest
			if err := json.Unmarshal([]byte(`{"HostConfig":{"Mounts":[`+tt.mount+`]}}`), &req); err != nil {
				t.Fatal(err)
			}
			var it createIntent
			lowerCompatMounts(&req, &it)
			if len(it.Mounts) != 1 {
				t.Fatalf("lowered %d mounts, want 1", len(it.Mounts))
			}
			m := it.Mounts[0]
			if m.Subpath != tt.wantSubpath || m.VolumeSubpath != tt.wantVolume || m.ImageSubpath != tt.wantImage {
				t.Fatalf("subpaths = %q/%q/%q, want %q/%q/%q", m.Subpath, m.VolumeSubpath, m.ImageSubpath, tt.wantSubpath, tt.wantVolume, tt.wantImage)
			}
		})
	}
}

// The legacy unnamed endpoint sorts ahead of every named one, from either side.
// create_intent.go compareEndpoints.
func TestCompareEndpointsPutsTheLegacyEndpointFirst(t *testing.T) {
	legacy := endpointIntent{Legacy: true}
	named := endpointIntent{Network: "a"}
	if got := compareEndpoints(legacy, named); got != -1 {
		t.Errorf("compareEndpoints(legacy, named) = %d, want -1", got)
	}
	if got := compareEndpoints(named, legacy); got != 1 {
		t.Errorf("compareEndpoints(named, legacy) = %d, want 1", got)
	}
	if got := compareEndpoints(named, endpointIntent{Network: "b"}); got >= 0 {
		t.Errorf("compareEndpoints(a, b) = %d, want negative", got)
	}
}

// A profile is set by having an entry and only then.
// create_intent.go optProfile.Set.
func TestOptProfileSetNeedsAnEntry(t *testing.T) {
	if (optProfile{}).Set() {
		t.Error("an empty profile reports Set() = true")
	}
	if !(optProfile{Entries: []secProfile{{}}}).Set() {
		t.Error("a profile with one entry reports Set() = false")
	}
}

// An image-volume mount with no entry left in image_volumes keeps the source it
// has and does not read past the list.
// create_intent.go lowerLibpodReferences `imageVolume >= len(req.ImageVolumes)`.
func TestLowerLibpodReferencesStopsAtTheLastImageVolume(t *testing.T) {
	req := &libpodContainerCreateRequest{ImageVolumes: []json.RawMessage{json.RawMessage(`{"Source":"first"}`)}}
	it := &createIntent{Mounts: []mountIntent{
		{Origin: createOriginImageVolumes},
		{Origin: createOriginImageVolumes, Source: "kept"},
	}}
	lowerLibpodReferences(req, it)
	if got := it.Mounts[0].Source; got != "first" {
		t.Errorf("first image volume source = %q, want %q", got, "first")
	}
	if got := it.Mounts[1].Source; got != "kept" {
		t.Errorf("second image volume source = %q, want %q", got, "kept")
	}
}

// An endpoint with no aliases passes the alias gate, and one with an alias
// does not.
// create_policy_scalars.go endpointReason `len(ep.Aliases) > 0`.
func TestEndpointReasonAliasGateNeedsAnAlias(t *testing.T) {
	p := &createPolicy{endpointConfig: EndpointConfigOptions{DenyAliases: true}}
	if got := endpointReason(&endpointIntent{Network: "n"}, p); got != "" {
		t.Errorf("endpointReason() with no aliases = %q, want empty", got)
	}
	got := endpointReason(&endpointIntent{Network: "n", Aliases: []string{"web"}}, p)
	if !strings.HasSuffix(got, "denied: endpoint aliases are not allowed") {
		t.Errorf("endpointReason() with an alias = %q, want the alias refusal", got)
	}
}

// Name text is held to the ASCII charset at the edge of each range and to the
// 253 byte limit, for secret names and host names alike. A glob '*' is
// allowed only where the caller says so.
// create_secrets.go validSecretText and create_list_allowlist.go
// validExtraHostName.
func TestNameTextCharsetAndLengthEdges(t *testing.T) {
	valid := []string{"0", "9", "a", "z", "A", "Z", ".", "-", "_", "a0Z9.-_"}
	invalid := []string{"/", ":", "`", "{", "@", "[", "\x00", "\x7f", "é", " ", "a b"}
	checks := []struct {
		name string
		fn   func(s string, glob bool) bool
	}{
		{"validSecretText", validSecretText},
		{"validExtraHostName", validExtraHostName},
	}
	for _, c := range checks {
		t.Run(c.name, func(t *testing.T) {
			for _, s := range valid {
				if !c.fn(s, false) {
					t.Errorf("%q rejected, want accepted", s)
				}
			}
			for _, s := range invalid {
				if c.fn(s, true) {
					t.Errorf("%q accepted, want rejected", s)
				}
			}
			if c.fn("a*", false) {
				t.Error("a glob accepted without glob")
			}
			if !c.fn("a*", true) {
				t.Error("a glob rejected with glob")
			}
			if c.fn("", false) {
				t.Error("empty name accepted")
			}
			if !c.fn(strings.Repeat("a", 253), false) {
				t.Error("253 byte name rejected")
			}
			if c.fn(strings.Repeat("a", 254), false) {
				t.Error("254 byte name accepted")
			}
		})
	}
}

// A secret reference could be an ID only when it is lowercase hex no longer
// than an ID: the edge of each range decides it.
// create_secrets.go couldBeSecretID.
func TestCouldBeSecretIDEdges(t *testing.T) {
	for _, name := range []string{"0", "9", "a", "f", "09af", strings.Repeat("a", podmanSecretIDLength)} {
		if !couldBeSecretID(name) {
			t.Errorf("couldBeSecretID(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"", "/", ":", "`", "g", "A", "F", "0g", strings.Repeat("a", podmanSecretIDLength+1)} {
		if couldBeSecretID(name) {
			t.Errorf("couldBeSecretID(%q) = true, want false", name)
		}
	}
}

// A spooled body reports the error from closing what the client sent past the
// spooled part, when nothing else failed.
// build.go tempFileBody.Close `restErr != nil`.
func TestTempFileBodyCloseReturnsTheRestCloseError(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "sockguard-tempclose-rest-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	sentinel := errors.New("rest close failed")
	body := &tempFileBody{file: file, path: file.Name(), io: defaultIODeps(), rest: errCloser{sentinel}}
	if err := body.Close(); !errors.Is(err, sentinel) {
		t.Fatalf("Close() error = %v, want %v", err, sentinel)
	}
}

type errCloser struct{ err error }

func (c errCloser) Close() error { return c.err }

// The readers that wrap a build context pass bytes through while the request
// lives, stop with the context's error once it is done, and the byte limit
// fails with its sentinel on the read that crosses it.
// build.go ctxReader.Read, ctxReadSeeker.Read and limitedReader.Read.
func TestBuildContextReadersPassBytesAndStop(t *testing.T) {
	read := func(r io.Reader) (string, error) {
		buf := make([]byte, 8)
		n, err := r.Read(buf)
		return string(buf[:n]), err
	}
	done, cancel := context.WithCancel(context.Background())
	cancel()

	if got, err := read(&ctxReader{ctx: context.Background(), r: strings.NewReader("abc")}); got != "abc" || err != nil {
		t.Errorf("ctxReader.Read() = %q, %v, want abc, nil", got, err)
	}
	if got, err := read(&ctxReader{ctx: done, r: strings.NewReader("abc")}); got != "" || !errors.Is(err, context.Canceled) {
		t.Errorf("ctxReader.Read() after cancel = %q, %v, want empty, context.Canceled", got, err)
	}

	if got, err := read(&ctxReadSeeker{ctx: context.Background(), rs: strings.NewReader("abc")}); got != "abc" || err != nil {
		t.Errorf("ctxReadSeeker.Read() = %q, %v, want abc, nil", got, err)
	}
	if got, err := read(&ctxReadSeeker{ctx: done, rs: strings.NewReader("abc")}); got != "" || !errors.Is(err, context.Canceled) {
		t.Errorf("ctxReadSeeker.Read() after cancel = %q, %v, want empty, context.Canceled", got, err)
	}
	if _, err := (&ctxReadSeeker{ctx: context.Background(), rs: strings.NewReader("abc")}).Seek(1, io.SeekStart); err != nil {
		t.Errorf("ctxReadSeeker.Seek() error = %v, want nil", err)
	}
	if _, err := (&ctxReadSeeker{ctx: done, rs: strings.NewReader("abc")}).Seek(1, io.SeekStart); !errors.Is(err, context.Canceled) {
		t.Errorf("ctxReadSeeker.Seek() after cancel error = %v, want context.Canceled", err)
	}

	sentinel := errors.New("custom limit")
	for name, tt := range map[string]struct {
		tooLarge error
		want     error
	}{
		"default sentinel": {nil, errBuildContextDecompressedTooLarge},
		"own sentinel":     {sentinel, sentinel},
	} {
		t.Run(name, func(t *testing.T) {
			lr := &limitedReader{r: strings.NewReader("0123456789abcdef"), remaining: 4, tooLarge: tt.tooLarge}
			if _, err := read(lr); !errors.Is(err, tt.want) {
				t.Fatalf("limitedReader.Read() past the limit error = %v, want %v", err, tt.want)
			}
		})
	}
}

// The cgroup host gate opens on its own flag, then on the live cgroup v1
// answer when one is wired and the static one when not. No other namespace
// takes that path.
// create_policy.go hostGateOpen.
func TestHostGateOpen(t *testing.T) {
	yes := func() bool { return true }
	no := func() bool { return false }
	tests := []struct {
		name string
		p    createPolicy
		ns   int
		want bool
	}{
		{name: "gate allowed", p: createPolicy{allowHost: [createNSCount]bool{createNSNet: true}}, ns: createNSNet, want: true},
		{name: "cgroup not on v1", p: createPolicy{upstreamCgroupV1: true}, ns: createNSCgroup, want: false},
		{name: "other namespace never uses the v1 answer", p: createPolicy{hostCgroupOnV1: true, upstreamCgroupV1: true}, ns: createNSNet, want: false},
		{name: "static v1", p: createPolicy{hostCgroupOnV1: true, upstreamCgroupV1: true}, ns: createNSCgroup, want: true},
		{name: "static not v1", p: createPolicy{hostCgroupOnV1: true}, ns: createNSCgroup, want: false},
		{name: "live v1 beats a static no", p: createPolicy{hostCgroupOnV1: true, upstreamCgroupV1Func: yes}, ns: createNSCgroup, want: true},
		{name: "live not v1 beats a static yes", p: createPolicy{hostCgroupOnV1: true, upstreamCgroupV1: true, upstreamCgroupV1Func: no}, ns: createNSCgroup, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.p.hostGateOpen(tt.ns); got != tt.want {
				t.Fatalf("hostGateOpen(%d) = %v, want %v", tt.ns, got, tt.want)
			}
		})
	}
}

// Characters of JSON primitives and exec session ids are held to the ASCII
// ranges at each edge.
// container_create.go isJSONPrimitiveByte and exec_sessions.go
// validExecSessionID.
func TestASCIIRangeEdges(t *testing.T) {
	for _, c := range []byte("09azAZ-+.") {
		if !isJSONPrimitiveByte(c) {
			t.Errorf("isJSONPrimitiveByte(%q) = false, want true", c)
		}
	}
	for _, c := range []byte("/:`{@[ \"_") {
		if isJSONPrimitiveByte(c) {
			t.Errorf("isJSONPrimitiveByte(%q) = true, want false", c)
		}
	}
	for _, id := range []string{"0", "9", "a", "z", "A", "Z", "_", "-", ".", "a0Z9_-."} {
		if !validExecSessionID(id) {
			t.Errorf("validExecSessionID(%q) = false, want true", id)
		}
	}
	for _, id := range []string{"", "/", ":", "`", "{", "@", "[", "a b", "é", strings.Repeat("a", maxExecSessionIDLen+1)} {
		if validExecSessionID(id) {
			t.Errorf("validExecSessionID(%q) = true, want false", id)
		}
	}
	if !validExecSessionID(strings.Repeat("a", maxExecSessionIDLen)) {
		t.Errorf("validExecSessionID at %d bytes = false, want true", maxExecSessionIDLen)
	}
}

// ---------------------------------------------------------------------------
// Equivalent mutants (unkillable) from the 2026-12-15 a-f pass, each checked
// by hand-applying it to dev/v3.5 and running ./internal/filter. The rest of
// this leg's survivors are in mutation_pass3_test.go; their line numbers have
// moved since, and the same mutants showed up again here:
// body_read.go:42, build.go:898, container_create.go:1122, :1178, :1240,
// :1315, :1325 (boundary and negation), :1667, container_create_types.go:317
// and create_list_allowlist.go:33.
//
// approval_hold.go:247 CONDITIONALS_BOUNDARY / INCREMENT_DECREMENT (redecide pass loop):
//   A pass only repeats while Consume answers ErrNotApproved for an entry that
//   is not pending. A retired entry leaves the registry's lookup table, so the
//   state exists only in a race between the two calls. An extra pass, or a
//   loop that never ends on that race, has no input a test can build.
//
// approval_hold.go:513 CONDITIONALS_BOUNDARY (len(id) > 64 in boundedID):
//   At exactly 64 bytes id[:64] is id itself.
//
// approval_hold.go:738 CONDITIONALS_BOUNDARY (secs < 1 in refuseLimited):
//   At exactly 1 the assignment sets 1 again.
//
// container_create_unknown_fields.go:303 CONDITIONALS_BOUNDARY (len(names) > limit):
//   At exactly the limit extra stays 0 and names[:limit] is names.
//
// container_create_unknown_fields.go:406 CONDITIONALS_BOUNDARY (i < len(segments)):
//   The loop only exits through the last-segment branch, which returns, and
//   the map branch needs two more segments after it. Nothing reaches
//   i == len(segments).
//
// create_exposure.go:101 CONDITIONALS_BOUNDARY (key >= found):
//   Map keys are distinct, so key == found never happens.
//
// create_intent.go:560 CONDITIONALS_NEGATION (it == nil after Get):
//   The pool has a New, so Get never returns nil. Negated, every call
//   returns a fresh intent and pooling is skipped, which only costs an
//   allocation.
//
// create_intent.go:1218 CONDITIONALS_BOUNDARY (len(req.Secrets) > 0):
// create_intent.go:1233 CONDITIONALS_BOUNDARY (len(req.DependencyContainers) > 0):
// create_intent.go:1270 CONDITIONALS_BOUNDARY (len(req.Env) > 0):
//   With an empty field the body runs on nothing. An empty RawMessage fails
//   to unmarshal and appends nothing, and window(start) over an empty range
//   is nil, which is what the skipped branch leaves.
//
// create_intent.go:1252 CONDITIONALS_BOUNDARY (v > math.MaxInt64 in clampUint64):
//   At exactly MaxInt64 both branches give MaxInt64.
//
// Not compiling: build_base_images.go:117 and create_intent.go:44, :147 and
// :217 ('+' to '-' on a string concatenation or an iota constant that no
// longer fits its type).
// ---------------------------------------------------------------------------
