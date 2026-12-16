package filter

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// create_order_oracle_test.go proves that the one dimension order
// (createDimOrder) changed no allow or deny. Both inspectors are run over the
// same bodies twice, once with the order each shape ran before the order was
// unified and once with the shared one. The two verdicts must agree on every
// body. The first deny reason may differ, and only where the order moved a
// dimension: libpod's, and compat's image sources, which now run ahead of the
// bind gate and so show only on a body that breaks both.

// legacyCompatStages is the order the compat inspector ran before the
// shared one: the head, mount and late stages.
func legacyCompatStages() [][]createDim {
	return [][]createDim{
		slices.Concat(launchImageDims, compatHostAccessDims, sysctlsDims, compatVolumesFromDims, compatHostUTSDims, compatScalarHeadDims),
		slices.Concat(compatScalarMountDims, compatDeviceDims, compatMountFieldDims, compatAnnotationDims, compatMountDims),
		slices.Concat(compatNetworkDims, compatConfinementDims, compatResourceDims),
	}
}

// legacyLibpodStages is the libpod order from before: a head and a tail, with
// the empty middle stage keeping the two-then-one split the inspector slices.
func legacyLibpodStages() [][]createDim {
	return [][]createDim{
		slices.Concat(launchImageDims, libpodImageSourceDims, libpodHostAccessDims, libpodImageVolumeModeDims,
			libpodMountDims, libpodLogDriverDims, libpodDeviceDims, libpodScalarDims, libpodDeviceRuleDims),
		nil,
		slices.Concat(libpodEndpointDims, libpodConfinementDims, libpodResourceDims,
			sysctlsDims, libpodSystemdDims, libpodUnifiedDims, libpodPodJoinDims, libpodResidualDims),
	}
}

// TestCreateDimOrderCoversEveryDimension pins that createDimOrder lists each
// dimension exactly once, and that each shape still runs the same set of
// dimensions it ran before.
func TestCreateDimOrderCoversEveryDimension(t *testing.T) {
	seen := make(map[createDim]int)
	for _, segment := range createDimOrder {
		for _, dim := range segment {
			seen[dim]++
		}
	}
	for dim := createDim(0); dim < createDimCount; dim++ {
		if seen[dim] != 1 {
			t.Errorf("dimension %d appears %d times in createDimOrder, want once", dim, seen[dim])
		}
	}
	for _, tc := range []struct {
		shape  createShape
		legacy [][]createDim
		now    [][]createDim
	}{
		{createShapeCompat, legacyCompatStages(), compatStages},
		{createShapeLibpod, legacyLibpodStages(), libpodStages},
	} {
		oldDims := slices.Concat(tc.legacy...)
		newDims := slices.Concat(tc.now...)
		slices.Sort(oldDims)
		slices.Sort(newDims)
		if !slices.Equal(oldDims, newDims) {
			t.Errorf("%s runs a different set of dimensions than before the shared order:\n old %v\n new %v", tc.shape, oldDims, newDims)
		}
	}
}

type oracleBody struct {
	name   string
	body   string
	policy parityPolicy
}

type oracleVerdict struct {
	denied bool
	reason string
}

func oracleInspect(shape parityShape, pol parityPolicy, body string) oracleVerdict {
	req := httptest.NewRequest(http.MethodPost, shape.path(), strings.NewReader(body))
	var (
		reason string
		err    error
	)
	if shape == shapeLibpod {
		reason, err = newLibpodContainerCreatePolicy(pol.libpodOptions()).inspect(nil, req, shape.path())
	} else {
		reason, err = newContainerCreatePolicy(pol.compatOptions()).inspect(nil, req, shape.path())
	}
	if err != nil {
		if rejection, ok := requestRejectionFromError(err); ok {
			return oracleVerdict{denied: true, reason: rejection.reason}
		}
		return oracleVerdict{denied: true, reason: "error: " + err.Error()}
	}
	return oracleVerdict{denied: reason != "", reason: reason}
}

// oracleFuzzSeeds reads the committed fuzz corpus of a target, one body per
// file.
func oracleFuzzSeeds(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	var bodies []string
	for _, entry := range entries {
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		_, rest, _ := strings.Cut(string(raw), "\n")
		quoted := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(rest), "[]byte("), ")")
		body, err := strconv.Unquote(quoted)
		if err != nil {
			t.Fatalf("%s: %v", entry.Name(), err)
		}
		bodies = append(bodies, body)
	}
	return bodies
}

// oracleKnobPolicy builds the policy that applies the named knobs, on top of
// the strict policy when strict is set.
func oracleKnobPolicy(t *testing.T, knobs []string, strict bool) parityPolicy {
	t.Helper()
	var pol parityPolicy
	if strict {
		pol = parityStrictPolicy()
	}
	for _, name := range knobs {
		apply, ok := parityKnobs[name]
		if !ok {
			t.Fatalf("unknown policy knob %q", name)
		}
		apply(&pol)
	}
	return pol
}

func oracleCorpus(t *testing.T, shape parityShape) []oracleBody {
	t.Helper()
	policies := map[string]parityPolicy{
		"default": {},
		"strict":  parityStrictPolicy(),
		"binds":   {AllowedBindMounts: []string{"/srv/sockguard", "/tmp"}},
	}
	names := []string{"default", "strict", "binds"}
	fragment := func(p parityPair) string {
		if shape == shapeLibpod {
			return p.libpod
		}
		return p.compat
	}
	base := parityCompatBase
	if shape == shapeLibpod {
		base = parityLibpodBase
	}
	var out []oracleBody
	add := func(name, body string) {
		for _, policy := range names {
			out = append(out, oracleBody{name: name + " @ " + policy, body: body, policy: policies[policy]})
		}
	}
	addUnder := func(name, body, label string, pol parityPolicy) {
		out = append(out, oracleBody{name: name + " @ " + label, body: body, policy: pol})
	}

	// The single-violation corpus, and the committed fuzz seeds.
	for _, pair := range parityCorpus {
		body := mergeParityJSON(t, base, fragment(pair))
		add(pair.name, body)
		// The knobs the pair names, which is where the dimensions that need one
		// (propagation, allowlists, runtimes, groups, hosts, log drivers,
		// endpoint settings, ports) get denied at all.
		for _, knob := range pair.knobs {
			addUnder(pair.name, body, knob, parityPolicyByName(t, knob))
		}
		addUnder(pair.name, body, "all-pair-knobs", oracleKnobPolicy(t, pair.knobs, false))
		addUnder(pair.name, body, "strict+all-pair-knobs", oracleKnobPolicy(t, pair.knobs, true))
	}
	if shape == shapeLibpod {
		matches, err := filepath.Glob(filepath.Join("testdata", "libpod", "*.json"))
		if err != nil || len(matches) == 0 {
			t.Fatalf("libpod fixtures: %v (%d)", err, len(matches))
		}
		for _, path := range matches {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			add(filepath.Base(path), string(raw))
		}
	} else {
		for i, body := range oracleFuzzSeeds(t, filepath.Join("testdata", "fuzz", "FuzzContainerCreate")) {
			add("fuzz-seed-"+strconv.Itoa(i), body)
		}
	}

	// A seeded stream drives every sample below, so a run is reproducible.
	state := uint64(0x9e3779b97f4a7c15)
	next := func() int {
		state = state*6364136223846793005 + 1442695040888963407
		return int(state >> 33)
	}
	knobNames := make([]string, 0, len(parityKnobs))
	for name := range parityKnobs {
		knobNames = append(knobNames, name)
	}
	slices.Sort(knobNames)
	// randomKnobs is a policy of 0 to 5 knobs, half of them on top of strict.
	randomKnobs := func(t *testing.T) (string, parityPolicy) {
		picked := make([]string, next()%6)
		for i := range picked {
			picked[i] = knobNames[next()%len(knobNames)]
		}
		strict := next()%2 == 0
		label := "knobs[" + strings.Join(picked, ",") + "]"
		if strict {
			label = "strict+" + label
		}
		return label, oracleKnobPolicy(t, picked, strict)
	}
	// The knobs of the pairs a body merges, so a fragment's own dimension is
	// switched on more often than a random knob would switch it on.
	pairKnobs := func(t *testing.T, pairs ...parityPair) (string, parityPolicy) {
		var picked []string
		for _, pair := range pairs {
			picked = append(picked, pair.knobs...)
		}
		return "merged-knobs", oracleKnobPolicy(t, picked, next()%2 == 0)
	}

	scale := 1
	if testing.Short() {
		scale = 10
	}

	// Every pair of corpus rows merged into one body, so each body breaks two
	// rules, under the usual policies, the pairs' own knobs and a random one.
	for i := range parityCorpus {
		first := mergeParityJSON(t, base, fragment(parityCorpus[i]))
		for j := i + 1; j < len(parityCorpus); j++ {
			if (i+j)%scale != 0 {
				continue
			}
			name := parityCorpus[i].name + "+" + parityCorpus[j].name
			body := mergeParityJSON(t, first, fragment(parityCorpus[j]))
			add(name, body)
			label, pol := pairKnobs(t, parityCorpus[i], parityCorpus[j])
			addUnder(name, body, label, pol)
			label, pol = randomKnobs(t)
			addUnder(name, body, label, pol)
		}
	}

	// A deterministic sample of one to five fragments merged, each under a
	// random knob policy, a merged-knob policy and a second random policy.
	for range 12000 / scale {
		count := 1 + next()%5
		picked := make([]parityPair, count)
		body := base
		names := make([]string, count)
		for i := range picked {
			picked[i] = parityCorpus[next()%len(parityCorpus)]
			names[i] = picked[i].name
			body = mergeParityJSON(t, body, fragment(picked[i]))
		}
		name := strings.Join(names, "+")
		label, pol := randomKnobs(t)
		addUnder(name, body, label, pol)
		label, pol = pairKnobs(t, picked...)
		addUnder(name, body, label, pol)
		label, pol = randomKnobs(t)
		addUnder(name, body, label, pol)
	}
	return out
}

// TestCompatImageSourceRunsAheadOfBindGate pins the one deliberate compat
// reorder. A compat create that breaks both the image sources and the bind gate
// is denied under either order, and only the first reason differs.
func TestCompatImageSourceRunsAheadOfBindGate(t *testing.T) {
	savedCompat, savedLibpod := compatStages, libpodStages
	defer func() { compatStages, libpodStages = savedCompat, savedLibpod }()

	pol := parityPolicyByName(t, "image-allowlist")
	body := `{"Image":"registry.example/app:1","HostConfig":{"Mounts":[` +
		`{"Type":"image","Source":"registry.example/app:1","Target":"/img"},` +
		`{"Type":"bind","Source":"/etc","Target":"/host-etc"}]}}`

	const (
		imageReason = "container create denied: image mounts are not supported with allowed_images"
		bindReason  = `container create denied: bind mount source "/etc" is noncanonical or not allowlisted`
	)
	compatStages, libpodStages = legacyCompatStages(), legacyLibpodStages()
	before := oracleInspect(shapeCompat, pol, body)
	compatStages, libpodStages = savedCompat, savedLibpod
	now := oracleInspect(shapeCompat, pol, body)

	if !before.denied || !now.denied {
		t.Fatalf("a body that breaks two rules must be denied under both orders: before %+v, now %+v", before, now)
	}
	if before.reason != bindReason {
		t.Errorf("legacy order first reason = %q, want %q", before.reason, bindReason)
	}
	if now.reason != imageReason {
		t.Errorf("shared order first reason = %q, want %q", now.reason, imageReason)
	}
}

// TestCreateOrderChangesNoVerdict runs the inspectors over the parity corpus,
// the fuzz seeds and generated multi-violation bodies under the old order and
// the shared one. Run with -v for the counts.
func TestCreateOrderChangesNoVerdict(t *testing.T) {
	// The inspectors read compatStages and libpodStages as package state, so
	// this test swaps them and must not run in parallel with another.
	savedCompat, savedLibpod := compatStages, libpodStages
	defer func() { compatStages, libpodStages = savedCompat, savedLibpod }()

	for _, shape := range []parityShape{shapeCompat, shapeLibpod} {
		bodies := oracleCorpus(t, shape)

		compatStages, libpodStages = savedCompat, savedLibpod
		now := make([]oracleVerdict, len(bodies))
		for i, b := range bodies {
			now[i] = oracleInspect(shape, b.policy, b.body)
		}
		compatStages, libpodStages = legacyCompatStages(), legacyLibpodStages()
		before := make([]oracleVerdict, len(bodies))
		for i, b := range bodies {
			before[i] = oracleInspect(shape, b.policy, b.body)
		}
		compatStages, libpodStages = savedCompat, savedLibpod

		var denied, verdictDiffs, reasonDiffs int
		for i, b := range bodies {
			if before[i].denied {
				denied++
			}
			if before[i].denied != now[i].denied {
				verdictDiffs++
				t.Errorf("%s %s: verdict changed, was %+v now %+v", shape, b.name, before[i], now[i])
			}
			if before[i].reason != now[i].reason {
				reasonDiffs++
				if shape == shapeCompat && reasonDiffs <= 5 {
					t.Logf("compat reason changed for %s: was %q now %q", b.name, before[i].reason, now[i].reason)
				}
			}
		}
		t.Logf("%s: %d bodies, %d denied, %d allow/deny differences, %d first-reason differences", shape, len(bodies), denied, verdictDiffs, reasonDiffs)
		if shape == shapeLibpod && reasonDiffs == 0 {
			t.Error("libpod first reasons did not change anywhere, so the oracle is not exercising the order")
		}
	}
}
