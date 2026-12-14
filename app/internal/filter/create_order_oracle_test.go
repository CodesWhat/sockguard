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

	// The single-violation corpus, and the committed fuzz seeds.
	for _, pair := range parityCorpus {
		add(pair.name, mergeParityJSON(t, base, fragment(pair)))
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

	// Every pair of corpus rows merged into one body, so each body breaks two
	// rules, and a deterministic sample of triples.
	for i := range parityCorpus {
		first := mergeParityJSON(t, base, fragment(parityCorpus[i]))
		for j := i + 1; j < len(parityCorpus); j++ {
			add(parityCorpus[i].name+"+"+parityCorpus[j].name, mergeParityJSON(t, first, fragment(parityCorpus[j])))
		}
	}
	state := uint64(0x9e3779b97f4a7c15)
	next := func() int {
		state = state*6364136223846793005 + 1442695040888963407
		return int(state >> 33)
	}
	for range 2500 {
		a, b, c := next()%len(parityCorpus), next()%len(parityCorpus), next()%len(parityCorpus)
		body := mergeParityJSON(t, base, fragment(parityCorpus[a]))
		body = mergeParityJSON(t, body, fragment(parityCorpus[b]))
		body = mergeParityJSON(t, body, fragment(parityCorpus[c]))
		add(parityCorpus[a].name+"+"+parityCorpus[b].name+"+"+parityCorpus[c].name, body)
	}
	return out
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
