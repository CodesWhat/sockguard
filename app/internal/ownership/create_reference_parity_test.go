package ownership

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

// create_reference_parity_test.go pins what the owner-isolation collectors
// read from a container create body to what the create intent carries (design
// slice 4, DR1211-ARCH-CREATE). The two answer the same question, which
// resources does this body name, and they are written separately: the
// collectors walk a map[string]any and the intent is lowered from the typed
// request the filter inspectors decode.
//
// The bodies come from the filter package's parity corpus and from bodies
// written for references. Both live in filter test files, and createIntent is
// unexported, so neither can be imported here. filter's TestCreateReferenceGolden
// lowers every body and writes the references the intent carries to
// filter/testdata/create_references.golden, and this test reads that file. It
// depends on the file alone, and nothing is exported for it.
//
// Two checks run over it:
//
//   - Each body's collector references are compared to its intent references.
//   - The two bodies of each equivalent pair are compared to each other, on
//     what the collectors read from each.
//
// Every difference has a row in createReferenceDrift with a reason. The test
// fails on a difference with no row, on a row that no longer differs, on a row
// whose reference list is not the observed one, and on a row with no reason.
//
// The direction matters. A difference where the intent names a reference the
// collectors miss is a place owner isolation could be bypassed, if nothing else
// stops that field. Each such row states its Bypass verdict, which starts with
// "POSSIBLE BYPASS" or "none", and names what stops it, if anything. The test
// logs every possible bypass on each run so it is not missed.

const createReferencesGolden = "../filter/testdata/create_references.golden"

// createReferenceBase is the owner label key and value the collectors are run
// with. They don't affect which references are read.
const (
	referenceLabelKey = "com.sockguard.owner"
	referenceOwner    = "alice"
)

type createReferenceGoldenCase struct {
	Case   string   `json:"case"`
	Pair   string   `json:"pair"`
	Shape  string   `json:"shape"`
	Body   string   `json:"body"`
	Intent []string `json:"intent"`
}

func readCreateReferenceGolden(t *testing.T) []createReferenceGoldenCase {
	t.Helper()
	file, err := os.Open(filepath.Clean(createReferencesGolden))
	if err != nil {
		t.Fatalf("read the filter golden file (regenerate with go test -run TestCreateReferenceGolden ./internal/filter/ -update): %v", err)
	}
	defer func() { _ = file.Close() }()
	var cases []createReferenceGoldenCase
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		var c createReferenceGoldenCase
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			t.Fatalf("golden line is not a reference case: %v\n%s", err, line)
		}
		cases = append(cases, c)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("the filter golden file holds no cases")
	}
	return cases
}

// collectCreateReferences runs the collectors the ownership middleware runs
// over a create body and returns every reference they read, as
// "<kind>|<identifier>", sorted. The one refusal that both sides have a name
// for is included as "refuse|secret_env"; the rest of the refusals are owner
// policy rather than references and are not compared.
//
// The compat create is read as a Podman upstream, the posture the filter
// parity harness holds both shapes to. That adds the named volumes of the
// top-level Volumes keys and the shared Swarm network names.
func collectCreateReferences(t *testing.T, shape, body string) []string {
	t.Helper()
	var refs []string
	add := func(kind dockerresource.Kind, identifier string) {
		ref := string(kind) + "|" + identifier
		if !slices.Contains(refs, ref) {
			refs = append(refs, ref)
		}
	}
	switch shape {
	case "compat":
		r := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		got, err := mutateContainerCreateOwnershipBodyWith(r, referenceLabelKey, referenceOwner, upstreamflavor.Podman, false)
		if err != nil {
			t.Fatalf("compat collectors rejected the body: %v\n%s", err, body)
		}
		for _, ref := range got.namespaceContainers {
			add(dockerresource.KindContainer, ref)
		}
		for _, ref := range got.embeddedResources {
			add(ref.kind, ref.identifier)
		}
		for _, ref := range got.existingSharedResources {
			add(ref.kind, ref.identifier)
		}
	case "libpod":
		r := httptest.NewRequest(http.MethodPost, "/libpod/containers/create", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		got, err := mutateLibpodContainerCreateOwnershipBodyWith(r, referenceLabelKey, referenceOwner, false)
		if err != nil {
			t.Fatalf("libpod collectors rejected the body: %v\n%s", err, body)
		}
		for _, ref := range got.namespaceContainers {
			add(dockerresource.KindContainer, ref)
		}
		if got.libpodCreate != nil {
			for _, ref := range got.libpodCreate.resources {
				add(ref.kind, ref.identifier)
			}
		}
		for _, ref := range got.embeddedResources {
			add(ref.kind, ref.identifier)
		}
		if got.denyReason == libpodContainerCreateDenySecretEnv {
			refs = append(refs, "refuse|secret_env")
		}
	default:
		t.Fatalf("unknown shape %q", shape)
	}
	sort.Strings(refs)
	return refs
}

const (
	bypassPossible = "POSSIBLE BYPASS"
	bypassNone     = "none"
)

type referenceDriftKind string

const (
	// driftCollectorMisses is a reference the intent carries and the
	// collectors don't read. Whether it is a bypass depends on what else
	// refuses the field.
	driftCollectorMisses referenceDriftKind = "collector-misses"
	// driftIntentMisses is a reference the collectors read and the intent
	// doesn't carry. It costs nothing at runtime today and says where the
	// typed request has no field for a reference, which the evaluator slices
	// have to know.
	driftIntentMisses referenceDriftKind = "intent-misses"
	// driftCrossShape is a reference the collectors read from one body of an
	// equivalent pair and not from the other.
	driftCrossShape referenceDriftKind = "cross-shape"
)

type referenceDriftKey struct {
	Case string
	Kind referenceDriftKind
}

func (k referenceDriftKey) String() string { return k.Case + " (" + string(k.Kind) + ")" }

// referenceDrift is one recorded difference. Refs is exactly the references
// that differ, as "<kind>|<identifier>"; in a cross-shape row each carries
// "compat:" or "libpod:" for the shape that has it. Bypass is "" for a
// difference that is harmless, and otherwise says what makes it a possible
// owner-isolation bypass and what, if anything, stops it. It is set on
// collector-misses rows only, and starts with "POSSIBLE BYPASS" or "none".
type referenceDrift struct {
	Refs   []string
	Reason string
	Bypass string
}

// symmetric difference helpers

func refsOnly(a, b []string) []string {
	var only []string
	for _, ref := range a {
		if !slices.Contains(b, ref) {
			only = append(only, ref)
		}
	}
	return only
}

// observedReferenceDrift returns every difference the golden cases show.
func observedReferenceDrift(t *testing.T, cases []createReferenceGoldenCase) map[referenceDriftKey][]string {
	t.Helper()
	observed := map[referenceDriftKey][]string{}
	byPair := map[string]map[string][]string{}
	for _, c := range cases {
		collected := collectCreateReferences(t, c.Shape, c.Body)
		if only := refsOnly(c.Intent, collected); len(only) > 0 {
			observed[referenceDriftKey{c.Case, driftCollectorMisses}] = only
		}
		if only := refsOnly(collected, c.Intent); len(only) > 0 {
			observed[referenceDriftKey{c.Case, driftIntentMisses}] = only
		}
		if c.Pair != "" {
			if byPair[c.Pair] == nil {
				byPair[c.Pair] = map[string][]string{}
			}
			byPair[c.Pair][c.Shape] = collected
		}
	}
	for pair, shapes := range byPair {
		compat, libpod := shapes["compat"], shapes["libpod"]
		var diff []string
		for _, ref := range refsOnly(compat, libpod) {
			diff = append(diff, "compat:"+ref)
		}
		for _, ref := range refsOnly(libpod, compat) {
			diff = append(diff, "libpod:"+ref)
		}
		if len(diff) > 0 {
			observed[referenceDriftKey{pair, driftCrossShape}] = diff
		}
	}
	return observed
}

func TestCreateReferenceParity(t *testing.T) {
	cases := readCreateReferenceGolden(t)
	observed := observedReferenceDrift(t, cases)

	for key, refs := range observed {
		known, listed := createReferenceDrift[key]
		switch {
		case !listed:
			t.Errorf("%s has no row in createReferenceDrift: %q", key, refs)
		case !slices.Equal(known.Refs, refs):
			t.Errorf("%s differs on %q but its row lists %q", key, refs, known.Refs)
		}
	}
	for key, known := range createReferenceDrift {
		if strings.TrimSpace(known.Reason) == "" {
			t.Errorf("createReferenceDrift row %s has no reason", key)
		}
		if _, differs := observed[key]; !differs {
			t.Errorf("createReferenceDrift row %s no longer differs; delete it", key)
		}
		if key.Kind == driftCollectorMisses && !strings.HasPrefix(known.Bypass, bypassPossible) && !strings.HasPrefix(known.Bypass, bypassNone) {
			t.Errorf("createReferenceDrift row %s is a reference the collectors miss and its Bypass verdict starts with neither %q nor %q", key, bypassPossible, bypassNone)
		}
		if strings.HasPrefix(known.Bypass, bypassPossible) {
			t.Logf("%s %s: %q\n    %s", bypassPossible, key, known.Refs, known.Bypass)
		}
		if key.Kind != driftCollectorMisses && known.Bypass != "" {
			t.Errorf("createReferenceDrift row %s sets Bypass but the collectors read every reference the intent carries", key)
		}
	}
}

// TestCreateReferenceParityCoversEveryReferenceField makes sure the golden
// file still exercises each field the issue is about, so the comparison can't
// pass by running over bodies that name nothing.
func TestCreateReferenceParityCoversEveryReferenceField(t *testing.T) {
	cases := readCreateReferenceGolden(t)
	have := map[string]bool{}
	for _, c := range cases {
		for _, ref := range collectCreateReferences(t, c.Shape, c.Body) {
			kind, _, _ := strings.Cut(ref, "|")
			have[c.Shape+" "+kind] = true
		}
		for _, ref := range c.Intent {
			kind, _, _ := strings.Cut(ref, "|")
			have["intent "+kind] = true
		}
	}
	for _, want := range []string{
		"compat containers", "compat images", "compat networks", "compat volumes",
		"libpod containers", "libpod images", "libpod networks", "libpod volumes", "libpod libpod-pods", "libpod refuse",
		"intent containers", "intent images", "intent networks", "intent volumes", "intent libpod-pods", "intent refuse",
	} {
		if !have[want] {
			t.Errorf("no golden case yields %s, so nothing checks it", want)
		}
	}
	for _, c := range cases {
		if c.Pair != "" {
			return
		}
	}
	t.Error("the golden file has no equivalent pairs")
}

// TestCreateReferenceParityMatrixDump prints every case with both sides, for
// reading by eye. It runs with CREATE_REFERENCE_DUMP=1 and -v.
func TestCreateReferenceParityMatrixDump(t *testing.T) {
	if os.Getenv("CREATE_REFERENCE_DUMP") == "" {
		t.Skip("set CREATE_REFERENCE_DUMP=1 to print the reference matrix")
	}
	for _, c := range readCreateReferenceGolden(t) {
		t.Logf("%s\n    intent:    %q\n    collector: %q", c.Case, c.Intent, collectCreateReferences(t, c.Shape, c.Body))
	}
}

// Each reason below is shared by every row that cites it.
const (
	driftVolumesFromCompat = `The compat collectors don't read HostConfig.VolumesFrom. The libpod ones read volumes_from, one container per entry up to the first colon. VolumesFrom copies another container's mounts and named volumes into the new one, so it is a reference to another owner's container.`
	driftImageMountLibpod  = `The libpod collectors read image and image_volumes, and say in libpod_create_references.go that mounts[] names only host paths. A mounts[] entry of type image names an image by Source, which the filter's own image-trust gate (denyImageSourceTrustReason) treats as an image source. The compat collectors do read the image Source of a Type=image mount, so the shapes disagree. Not checked against Podman's specgen whether mounts[] honors type image, the filter's reading is the only evidence here.`
	driftRelativeBind      = `A compat bind whose source is relative ("./data") is read by the collectors as a named volume, since they only skip sources starting with "/". The intent reads it as a bind, the way Podman does. The collectors look up a volume named "./data", which resolves to nothing and is refused as an unresolved reference, so the over-read only denies.`
	driftBuiltinNetwork    = `The collectors leave the names Docker and Podman read as built-in network modes alone, because they carry no owner label and a lookup would refuse every default create. The intent lists any name that isn't a mode keyword, so it lists "bridge" and libpod's "default" key. Podman renames the "default" key to its default network before it resolves anything.`
	driftTypedRequest      = `The typed request has no field for this reference, so the lowerer can't carry it. The collectors read it from the decoded body map. This is a gap in what the shared evaluator will see, for the slice that moves this dimension, and no gap in owner isolation.`
)

// createReferenceDrift records every difference between what the collectors
// read and what the intent carries, and between the two bodies of an
// equivalent pair. Like knownDrift in the filter package it can only shrink.
var createReferenceDrift = map[referenceDriftKey]referenceDrift{
	{"volumes-from/compat", driftCollectorMisses}: {
		Refs:   []string{"containers|other"},
		Reason: driftVolumesFromCompat,
		Bypass: bypassPossible + `: a compat create with HostConfig.VolumesFrom reaches the daemon with no owner check on the container it copies from. Stopped by the filter, which denies VolumesFrom on every compat create with no option to allow it (container_create.go, "VolumesFrom is not allowed"). Owner isolation alone doesn't hold it. Fix: collect VolumesFrom next to HostConfig.Links in collectContainerCreateEmbeddedReferencesForFlavor, so isolation stands without the filter.`,
	},
	{"ref-volumes-from-options/compat", driftCollectorMisses}: {
		Refs:   []string{"containers|other", "containers|second"},
		Reason: driftVolumesFromCompat,
		Bypass: bypassPossible + `: same as volumes-from/compat. The ":ro" mode suffix on an entry makes no difference to what is missed.`,
	},
	{"volumes-from", driftCrossShape}: {
		Refs:   []string{"libpod:containers|other"},
		Reason: driftVolumesFromCompat,
	},
	{"ref-volumes-from-options", driftCrossShape}: {
		Refs:   []string{"libpod:containers|other", "libpod:containers|second"},
		Reason: driftVolumesFromCompat,
	},
	{"ref-image-mount/libpod", driftCollectorMisses}: {
		Refs:   []string{"images|img1"},
		Reason: driftImageMountLibpod,
		Bypass: bypassPossible + `: a libpod create mounting another owner's image through mounts[] type image isn't owner-checked. Stopped only while allowed_images is set (the filter refuses image mounts then) or image trust is in enforce mode. Otherwise unstopped, if Podman honors the mount, which is unverified.`,
	},
	{"ref-image-mount", driftCrossShape}: {
		Refs:   []string{"compat:images|img1"},
		Reason: driftImageMountLibpod,
	},
	{"bind-relative/compat", driftIntentMisses}: {
		Refs:   []string{"volumes|./data"},
		Reason: driftRelativeBind,
	},
	{"bind-relative", driftCrossShape}: {
		Refs:   []string{"compat:volumes|./data"},
		Reason: driftRelativeBind,
	},
	{"ref-compat-network-bridge/compat", driftCollectorMisses}: {
		Refs:   []string{"networks|bridge"},
		Reason: driftBuiltinNetwork,
		Bypass: bypassNone + `: "bridge" is the default network, which carries no owner label.`,
	},
	{"ref-libpod-network-default-key/libpod", driftCollectorMisses}: {
		Refs:   []string{"networks|default"},
		Reason: driftBuiltinNetwork,
		Bypass: bypassNone + `: Podman renames the "default" key to its default network, which a create naming none joins anyway.`,
	},
	{"ref-compat-links/compat", driftIntentMisses}: {
		Refs:   []string{"containers|db"},
		Reason: driftTypedRequest + ` HostConfig.Links is decoded but has no createIntent field, and compat's Links is one of the shape-only fields in the design.`,
	},
	{"ref-compat-endpoint-network-id/compat", driftIntentMisses}: {
		Refs:   []string{"networks|abc123"},
		Reason: driftTypedRequest + ` EndpointsConfig.NetworkID isn't a field of networkEndpointConfig.`,
	},
	{"ref-libpod-secrets/libpod", driftIntentMisses}: {
		Refs:   []string{"secrets|mysecret"},
		Reason: driftTypedRequest + ` The libpod request decodes secret_env but not secrets, which mounts a secret by Source.`,
	},
	{"ref-libpod-dependency-containers/libpod", driftIntentMisses}: {
		Refs:   []string{"containers|dep"},
		Reason: driftTypedRequest + ` dependencyContainers isn't a field of libpodContainerCreateRequest.`,
	},
	{"ref-libpod-cni-networks/libpod", driftIntentMisses}: {
		Refs:   []string{"networks|cnet"},
		Reason: driftTypedRequest + ` cni_networks isn't a field of libpodContainerCreateRequest.`,
	},
	{"ref-libpod-image-volumes/libpod", driftIntentMisses}: {
		Refs:   []string{"images|0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
		Reason: driftTypedRequest + ` image_volumes is decoded as raw JSON entries, so the intent counts each as an image mount but has no Source for it.`,
	},
}
