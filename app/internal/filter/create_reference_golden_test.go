package filter

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// create_reference_golden_test.go is the filter half of the ownership parity
// test (design slice 4). The owner-isolation collectors in internal/ownership
// read a create body for the resources it names: namespace-join containers,
// volumes_from, named volumes, networks, images, a pod and secrets. This file
// lowers every body of the parity corpus, and a set of bodies written for
// references, into a createIntent and records the references the intent
// carries in testdata/create_references.golden. TestCreateReferenceParity in
// internal/ownership reads that file, runs its own collectors over the same
// bodies and compares.
//
// A golden file is the bridge because createIntent is unexported and has to
// stay so, and the corpus lives in this package's test files, which ownership
// can't import. Nothing here is exported and the ownership test depends on the
// file alone. Regenerate it with -update, as for create_reasons.golden.
//
// A reference is "<kind>|<identifier>" with ownership's resource kind names
// (containers, images, networks, volumes, libpod-pods, secrets). The one
// refusal the collectors share is "refuse|secret_env": a body that sets an
// environment variable from a secret.

const createReferencesGoldenPath = "testdata/create_references.golden"

// createReferenceCase is one line of the golden file. Pair is set on the two
// bodies of an equivalent pair, so the ownership test can compare them.
type createReferenceCase struct {
	Case   string   `json:"case"`
	Pair   string   `json:"pair,omitempty"`
	Shape  string   `json:"shape"`
	Body   string   `json:"body"`
	Intent []string `json:"intent"`
}

// intentReferences lists what a lowered intent names, sorted and deduplicated.
// The one thing the collectors read that it lacks is libpod's cni_networks.
// The typed request has no field for it, since naming it would make it a known
// root field and change what unknown_fields reports, so it stays a recorded
// difference on the ownership side.
func intentReferences(it *createIntent) []string {
	var refs []string
	add := func(kind, identifier string) {
		if identifier == "" {
			return
		}
		ref := kind + "|" + identifier
		if !slices.Contains(refs, ref) {
			refs = append(refs, ref)
		}
	}
	for _, ns := range it.NS {
		if ns.Mode == nsContainer {
			add("containers", ns.Ref)
		}
	}
	for _, entry := range it.Scalars.VolumesFrom {
		container, _, _ := strings.Cut(entry, ":")
		add("containers", container)
	}
	for _, link := range it.Scalars.Links {
		source, _, _ := strings.Cut(link, ":")
		add("containers", strings.TrimPrefix(strings.TrimSpace(source), "/"))
	}
	for _, name := range it.Scalars.DependsOn {
		add("containers", name)
	}
	for _, name := range it.Scalars.Secrets {
		add("secrets", name)
	}
	for _, endpoint := range it.Endpoints {
		add("networks", endpoint.NetworkID)
	}
	add("images", strings.TrimSpace(it.Image))
	add("libpod-pods", strings.TrimSpace(it.PodJoin))
	for _, mount := range it.Mounts {
		switch mount.Kind {
		case mountVolume:
			add("volumes", mount.Source)
		case mountImage:
			add("images", strings.TrimSpace(mount.Source))
		}
	}
	for _, network := range it.Nets {
		add("networks", network)
	}
	if secrets := bytes.TrimSpace(it.Launch.HostEnvSources.Secrets); len(secrets) > 0 {
		var variables map[string]json.RawMessage
		if json.Unmarshal(secrets, &variables) != nil || len(variables) > 0 {
			add("refuse", "secret_env")
		}
	}
	sort.Strings(refs)
	return refs
}

// createReferencePairs are equivalent body pairs written for references. They
// run on top of the parity corpus and use the same bases.
var createReferencePairs = []parityPair{
	{name: "ref-volume-named-bind", compat: `{"HostConfig":{"Binds":["vol1:/data"]}}`, libpod: `{"volumes":[{"Name":"vol1","Dest":"/data"}]}`},
	{name: "ref-volume-named-mount", compat: `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"vol2","Target":"/v"}]}}`, libpod: `{"volumes":[{"Name":"vol2","Dest":"/v"}]}`},
	{name: "ref-volumes-from-options", compat: `{"HostConfig":{"VolumesFrom":["other:ro","second"]}}`, libpod: `{"volumes_from":["other:ro","second"]}`},
	{name: "ref-networks-several", compat: `{"HostConfig":{"NetworkMode":"net-a"},"NetworkingConfig":{"EndpointsConfig":{"net-a":{},"net-b":{}}}}`, libpod: `{"netns":{"nsmode":"bridge"},"Networks":{"net-a":{},"net-b":{}}}`},
	{name: "ref-ns-joins-all", compat: `{"HostConfig":{"NetworkMode":"container:n1","PidMode":"container:n2","IpcMode":"container:n3","UsernsMode":"container:n4","UTSMode":"container:n5","CgroupnsMode":"container:n6"}}`, libpod: `{"netns":{"nsmode":"container","value":"n1"},"pidns":{"nsmode":"container","value":"n2"},"ipcns":{"nsmode":"container","value":"n3"},"userns":{"nsmode":"container","value":"n4"},"utsns":{"nsmode":"container","value":"n5"},"cgroupns":{"nsmode":"container","value":"n6"}}`},
	{name: "ref-ns-join-same-target", compat: `{"HostConfig":{"NetworkMode":"container:shared","PidMode":"container:shared"}}`, libpod: `{"netns":{"nsmode":"container","value":"shared"},"pidns":{"nsmode":"container","value":"shared"}}`},
	{name: "ref-image-mount", compat: `{"HostConfig":{"Mounts":[{"Type":"image","Source":"img1","Target":"/i"}]}}`, libpod: `{"mounts":[{"type":"image","source":"img1","destination":"/i"}]}`},
}

// createReferenceBodies are bodies with no twin on the other shape.
var createReferenceBodies = []struct {
	name     string
	shape    parityShape
	fragment string
}{
	{"ref-compat-network-bridge", shapeCompat, `{"HostConfig":{"NetworkMode":"bridge"}}`},
	{"ref-compat-network-ingress", shapeCompat, `{"HostConfig":{"NetworkMode":"ingress"}}`},
	{"ref-compat-links", shapeCompat, `{"HostConfig":{"Links":["db:alias"]}}`},
	{"ref-compat-podman-volumes-key", shapeCompat, `{"Volumes":{"named:/data":{}}}`},
	{"ref-compat-endpoint-network-id", shapeCompat, `{"NetworkingConfig":{"EndpointsConfig":{"x":{"NetworkID":"abc123"}}}}`},
	{"ref-libpod-pod-join", shapeLibpod, `{"pod":"mypod"}`},
	{"ref-libpod-secrets", shapeLibpod, `{"secrets":[{"Source":"mysecret"}]}`},
	{"ref-libpod-secret-env", shapeLibpod, `{"secret_env":{"A":"mysecret"}}`},
	{"ref-libpod-dependency-containers", shapeLibpod, `{"dependencyContainers":["dep"]}`},
	{"ref-libpod-image-volumes", shapeLibpod, `{"image_volumes":[{"Source":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","Destination":"/i"}]}`},
	{"ref-libpod-cni-networks", shapeLibpod, `{"cni_networks":["cnet"]}`},
	{"ref-libpod-network-default-key", shapeLibpod, `{"Networks":{"default":{}}}`},
	{"ref-libpod-volume-anonymous", shapeLibpod, `{"volumes":[{"Name":"","Dest":"/anon"}]}`},
}

func createReferenceCases(t *testing.T) []createReferenceCase {
	t.Helper()
	var cases []createReferenceCase
	addPair := func(pair parityPair) {
		compatBody, libpodBody := corpusBodies(t, pair)
		compat := compatInput(t, pair.name, compatBody).fresh()
		libpod := libpodInput(t, pair.name, libpodBody).fresh()
		cases = append(cases,
			createReferenceCase{Case: pair.name + "/compat", Pair: pair.name, Shape: string(shapeCompat), Body: compatBody, Intent: intentReferences(compat)},
			createReferenceCase{Case: pair.name + "/libpod", Pair: pair.name, Shape: string(shapeLibpod), Body: libpodBody, Intent: intentReferences(libpod)},
		)
	}
	for _, pair := range parityCorpus {
		addPair(pair)
	}
	for _, pair := range createReferencePairs {
		addPair(pair)
	}
	for _, single := range createReferenceBodies {
		base := parityCompatBase
		in := compatInput
		if single.shape == shapeLibpod {
			base, in = parityLibpodBase, libpodInput
		}
		body := mergeParityJSON(t, base, single.fragment)
		cases = append(cases, createReferenceCase{
			Case:   single.name + "/" + string(single.shape),
			Shape:  string(single.shape),
			Body:   body,
			Intent: intentReferences(in(t, single.name, body).fresh()),
		})
	}
	sort.Slice(cases, func(i, j int) bool { return cases[i].Case < cases[j].Case })
	return cases
}

func TestCreateReferenceGolden(t *testing.T) {
	cases := createReferenceCases(t)
	var out bytes.Buffer
	out.WriteString("# Create bodies and the references their createIntent carries. One JSON object per line.\n")
	out.WriteString("# Read by TestCreateReferenceParity in internal/ownership. Regenerate: go test -run TestCreateReferenceGolden ./internal/filter/ -update\n")
	seen := map[string]bool{}
	for _, c := range cases {
		if seen[c.Case] {
			t.Fatalf("two reference cases are named %q", c.Case)
		}
		seen[c.Case] = true
		if c.Intent == nil {
			c.Intent = []string{}
		}
		line, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		out.Write(line)
		out.WriteByte('\n')
	}
	got := out.String()

	if *updateCreateGolden {
		if err := os.WriteFile(createReferencesGoldenPath, []byte(got), 0o644); err != nil {
			t.Fatalf("write golden: %v", err)
		}
		return
	}
	want, err := os.ReadFile(filepath.Clean(createReferencesGoldenPath))
	if err != nil {
		t.Fatalf("read golden (run with -update to create it): %v", err)
	}
	if string(want) == got {
		return
	}
	var diff bytes.Buffer
	shown := 0
	for _, line := range symmetricLineDiff(strings.Split(string(want), "\n"), strings.Split(got, "\n")) {
		if shown == 20 {
			diff.WriteString("  ... more differences elided\n")
			break
		}
		diff.WriteString("  " + line + "\n")
		shown++
	}
	t.Fatalf("create references differ from %s (- golden, + now); rerun with -update if intended:\n%s", createReferencesGoldenPath, diff.String())
}

// TestCreateReferenceIntentValues pins a few of the references the intent
// carries, so the golden file can't be regenerated into a wrong answer.
func TestCreateReferenceIntentValues(t *testing.T) {
	want := map[string][]string{
		"ref-ns-joins-all/compat":         {"containers|n1", "containers|n2", "containers|n3", "containers|n4", "containers|n5", "containers|n6", "images|alpine:latest"},
		"ref-ns-joins-all/libpod":         {"containers|n1", "containers|n2", "containers|n3", "containers|n4", "containers|n5", "containers|n6", "images|alpine:latest"},
		"ref-ns-join-same-target/compat":  {"containers|shared", "images|alpine:latest"},
		"ref-volumes-from-options/compat": {"containers|other", "containers|second", "images|alpine:latest"},
		"ref-volumes-from-options/libpod": {"containers|other", "containers|second", "images|alpine:latest"},
		"ref-volume-named-bind/compat":    {"images|alpine:latest", "volumes|vol1"},
		"ref-volume-named-bind/libpod":    {"images|alpine:latest", "volumes|vol1"},
		"ref-networks-several/compat":     {"images|alpine:latest", "networks|net-a", "networks|net-b"},
		"ref-networks-several/libpod":     {"images|alpine:latest", "networks|net-a", "networks|net-b"},
		"ref-image-mount/compat":          {"images|alpine:latest", "images|img1"},
		"ref-image-mount/libpod":          {"images|alpine:latest", "images|img1"},
		"ref-libpod-pod-join/libpod":      {"images|alpine:latest", "libpod-pods|mypod"},
		"ref-libpod-secret-env/libpod":    {"images|alpine:latest", "refuse|secret_env"},
		"ref-libpod-secrets/libpod":       {"images|alpine:latest", "secrets|mysecret"},
		"bind-host-etc/compat":            {"images|alpine:latest"},
	}
	got := map[string][]string{}
	for _, c := range createReferenceCases(t) {
		got[c.Case] = c.Intent
	}
	for name, refs := range want {
		if !slices.Equal(got[name], refs) {
			t.Errorf("%s: intent references = %q, want %q", name, got[name], refs)
		}
	}
}
