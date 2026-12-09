package filter

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/testhelp/podmanspec"
	"go.yaml.in/yaml/v3"
)

// This file is the drift guard for POST /containers/create. The create structs
// name only the fields a gate reads, so every other swagger field reaches the
// daemon unread. container_create_fields.go classifies those; the tests here
// fail when a field is in none of the lists.
//
// TestCreateFieldsAreClassified runs offline on every push.
// TestCreateFieldsSnapshotMatchesUpstreamMoby refreshes the snapshot's other
// end from moby's swagger and is skipped unless createFieldsRefEnvVar names a
// ref; the monthly quality-api-version-watch.yml workflow sets it.

const (
	createFieldsSnapshotPath = "../../testdata/docker-api/create-fields.json"
	createFieldsRefEnvVar    = "SOCKGUARD_TEST_MOBY_UPSTREAM_REF"
	createFieldsRootScope    = "root"
	createFieldsHostScope    = "HostConfig"
)

type createFieldsSnapshot struct {
	MobyCommit       string   `json:"moby_commit"`
	APIVersion       string   `json:"api_version"`
	RootFields       []string `json:"root_fields"`
	HostConfigFields []string `json:"host_config_fields"`
}

func readCreateFieldsSnapshot(t *testing.T) createFieldsSnapshot {
	t.Helper()

	raw, err := os.ReadFile(createFieldsSnapshotPath)
	if err != nil {
		t.Fatalf("read %s: %v", createFieldsSnapshotPath, err)
	}
	var snapshot createFieldsSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatalf("decode %s: %v", createFieldsSnapshotPath, err)
	}
	if snapshot.MobyCommit == "" || snapshot.APIVersion == "" {
		t.Fatalf("%s records no moby_commit or api_version; the snapshot is worthless without the revision it was taken from", createFieldsSnapshotPath)
	}
	if len(snapshot.RootFields) == 0 || len(snapshot.HostConfigFields) == 0 {
		t.Fatalf("%s lists no root_fields or host_config_fields", createFieldsSnapshotPath)
	}
	return snapshot
}

// scopedCreateFields returns the snapshot as "<scope>.<Name>" keys.
func (s createFieldsSnapshot) scoped() map[string]struct{} {
	out := make(map[string]struct{}, len(s.RootFields)+len(s.HostConfigFields))
	for _, name := range s.RootFields {
		out[createFieldsRootScope+"."+name] = struct{}{}
	}
	for _, name := range s.HostConfigFields {
		out[createFieldsHostScope+"."+name] = struct{}{}
	}
	return out
}

// createStructNamedFields lists the json names the create structs declare, as
// "<scope>.<Name>" keys, read off the struct tags so the list cannot drift
// from the code that decodes them.
func createStructNamedFields(t *testing.T) map[string]struct{} {
	t.Helper()

	out := map[string]struct{}{}
	for scope, typ := range map[string]reflect.Type{
		createFieldsRootScope: reflect.TypeFor[containerCreateRequest](),
		createFieldsHostScope: reflect.TypeFor[containerCreateHostConfig](),
	} {
		for field := range typ.Fields() {
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if name == "" || name == "-" {
				t.Fatalf("%s.%s has no json name; the create structs decode by tag", typ.Name(), field.Name)
			}
			out[scope+"."+name] = struct{}{}
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// TestCreateFieldsAreClassified fails when a swagger field is in none of the
// create structs, containerCreateInertFields and containerCreateUngatedFields,
// and when a list names a field the swagger does not have. A field only
// upstream is the dangerous direction: it reaches the daemon with no gate and
// no decision on record.
func TestCreateFieldsAreClassified(t *testing.T) {
	snapshot := readCreateFieldsSnapshot(t)
	upstream := snapshot.scoped()
	named := createStructNamedFields(t)

	var unclassified []string
	for _, field := range sortedKeys(upstream) {
		_, isNamed := named[field]
		_, isInert := containerCreateInertFields[field]
		_, isUngated := containerCreateUngatedFields[field]
		if !isNamed && !isInert && !isUngated {
			unclassified = append(unclassified, field)
		}
	}
	if len(unclassified) > 0 {
		t.Errorf("moby %s (API %s) lists container create field(s) that no gate and no list classifies: %s.\n"+
			"They reach the daemon unread on POST /containers/create. Read what the daemon does with each. Gate it in container_create.go, or add it to containerCreateInertFields with a reason, or to containerCreateUngatedFields if it is security-relevant and not gated yet. %s is the pinned upstream set.",
			snapshot.MobyCommit[:min(8, len(snapshot.MobyCommit))], snapshot.APIVersion, strings.Join(unclassified, ", "), createFieldsSnapshotPath)
	}

	var stale []string
	for _, field := range sortedKeys(named) {
		if _, ok := upstream[field]; ok {
			continue
		}
		if _, ok := containerCreateStructOnlyFields[field]; !ok {
			stale = append(stale, field)
		}
	}
	if len(stale) > 0 {
		t.Errorf("create structs name field(s) the moby swagger does not list: %s.\n"+
			"Fix the spelling, or add the field to containerCreateStructOnlyFields with the reason the daemon still reads it.", strings.Join(stale, ", "))
	}
}

// TestCreateFieldsListsAreConsistent holds the lists to their contract: one
// home per field, a reason on every entry, and no entry the swagger lacks.
func TestCreateFieldsListsAreConsistent(t *testing.T) {
	upstream := readCreateFieldsSnapshot(t).scoped()
	named := createStructNamedFields(t)

	lists := map[string]map[string]string{
		"containerCreateInertFields":      containerCreateInertFields,
		"containerCreateUngatedFields":    containerCreateUngatedFields,
		"containerCreateStructOnlyFields": containerCreateStructOnlyFields,
	}
	home := map[string]string{}
	for _, name := range sortedKeys(lists) {
		list := lists[name]
		for _, field := range sortedKeys(list) {
			if !strings.HasPrefix(field, createFieldsRootScope+".") && !strings.HasPrefix(field, createFieldsHostScope+".") {
				t.Errorf("%s: key %q has no root. or HostConfig. scope", name, field)
			}
			if strings.TrimSpace(list[field]) == "" {
				t.Errorf("%s: %q has no reason; a reason is the claim a reviewer checks", name, field)
			}
			if previous, dup := home[field]; dup {
				t.Errorf("%q is in both %s and %s; a field has one classification", field, previous, name)
			}
			home[field] = name

			_, inUpstream := upstream[field]
			_, isNamed := named[field]
			switch name {
			case "containerCreateStructOnlyFields":
				if inUpstream {
					t.Errorf("%s: %q is in the swagger now, so drop it from this list", name, field)
				}
				if !isNamed {
					t.Errorf("%s: %q is not named by the create structs, so there is no gate to keep", name, field)
				}
			default:
				if !inUpstream {
					t.Errorf("%s: %q is not in the swagger snapshot (typo, or upstream removed it)", name, field)
				}
				if isNamed {
					t.Errorf("%s: %q is named by the create structs, so a gate reads it; drop it from this list", name, field)
				}
			}
		}
	}
}

// swaggerCreateFields extracts the create field sets from a moby swagger.
// root is ContainerConfig's properties plus what POST /containers/create adds
// to it; hostConfig is Resources' properties plus HostConfig's own.
func swaggerCreateFields(swagger []byte) (version string, root, hostConfig []string, err error) {
	var doc struct {
		Info struct {
			Version string `yaml:"version"`
		} `yaml:"info"`
		Definitions map[string]struct {
			Properties map[string]yaml.Node `yaml:"properties"`
			AllOf      []struct {
				Properties map[string]yaml.Node `yaml:"properties"`
			} `yaml:"allOf"`
		} `yaml:"definitions"`
		Paths map[string]map[string]struct {
			Parameters []struct {
				Name   string `yaml:"name"`
				Schema struct {
					AllOf []struct {
						Properties map[string]yaml.Node `yaml:"properties"`
					} `yaml:"allOf"`
				} `yaml:"schema"`
			} `yaml:"parameters"`
		} `yaml:"paths"`
	}
	if err := yaml.Unmarshal(swagger, &doc); err != nil {
		return "", nil, nil, fmt.Errorf("decode swagger: %w", err)
	}

	for _, name := range []string{"ContainerConfig", "Resources", "HostConfig"} {
		if _, ok := doc.Definitions[name]; !ok {
			return "", nil, nil, fmt.Errorf("swagger has no definition %s", name)
		}
	}
	for name := range doc.Definitions["ContainerConfig"].Properties {
		root = append(root, name)
	}
	for name := range doc.Definitions["Resources"].Properties {
		hostConfig = append(hostConfig, name)
	}
	for _, part := range doc.Definitions["HostConfig"].AllOf {
		for name := range part.Properties {
			hostConfig = append(hostConfig, name)
		}
	}

	create := doc.Paths["/containers/create"]["post"]
	found := false
	for _, param := range create.Parameters {
		if param.Name != "body" {
			continue
		}
		for _, part := range param.Schema.AllOf {
			for name := range part.Properties {
				root = append(root, name)
				found = true
			}
		}
	}
	if !found {
		return "", nil, nil, fmt.Errorf("the /containers/create body schema adds no properties to ContainerConfig; the swagger layout moved")
	}
	slices.Sort(root)
	slices.Sort(hostConfig)
	return doc.Info.Version, root, hostConfig, nil
}

const miniCreateSwagger = `
info:
  version: "9.9"
definitions:
  ContainerConfig:
    type: object
    properties:
      Hostname:
        type: string
      Image:
        type: string
  Resources:
    type: object
    properties:
      Memory:
        type: integer
  HostConfig:
    allOf:
      - $ref: "#/definitions/Resources"
      - type: object
        properties:
          Privileged:
            type: boolean
paths:
  /containers/create:
    post:
      parameters:
        - name: body
          in: body
          schema:
            allOf:
              - $ref: "#/definitions/ContainerConfig"
              - type: object
                properties:
                  HostConfig:
                    $ref: "#/definitions/HostConfig"
                  NetworkingConfig:
                    type: object
`

func TestCreateFieldsSwaggerExtraction(t *testing.T) {
	version, root, hostConfig, err := swaggerCreateFields([]byte(miniCreateSwagger))
	if err != nil {
		t.Fatalf("swaggerCreateFields() error = %v", err)
	}
	if version != "9.9" {
		t.Errorf("version = %q, want 9.9", version)
	}
	if want := []string{"HostConfig", "Hostname", "Image", "NetworkingConfig"}; !slices.Equal(root, want) {
		t.Errorf("root = %v, want %v", root, want)
	}
	if want := []string{"Memory", "Privileged"}; !slices.Equal(hostConfig, want) {
		t.Errorf("hostConfig = %v, want %v", hostConfig, want)
	}

	if _, _, _, err := swaggerCreateFields([]byte("definitions: {}\n")); err == nil {
		t.Error("swaggerCreateFields() accepted a swagger with no ContainerConfig")
	}
	moved := strings.Replace(miniCreateSwagger, "name: body", "name: other", 1)
	if _, _, _, err := swaggerCreateFields([]byte(moved)); err == nil {
		t.Error("swaggerCreateFields() accepted a swagger whose create body moved")
	}
}

// TestCreateFieldsSnapshotMatchesUpstreamMoby re-derives the field sets from
// moby's swagger at the ref in createFieldsRefEnvVar and fails when they
// disagree with the committed snapshot. Skipped without the env var, so the
// rest of the suite stays offline.
func TestCreateFieldsSnapshotMatchesUpstreamMoby(t *testing.T) {
	ref := strings.TrimSpace(os.Getenv(createFieldsRefEnvVar))
	if ref == "" {
		t.Skipf("set %s to a moby/moby ref (a tag such as docker-v29.10.1, or a commit) to check %s against upstream; this test fetches over the network", createFieldsRefEnvVar, createFieldsSnapshotPath)
	}

	snapshot := readCreateFieldsSnapshot(t)

	ctx, cancel := context.WithTimeout(t.Context(), podmanspec.FetchTimeout)
	defer cancel()

	version, root, hostConfig, err := swaggerCreateFields(podmanspec.FetchSource(ctx, t, "moby/moby", ref, "api/swagger.yaml"))
	if err != nil {
		t.Fatalf("moby/moby@%s: %v", ref, err)
	}

	for _, set := range []struct {
		label    string
		upstream []string
		pinned   []string
	}{
		{"root", root, snapshot.RootFields},
		{"HostConfig", hostConfig, snapshot.HostConfigFields},
	} {
		added, removed := diffSorted(set.upstream, set.pinned)
		if len(added) > 0 {
			t.Errorf("moby/moby@%s (API %s) has %s create field(s) the snapshot lacks: %s.\n"+
				"Run scripts/update-create-fields.py with SOCKGUARD_ENGINE_REV=<commit>, then classify each new field in container_create_fields.go (read what the daemon does with it first).",
				ref, version, set.label, strings.Join(added, ", "))
		}
		if len(removed) > 0 {
			t.Errorf("moby/moby@%s (API %s) no longer has %s create field(s) the snapshot lists: %s.\nRefresh %s and drop the entries from the lists in container_create_fields.go.",
				ref, version, set.label, strings.Join(removed, ", "), createFieldsSnapshotPath)
		}
	}
}

// diffSorted returns the names only in upstream and the names only in pinned.
func diffSorted(upstream, pinned []string) (added, removed []string) {
	have := make(map[string]struct{}, len(pinned))
	for _, name := range pinned {
		have[name] = struct{}{}
	}
	want := make(map[string]struct{}, len(upstream))
	for _, name := range upstream {
		want[name] = struct{}{}
		if _, ok := have[name]; !ok {
			added = append(added, name)
		}
	}
	for _, name := range pinned {
		if _, ok := want[name]; !ok {
			removed = append(removed, name)
		}
	}
	return added, removed
}
