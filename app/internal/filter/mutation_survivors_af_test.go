package filter

import (
	"errors"
	"reflect"
	"testing"
)

// A bind mount in mounts[] that needs nothing from the daemon root doesn't end
// the check: the mounts after it are still judged.
func TestContainerCreateBindPropagationJudgesEveryMount(t *testing.T) {
	const deniedRSlave = `container create denied: bind mount source "/var/lib/docker/deployments/app" is within the daemon root and sets no propagation, which the daemon makes rslave (see allowed_bind_propagation)`
	body := `{"Image":"alpine","HostConfig":{"Mounts":[` +
		`{"Type":"bind","Source":"/srv/app","Target":"/a"},` +
		`{"Type":"bind","Source":"/var/lib/docker/deployments/app","Target":"/b"}]}}`
	lookup := &rootLookup{root: testDaemonRoot}
	reason, err := inspectCompatCreate(t, ContainerCreateOptions{AllowedBindPropagation: []string{"private", "rprivate"}, DaemonRootDir: lookup.fn}, body)
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != deniedRSlave {
		t.Fatalf("inspect() reason = %q, want %q", reason, deniedRSlave)
	}
}

// A failed daemon root read on a mounts[] entry refuses the request, as it
// does for a binds[] entry.
func TestContainerCreateBindPropagationMountFailsClosedWithoutTheRoot(t *testing.T) {
	lookups := map[string]DaemonRootDirFunc{
		"no lookup":    nil,
		"lookup error": (&rootLookup{err: errors.New("GET /info returned HTTP 500")}).fn,
	}
	for name, lookup := range lookups {
		t.Run(name, func(t *testing.T) {
			_, err := inspectCompatCreate(t, ContainerCreateOptions{AllowedBindPropagation: []string{"rprivate"}, DaemonRootDir: lookup}, mountBody("/srv/app", ""))
			assertBindPropagationLookupFailure(t, err, "container create")
		})
	}
}

// A recycled create target that holds exactly the cap of storage options is
// kept; one past it is dropped.
func TestOversizedForReuseStorageOptBoundary(t *testing.T) {
	at := &containerCreateRequest{HostConfig: containerCreateHostConfig{StorageOpt: makeStringMap(containerCreateReuseCap)}}
	if at.oversizedForReuse() {
		t.Fatal("oversizedForReuse() = true at the storage_opt cap, want false")
	}
	over := &containerCreateRequest{HostConfig: containerCreateHostConfig{StorageOpt: makeStringMap(containerCreateReuseCap + 1)}}
	if !over.oversizedForReuse() {
		t.Fatal("oversizedForReuse() = false past the storage_opt cap, want true")
	}
}

// namedSchema learns a field's JSON name from its tag, and skips a tag that
// names nothing or hides the field.
func TestNamedSchemaReadsJSONTagNames(t *testing.T) {
	type tagged struct {
		Named    string `json:"alpha"`
		WithOpts string `json:"beta,omitempty"`
		Hidden   string `json:"-"`
		NoName   string `json:",omitempty"`
		Untagged string
	}
	schema := namedSchema(reflect.TypeOf(tagged{}), "Extra")
	want := map[string]struct{}{
		canonicalFoldKey("Extra"): {},
		canonicalFoldKey("alpha"): {},
		canonicalFoldKey("beta"):  {},
	}
	if !reflect.DeepEqual(schema.known, want) {
		t.Fatalf("known = %v, want %v", schema.known, want)
	}
}
