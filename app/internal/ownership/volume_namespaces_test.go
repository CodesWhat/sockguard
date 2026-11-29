package ownership

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

const nsOwnerKey = "com.sockguard.owner"

type fakeVolume struct {
	name, clusterID, owner string
}

// fakeVolumeDaemon answers the two volume reads ownership makes the way dockerd
// does: GET /volumes/{name} resolves the local store first and then the cluster
// store (by ID or name), and GET /volumes lists local volumes through the name
// filter and every cluster volume regardless of it.
type fakeVolumeDaemon struct {
	local, cluster []fakeVolume
	calls          []string
}

func (f *fakeVolumeDaemon) wire(v fakeVolume) map[string]any {
	labels := map[string]string{}
	if v.owner != "" {
		labels[nsOwnerKey] = v.owner
	}
	out := map[string]any{"Name": v.name, "Labels": labels}
	if v.clusterID != "" {
		out["ClusterVolume"] = map[string]any{"ID": v.clusterID}
	}
	return out
}

func (f *fakeVolumeDaemon) RoundTrip(r *http.Request) (*http.Response, error) {
	f.calls = append(f.calls, r.Method+" "+r.URL.RequestURI())
	reply := func(code int, body any) (*http.Response, error) {
		raw, _ := json.Marshal(body)
		return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(raw))), Request: r}, nil
	}
	if r.URL.Path == "/volumes" {
		var filters map[string][]string
		_ = json.Unmarshal([]byte(r.URL.Query().Get("filters")), &filters)
		var volumes []map[string]any
		for _, v := range f.local {
			matched := len(filters["name"]) == 0
			for _, pattern := range filters["name"] {
				matched = matched || regexp.MustCompile(pattern).MatchString(v.name)
			}
			if matched {
				volumes = append(volumes, f.wire(v))
			}
		}
		for _, v := range f.cluster {
			volumes = append(volumes, f.wire(v))
		}
		return reply(http.StatusOK, map[string]any{"Volumes": volumes, "Warnings": nil})
	}
	name, _ := url.PathUnescape(strings.TrimPrefix(r.URL.Path, "/volumes/"))
	for _, v := range f.local {
		if v.name == name {
			return reply(http.StatusOK, f.wire(v))
		}
	}
	for _, v := range f.cluster {
		if v.name == name || v.clusterID == name {
			return reply(http.StatusOK, f.wire(v))
		}
	}
	return reply(http.StatusNotFound, map[string]any{"message": "no such volume"})
}

func (f *fakeVolumeDaemon) listed() bool {
	for _, call := range f.calls {
		if strings.HasPrefix(call, "GET /volumes?") {
			return true
		}
	}
	return false
}

func runVolumeNamespaces(t *testing.T, daemon *fakeVolumeDaemon, flavor upstreamflavor.Flavor, method, path, body string) (int, bool) {
	t.Helper()
	forwarded := false
	handler := MiddlewareWithRoundTripper(daemon, testLogger(), Options{Owner: "job-123", LabelKey: nsOwnerKey, UpstreamFlavor: flavor})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		forwarded = true
		w.WriteHeader(http.StatusNoContent)
	}))
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(method, path, reader))
	return rec.Code, forwarded
}

// TestVolumeWriteChecksBothVolumeNamespaces pins that a forced removal or an
// update is authorized against the cluster volume it can reach, not only the
// local volume the generic inspect answers with.
func TestVolumeWriteChecksBothVolumeNamespaces(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		local         []fakeVolume
		cluster       []fakeVolume
		method, path  string
		flavor        upstreamflavor.Flavor
		wantForwarded bool
		wantList      bool
	}{
		{name: "forced remove, same-name foreign cluster volume", local: []fakeVolume{{"data", "", "job-123"}}, cluster: []fakeVolume{{"data", "cid1", "job-999"}}, method: http.MethodDelete, path: "/volumes/data?force=1", wantList: true},
		{name: "forced remove, case-folded true", local: []fakeVolume{{"data", "", "job-123"}}, cluster: []fakeVolume{{"data", "cid1", "job-999"}}, method: http.MethodDelete, path: "/v1.45/volumes/data?force=True", wantList: true},
		{name: "forced remove, repeated force value", local: []fakeVolume{{"data", "", "job-123"}}, cluster: []fakeVolume{{"data", "cid1", "job-999"}}, method: http.MethodDelete, path: "/volumes/data?force=0&force=1", wantList: true},
		{name: "forced remove, unlabeled cluster volume", local: []fakeVolume{{"data", "", "job-123"}}, cluster: []fakeVolume{{"data", "cid1", ""}}, method: http.MethodDelete, path: "/volumes/data?force=true", wantList: true},
		{name: "forced remove, both owned", local: []fakeVolume{{"data", "", "job-123"}}, cluster: []fakeVolume{{"data", "cid1", "job-123"}}, method: http.MethodDelete, path: "/volumes/data?force=1", wantForwarded: true, wantList: true},
		{name: "forced remove, local only", local: []fakeVolume{{"data", "", "job-123"}}, method: http.MethodDelete, path: "/volumes/data?force=1", wantForwarded: true, wantList: true},
		{name: "forced remove, foreign local only", local: []fakeVolume{{"data", "", "job-999"}}, method: http.MethodDelete, path: "/volumes/data?force=1", wantList: true},
		{name: "forced remove, owned cluster only", cluster: []fakeVolume{{"data", "cid1", "job-123"}}, method: http.MethodDelete, path: "/volumes/data?force=1", wantForwarded: true, wantList: true},
		{name: "forced remove, foreign cluster only", cluster: []fakeVolume{{"data", "cid1", "job-999"}}, method: http.MethodDelete, path: "/volumes/data?force=1", wantList: true},
		{name: "forced remove by cluster ID, owned local named like the ID", local: []fakeVolume{{"cid1", "", "job-123"}}, cluster: []fakeVolume{{"theirs", "cid1", "job-999"}}, method: http.MethodDelete, path: "/volumes/cid1?force=1", wantList: true},
		{name: "forced remove by ID prefix, owned local named like the prefix", local: []fakeVolume{{"cid", "", "job-123"}}, cluster: []fakeVolume{{"theirs", "cid1", "job-999"}}, method: http.MethodDelete, path: "/volumes/cid?force=1", wantList: true},
		{name: "forced remove, an exact-name cluster volume wins over a prefix match", local: []fakeVolume{{"cid", "", "job-123"}}, cluster: []fakeVolume{{"cid", "xyz", "job-123"}, {"theirs", "cid1", "job-999"}}, method: http.MethodDelete, path: "/volumes/cid?force=1", wantForwarded: true, wantList: true},
		{name: "forced remove, other volumes do not matter", local: []fakeVolume{{"data", "", "job-123"}, {"data-2", "", "job-999"}}, cluster: []fakeVolume{{"other", "cid9", "job-999"}}, method: http.MethodDelete, path: "/volumes/data?force=1", wantForwarded: true, wantList: true},
		{name: "plain remove stops at the local volume", local: []fakeVolume{{"data", "", "job-123"}}, cluster: []fakeVolume{{"data", "cid1", "job-999"}}, method: http.MethodDelete, path: "/volumes/data", wantForwarded: true},
		{name: "force=false is a plain remove", local: []fakeVolume{{"data", "", "job-123"}}, cluster: []fakeVolume{{"data", "cid1", "job-999"}}, method: http.MethodDelete, path: "/volumes/data?force=false", wantForwarded: true},
		{name: "update by ID reaches a foreign cluster volume", local: []fakeVolume{{"cid1", "", "job-123"}}, cluster: []fakeVolume{{"theirs", "cid1", "job-999"}}, method: http.MethodPut, path: "/volumes/cid1?version=4", wantList: true},
		{name: "update of an owned cluster volume", cluster: []fakeVolume{{"mine", "cid2", "job-123"}}, method: http.MethodPut, path: "/volumes/cid2?version=4", wantForwarded: true, wantList: true},
		{name: "Podman never lists cluster volumes", local: []fakeVolume{{"data", "", "job-123"}}, cluster: []fakeVolume{{"data", "cid1", "job-999"}}, method: http.MethodDelete, path: "/volumes/data?force=1", flavor: upstreamflavor.Podman, wantForwarded: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			daemon := &fakeVolumeDaemon{local: tt.local, cluster: tt.cluster}
			code, forwarded := runVolumeNamespaces(t, daemon, tt.flavor, tt.method, tt.path, `{"Spec":{"Availability":"active"}}`)
			if forwarded != tt.wantForwarded {
				t.Fatalf("forwarded = %v (status %d), want %v; daemon calls: %v", forwarded, code, tt.wantForwarded, daemon.calls)
			}
			if !tt.wantForwarded && code != http.StatusForbidden && code != http.StatusNotFound {
				t.Fatalf("denied status = %d, want 403 or 404", code)
			}
			if daemon.listed() != tt.wantList {
				t.Fatalf("list called = %v, want %v; daemon calls: %v", daemon.listed(), tt.wantList, daemon.calls)
			}
		})
	}
}

func TestVolumeNamespacesListFilterIsAnExactName(t *testing.T) {
	t.Parallel()
	daemon := &fakeVolumeDaemon{local: []fakeVolume{{"a.b", "", "job-123"}, {"axb", "", "job-999"}}}
	code, forwarded := runVolumeNamespaces(t, daemon, upstreamflavor.Docker, http.MethodDelete, "/volumes/a.b?force=1", "")
	if !forwarded {
		t.Fatalf("forwarded = false (status %d), want the exact-name volume authorized alone; calls: %v", code, daemon.calls)
	}
}

func TestServiceClusterMountChecksBothVolumeNamespaces(t *testing.T) {
	t.Parallel()
	mount := func(typ, source string) string {
		return `{"Name":"svc","TaskTemplate":{"ContainerSpec":{"Image":"app","Mounts":[{"Type":"` + typ + `","Source":"` + source + `","Target":"/data"}]}}}`
	}
	tests := []struct {
		name          string
		local         []fakeVolume
		cluster       []fakeVolume
		path          string
		body          string
		wantForwarded bool
	}{
		{name: "create, foreign cluster volume", cluster: []fakeVolume{{"data", "cid1", "job-999"}}, path: "/services/create", body: mount("cluster", "data")},
		{name: "update, foreign cluster volume", cluster: []fakeVolume{{"data", "cid1", "job-999"}}, path: "/services/svc/update?version=2", body: mount("cluster", "data")},
		{name: "owned cluster volume", cluster: []fakeVolume{{"data", "cid1", "job-123"}}, path: "/services/create", body: mount("cluster", "data"), wantForwarded: true},
		{name: "owned local volume shadowing a foreign cluster volume", local: []fakeVolume{{"data", "", "job-123"}}, cluster: []fakeVolume{{"data", "cid1", "job-999"}}, path: "/services/create", body: mount("cluster", "data")},
		{name: "foreign cluster volume by ID", cluster: []fakeVolume{{"theirs", "cid1", "job-999"}}, path: "/services/create", body: mount("cluster", "cid1")},
		{name: "unresolved cluster volume", path: "/services/create", body: mount("cluster", "ghost")},
		{name: "case-variant type", cluster: []fakeVolume{{"data", "cid1", "job-999"}}, path: "/services/create", body: mount("Cluster", "data")},
		{name: "group source", cluster: []fakeVolume{{"data", "cid1", "job-123"}}, path: "/services/create", body: mount("cluster", "group:fast")},
		{name: "case-variant group source", cluster: []fakeVolume{{"data", "cid1", "job-123"}}, path: "/services/create", body: mount("cluster", "Group:fast")},
		{name: "templated cluster source", cluster: []fakeVolume{{"data", "cid1", "job-123"}}, path: "/services/create", body: mount("cluster", "{{.Task.Slot}}")},
		{name: "volume mount still checks the local store", local: []fakeVolume{{"data", "", "job-123"}}, cluster: []fakeVolume{{"data", "cid1", "job-999"}}, path: "/services/create", body: mount("volume", "data"), wantForwarded: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			daemon := &fakeVolumeDaemon{local: tt.local, cluster: tt.cluster}
			// The image and the owned service the update names resolve through
			// the same fake: anything else is a 404.
			code, forwarded := runVolumeNamespacesService(t, daemon, tt.path, tt.body)
			if forwarded != tt.wantForwarded {
				t.Fatalf("forwarded = %v (status %d), want %v; daemon calls: %v", forwarded, code, tt.wantForwarded, daemon.calls)
			}
		})
	}
}

// runVolumeNamespacesService wraps the fake volume daemon so the image and
// service lookups a service write makes succeed with this owner's label.
func runVolumeNamespacesService(t *testing.T, daemon *fakeVolumeDaemon, path, body string) (int, bool) {
	t.Helper()
	owned := buildImageTransport(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.Path, "/volumes") {
			return daemon.RoundTrip(r)
		}
		payload := `{"ID":"x","Spec":{"Labels":{"` + nsOwnerKey + `":"job-123"}},"Config":{"Labels":{"` + nsOwnerKey + `":"job-123"}},"Labels":{"` + nsOwnerKey + `":"job-123"}}`
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(payload)), Request: r}, nil
	})
	forwarded := false
	handler := MiddlewareWithRoundTripper(owned, testLogger(), Options{Owner: "job-123", LabelKey: nsOwnerKey, UpstreamFlavor: upstreamflavor.Docker})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		forwarded = true
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
	return rec.Code, forwarded
}

func TestDecodeVolumeNamespaces(t *testing.T) {
	t.Parallel()
	list := func(volumes ...map[string]any) string {
		raw, _ := json.Marshal(map[string]any{"Volumes": volumes})
		return string(raw)
	}
	local := func(name, owner string) map[string]any {
		return map[string]any{"Name": name, "Labels": map[string]string{nsOwnerKey: owner}}
	}
	clustered := func(name, id, owner string) map[string]any {
		return map[string]any{"Name": name, "Labels": map[string]string{nsOwnerKey: owner}, "ClusterVolume": map[string]any{"ID": id}}
	}
	tests := []struct {
		name       string
		body       string
		identifier string
		wantFound  bool
		wantOwner  string
	}{
		{"none", list(local("other", "a")), "data", false, ""},
		{"empty list", list(), "data", false, ""},
		{"local", list(local("data", "a")), "data", true, "a"},
		{"cluster by name", list(clustered("data", "id1", "a")), "data", true, "a"},
		{"cluster by ID", list(clustered("x", "id1", "a")), "id1", true, "a"},
		{"cluster by prefix", list(clustered("x", "id1234", "a")), "id12", true, "a"},
		{"agreeing owners", list(local("data", "a"), clustered("data", "id1", "a")), "data", true, "a"},
		{"disagreeing owners", list(local("data", "a"), clustered("data", "id1", "b")), "data", true, ""},
		{"name wins over prefix", list(clustered("id1", "zzz", "a"), clustered("x", "id1234", "b")), "id1", true, "a"},
		{"ID wins over name", list(clustered("id1", "zzz", "a"), clustered("x", "id1", "b")), "id1", true, "b"},
		{"empty identifier matches nothing by prefix", list(clustered("x", "id1", "a")), "", false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			labels, found, err := decodeVolumeNamespaces(strings.NewReader(tt.body), tt.identifier, nsOwnerKey)
			if err != nil {
				t.Fatal(err)
			}
			if found != tt.wantFound || (found && labels[nsOwnerKey] != tt.wantOwner) {
				t.Fatalf("found = %v owner = %q, want %v %q", found, labels[nsOwnerKey], tt.wantFound, tt.wantOwner)
			}
		})
	}
	if _, _, err := decodeVolumeNamespaces(strings.NewReader(`{`), "data", nsOwnerKey); err == nil {
		t.Fatal("malformed list decoded without error")
	}
}
