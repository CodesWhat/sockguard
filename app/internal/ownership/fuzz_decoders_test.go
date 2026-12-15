package ownership

import (
	"bytes"
	"encoding/json"
	"maps"
	"strings"
	"testing"
)

const fuzzFullImageID = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// requireDecoderContract holds the shape every inspect decoder shares: an
// error carries no labels and is never "found", a miss carries no labels, and
// the same input decodes the same way twice.
func requireDecoderContract(t *testing.T, name string, decode func() (map[string]string, bool, error)) (map[string]string, bool, error) {
	t.Helper()
	labels, found, err := decode()
	labels2, found2, err2 := decode()
	if found != found2 || (err == nil) != (err2 == nil) || !maps.Equal(labels, labels2) {
		t.Fatalf("%s is not deterministic: (%v, %v, %v) then (%v, %v, %v)", name, labels, found, err, labels2, found2, err2)
	}
	if err != nil && (found || labels != nil) {
		t.Fatalf("%s returned found=%v labels=%v alongside error %v", name, found, labels, err)
	}
	if err == nil && !found && labels != nil {
		t.Fatalf("%s returned labels %v for a miss", name, labels)
	}
	return labels, found, err
}

// FuzzDecodeExactSecret feeds a daemon's secret inspect body to the exact
// lookup decoder. The body comes from the upstream daemon, and a wrong "found"
// hands a create or delete another owner's secret labels. The oracle is an
// independent map parse: found only when ID or Spec.Name equals the identifier.
func FuzzDecodeExactSecret(f *testing.F) {
	f.Add([]byte(`{"ID":"abc","Spec":{"Name":"db","Labels":{"owner":"a"}}}`), "db")
	f.Add([]byte(`{"ID":"abc","Spec":{"Name":"db","Labels":{"owner":"a"}}}`), "abc")
	f.Add([]byte(`{"ID":"abc","Spec":{"Name":"db"}}`), "ab")
	f.Add([]byte(`{"ID":"","Spec":{"Name":""}}`), "")
	f.Add([]byte(`{"ID":"abc","Spec":{"Name":"db","Labels":null}}`), "db")
	f.Add([]byte(`{"ID":1}`), "1")
	f.Add([]byte(`{"ID":"abc"} trailing`), "abc")
	f.Add([]byte(`[]`), "abc")
	f.Add([]byte(`{"message":"more than one result secret with prefix ab"}`), "ab")
	f.Add([]byte(``), "x")

	f.Fuzz(func(t *testing.T, body []byte, identifier string) {
		labels, found, err := requireDecoderContract(t, "decodeExactSecret", func() (map[string]string, bool, error) {
			return decodeExactSecret(bytes.NewReader(body), identifier)
		})
		if err != nil {
			return
		}
		var ref struct {
			ID   string `json:"ID"`
			Spec struct {
				Name   string            `json:"Name"`
				Labels map[string]string `json:"Labels"`
			} `json:"Spec"`
		}
		if json.Unmarshal(firstValue(body), &ref) != nil {
			t.Fatalf("decoder accepted a body encoding/json rejects: %q", body)
		}
		want := ref.ID == identifier || ref.Spec.Name == identifier
		if found != want {
			t.Fatalf("found = %v, want %v (body %q, identifier %q)", found, want, body, identifier)
		}
		if found && !maps.Equal(labels, ref.Spec.Labels) {
			t.Fatalf("labels = %v, want %v", labels, ref.Spec.Labels)
		}
	})
}

// FuzzDecodeNetworkDeleteName covers the canonical-name check for a network
// delete. A body whose Name is not the identifier byte for byte must be a miss.
func FuzzDecodeNetworkDeleteName(f *testing.F) {
	f.Add([]byte(`{"Name":"net","Labels":{"owner":"a"}}`), "net")
	f.Add([]byte(`{"Name":"net","Id":"abc"}`), "abc")
	f.Add([]byte(`{"Name":"Net"}`), "net")
	f.Add([]byte(`{"Name":""}`), "")
	f.Add([]byte(`{"Name":"net"} {"Name":"other"}`), "net")
	f.Add([]byte(`{"Name":null}`), "")
	f.Add([]byte(`{"Name":"net","Labels":[]}`), "net")
	f.Add([]byte(`null`), "")
	f.Add([]byte(`{`), "net")

	f.Fuzz(func(t *testing.T, body []byte, identifier string) {
		labels, found, err := requireDecoderContract(t, "decodeNetworkDeleteName", func() (map[string]string, bool, error) {
			return decodeNetworkDeleteName(bytes.NewReader(body), identifier)
		})
		if err != nil {
			return
		}
		if len(body) > maxOwnershipBodyBytes {
			t.Fatalf("an oversized body (%d bytes) was accepted", len(body))
		}
		var ref struct {
			Name   string            `json:"Name"`
			Labels map[string]string `json:"Labels"`
		}
		if json.Unmarshal(body, &ref) != nil {
			t.Fatalf("decoder accepted a body encoding/json rejects: %q", body)
		}
		if found != (ref.Name == identifier) {
			t.Fatalf("found = %v for Name %q and identifier %q", found, ref.Name, identifier)
		}
		if found && !maps.Equal(labels, ref.Labels) {
			t.Fatalf("labels = %v, want %v", labels, ref.Labels)
		}
	})
}

// FuzzDecodeImageVolumeID covers the full-ID check on an image inspect. A found
// result requires a full image ID on both sides that agree once the sha256:
// prefix is dropped, which keeps a mutable manifest list from standing in for
// the platform image the create body recorded.
func FuzzDecodeImageVolumeID(f *testing.F) {
	f.Add([]byte(`{"Id":"`+fuzzFullImageID+`","Labels":{"owner":"a"}}`), fuzzFullImageID)
	f.Add([]byte(`{"Id":"`+strings.TrimPrefix(fuzzFullImageID, "sha256:")+`"}`), fuzzFullImageID)
	f.Add([]byte(`{"Id":"`+fuzzFullImageID+`"}`), strings.TrimPrefix(fuzzFullImageID, "sha256:"))
	f.Add([]byte(`{"Id":"abc"}`), "abc")
	f.Add([]byte(`{"Id":"`+fuzzFullImageID+`"}`), "latest")
	f.Add([]byte(`{"Id":"SHA256:`+strings.TrimPrefix(fuzzFullImageID, "sha256:")+`"}`), fuzzFullImageID)
	f.Add([]byte(`{"Id":"`+fuzzFullImageID+`","Config":{"Labels":{"owner":"a"}}}`), fuzzFullImageID)
	f.Add([]byte(`{"Id":"`+fuzzFullImageID+`"} x`), fuzzFullImageID)
	f.Add([]byte(`{"Id":5}`), "5")

	f.Fuzz(func(t *testing.T, body []byte, identifier string) {
		_, found, err := requireDecoderContract(t, "decodeImageVolumeID", func() (map[string]string, bool, error) {
			return decodeImageVolumeID(bytes.NewReader(body), identifier)
		})
		if err != nil {
			return
		}
		if !found {
			return
		}
		if !isFullImageID(identifier) {
			t.Fatalf("found for a non-full identifier %q", identifier)
		}
		var ref struct {
			ID string `json:"Id"`
		}
		if json.Unmarshal(body, &ref) != nil || !isFullImageID(ref.ID) ||
			strings.TrimPrefix(ref.ID, "sha256:") != strings.TrimPrefix(identifier, "sha256:") {
			t.Fatalf("found for body Id %q and identifier %q", ref.ID, identifier)
		}
	})
}

// FuzzDecodeVolumeNamespaces covers the volume list reader, including the
// cluster store's ID, then name, then prefix resolution. Beyond the shared
// contract: a found result has to be backed by a volume the identifier can
// address, and a result whose owner value is not one of the listed values has
// to be the empty conflict marker no caller matches.
func FuzzDecodeVolumeNamespaces(f *testing.F) {
	const key = "com.sockguard.owner"
	f.Add([]byte(`{"Volumes":[{"Name":"data","Labels":{"com.sockguard.owner":"a"}}]}`), "data")
	f.Add([]byte(`{"Volumes":[{"Name":"data","Labels":{"com.sockguard.owner":"a"}},{"Name":"data","Labels":{"com.sockguard.owner":"b"}}]}`), "data")
	f.Add([]byte(`{"Volumes":[{"Name":"x","Labels":null,"ClusterVolume":{"ID":"abc123"}}]}`), "abc")
	f.Add([]byte(`{"Volumes":[{"Name":"abc","Labels":{"com.sockguard.owner":"a"},"ClusterVolume":{"ID":"zzz"}},{"Name":"q","Labels":{"com.sockguard.owner":"b"},"ClusterVolume":{"ID":"abc"}}]}`), "abc")
	f.Add([]byte(`{"Volumes":[{"Name":"","ClusterVolume":{"ID":"abc"}}]}`), "")
	f.Add([]byte(`{"Volumes":null}`), "data")
	f.Add([]byte(`{"Volumes":[null]}`), "data")
	f.Add([]byte(`{"Volumes":[{"Name":"a"}]} {"Volumes":[]}`), "a")
	f.Add([]byte(`[]`), "a")

	f.Fuzz(func(t *testing.T, body []byte, identifier string) {
		labels, found, err := requireDecoderContract(t, "decodeVolumeNamespaces", func() (map[string]string, bool, error) {
			return decodeVolumeNamespaces(bytes.NewReader(body), identifier, key)
		})
		if err != nil || !found {
			return
		}
		var ref struct {
			Volumes []struct {
				Name          string            `json:"Name"`
				Labels        map[string]string `json:"Labels"`
				ClusterVolume *struct {
					ID string `json:"ID"`
				} `json:"ClusterVolume"`
			} `json:"Volumes"`
		}
		if json.NewDecoder(bytes.NewReader(body)).Decode(&ref) != nil {
			t.Fatalf("decoder accepted a body encoding/json rejects: %q", body)
		}
		backed := false
		ownerListed := false
		for _, v := range ref.Volumes {
			addressable := v.Name == identifier
			if v.ClusterVolume != nil {
				addressable = addressable || v.ClusterVolume.ID == identifier ||
					(identifier != "" && strings.HasPrefix(v.ClusterVolume.ID, identifier))
			}
			if addressable {
				backed = true
				if v.Labels[key] == labels[key] {
					ownerListed = true
				}
			}
		}
		if !backed {
			t.Fatalf("found with no volume addressable by %q (body %q)", identifier, body)
		}
		if !ownerListed && labels[key] != "" {
			t.Fatalf("owner %q is neither a listed value nor the conflict marker (body %q, identifier %q)", labels[key], body, identifier)
		}
	})
}

// firstValue returns the leading JSON value of body, since the secret decoder
// reads one value and ignores what follows it.
func firstValue(body []byte) []byte {
	var raw json.RawMessage
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&raw); err != nil {
		return body
	}
	return raw
}
