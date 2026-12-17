package dockerresource

import (
	"bytes"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// FuzzDecodeContainerInspect feeds daemon-shaped (and hostile) container
// inspect JSON to DecodeContainerInspect. Owner isolation and visibility both
// read the result, so it has to agree with the narrower decoders they used
// before it existed: whatever it accepts, DecodeID and DecodeLabels must accept
// and read the same ID and labels. A refusal returns the zero value, so no
// partial identity leaks alongside an error.
func FuzzDecodeContainerInspect(f *testing.F) {
	f.Add([]byte(`{"Id":"abc123","Name":"/web","Image":"sha256:deadbeef","Config":{"Image":"nginx:1.27","Labels":{"com.sockguard.owner":"a"}},"NetworkSettings":{"Networks":{"bridge":{},"app":{"IPAddress":"172.18.0.5"}}}}`))
	f.Add([]byte(`{"Id":"abc123","Names":["/web","/alias"],"ImageName":"docker.io/library/nginx:1.27"}`))
	f.Add([]byte(`{"Id":"abc123","Image":"sha256:deadbeef"}`))
	f.Add([]byte(`{"NetworkSettings":null}`))
	f.Add([]byte(`{"NetworkSettings":{"Networks":null}}`))
	f.Add([]byte(`{"NetworkSettings":{"Networks":{}}}`))
	f.Add([]byte(`{"Config":{"Labels":null}}`))
	f.Add([]byte(`{"Config":{"Labels":{"k":1}}}`))
	f.Add([]byte(`{"Names":"/web"}`))
	f.Add([]byte(`{"Id":"first","ID":"second"}`))
	f.Add([]byte(`{"Id":"abc"} trailing`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`null`))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}

		got, err := DecodeContainerInspect(bytes.NewReader(data))
		if err != nil {
			if !reflect.DeepEqual(got, ContainerInspect{}) {
				t.Fatalf("DecodeContainerInspect(%q) returned %+v alongside error %v", data, got, err)
			}
			return
		}

		again, err := DecodeContainerInspect(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("DecodeContainerInspect(%q) failed on the second read: %v", data, err)
		}
		slices.Sort(got.Networks)
		slices.Sort(again.Networks)
		if !reflect.DeepEqual(got, again) {
			t.Fatalf("DecodeContainerInspect(%q) not deterministic: %+v then %+v", data, got, again)
		}

		seen := make(map[string]struct{}, len(got.Networks))
		for _, name := range got.Networks {
			if _, dup := seen[name]; dup {
				t.Fatalf("DecodeContainerInspect(%q) listed network %q twice", data, name)
			}
			seen[name] = struct{}{}
		}

		id, err := DecodeID(bytes.NewReader(data), KindContainer)
		if err != nil || id != got.ID {
			t.Fatalf("DecodeID(%q) = (%q, %v), want %q: the two decoders disagree on the container ID", data, id, err, got.ID)
		}
		labels, err := DecodeLabels(bytes.NewReader(data), KindContainer)
		if err != nil || !reflect.DeepEqual(labels, got.Labels) {
			t.Fatalf("DecodeLabels(%q) = (%v, %v), want %v: the two decoders disagree on the container labels", data, labels, err, got.Labels)
		}
	})
}

// FuzzDecodeID feeds inspect bodies to DecodeID for every Kind and arbitrary
// strings to ValidID. The ID is spliced into a request path as one segment and
// handed back to the daemon as an immutable reference, so whatever ValidID
// accepts must survive path escaping unchanged, stay one segment, and fit the
// length bound. A refused decode returns no ID, and kinds nothing pins return
// no ID without reading the body.
func FuzzDecodeID(f *testing.F) {
	f.Add([]byte(`{"Id":"4a8b2c1d3e5f"}`), uint8(0), "4a8b2c1d3e5f")
	f.Add([]byte(`{"Id":"sha256:0123456789abcdef"}`), uint8(1), "sha256:0123456789abcdef")
	f.Add([]byte(`{"ID":"secretid"}`), uint8(2), "secret_id-1.2")
	f.Add([]byte(`{"Id":"../etc"}`), uint8(0), "..")
	f.Add([]byte(`{"Id":"a/b"}`), uint8(0), "a/b")
	f.Add([]byte(`{"Id":"a%2fb"}`), uint8(1), "a%2fb")
	f.Add([]byte(`{"Id":1}`), uint8(0), ".")
	f.Add([]byte(`{"Id":"x"} trailing`), uint8(2), strings.Repeat("a", 129))
	f.Add([]byte(`{"Id":null}`), uint8(3), "")
	f.Add([]byte(``), uint8(0), "a\x00b")

	kinds := []Kind{KindContainer, KindImage, KindSecret, KindNetwork, KindVolume, KindService, KindLibpodPod, Kind("bogus")}

	f.Fuzz(func(t *testing.T, data []byte, kindIdx uint8, raw string) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		kind := kinds[int(kindIdx)%len(kinds)]

		id, err := DecodeID(bytes.NewReader(data), kind)
		if err != nil && id != "" {
			t.Fatalf("DecodeID(%q, %q) returned %q alongside error %v", data, kind, id, err)
		}
		switch kind {
		case KindContainer, KindImage, KindSecret:
		default:
			if err != nil || id != "" {
				t.Fatalf("DecodeID(%q, %q) = (%q, %v), want no ID for an unpinned kind", data, kind, id, err)
			}
		}

		for _, candidate := range []string{id, raw} {
			if !ValidID(candidate) {
				continue
			}
			if len(candidate) > maxIdentityLength {
				t.Fatalf("ValidID accepted %d byte ID %q", len(candidate), candidate)
			}
			if url.PathEscape(candidate) != candidate || strings.ContainsAny(candidate, "/\\?#%") {
				t.Fatalf("ValidID accepted %q, which is not one safe path segment", candidate)
			}
			if candidate == "." || candidate == ".." {
				t.Fatalf("ValidID accepted dot segment %q", candidate)
			}
		}
		if ValidID("") {
			t.Fatal("ValidID accepted the empty ID")
		}
	})
}
