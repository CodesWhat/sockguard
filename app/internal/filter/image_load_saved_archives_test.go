package filter

import (
	"archive/tar"
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

const savedArchiveReference = "ghcr.io/acme/app:v1"

// savedImage is one image as `docker save` lays it out.
type savedImage struct {
	config, layer, manifest string
}

func newSavedImage(arch string) savedImage {
	layer := "layer " + arch
	layerDigest, _ := ownerLabelDigest(layer)
	config := fmt.Sprintf(`{"architecture":%q,"os":"linux","config":{"Labels":{%q:"mine"}},"rootfs":{"type":"layers","diff_ids":[%q]}}`, arch, ownerLabelTestKey, layerDigest)
	configDigest, _ := ownerLabelDigest(config)
	return savedImage{config: config, layer: layer, manifest: fmt.Sprintf(
		`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":%q,"size":%d}]}`,
		configDigest, len(config), layerDigest, len(layer))}
}

func savedBlob(body string) containerArchiveTestEntry {
	_, path := ownerLabelDigest(body)
	return containerArchiveTestEntry{name: path, body: body}
}

func savedDescriptor(mediaType, body, extra string) string {
	digest, _ := ownerLabelDigest(body)
	return fmt.Sprintf(`{"mediaType":%q,"digest":%q,"size":%d%s}`, mediaType, digest, len(body), extra)
}

func (i savedImage) blobs() []containerArchiveTestEntry {
	return []containerArchiveTestEntry{savedBlob(i.config), savedBlob(i.layer), savedBlob(i.manifest)}
}

func (i savedImage) dockerManifest(config string) containerArchiveTestEntry {
	return containerArchiveTestEntry{name: "manifest.json", body: fmt.Sprintf(`[{"Config":%q,"RepoTags":[%q],"Layers":[%q]}]`, config, savedArchiveReference, savedBlob(i.layer).name)}
}

func savedIndex(descriptor string) containerArchiveTestEntry {
	return containerArchiveTestEntry{name: "index.json", body: `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[` + descriptor + `]}`}
}

const (
	savedManifestType = "application/vnd.oci.image.manifest.v1+json"
	savedIndexType    = "application/vnd.oci.image.index.v1+json"
)

var savedName = fmt.Sprintf(`,"annotations":{"io.containerd.image.name":%q,"org.opencontainers.image.ref.name":"v1"}`, savedArchiveReference)

// classicSave is `docker save` from the classic image store: extra blobs sit
// beside the ones the manifest uses.
func classicSave(t *testing.T, withDocker bool, extra ...string) []byte {
	t.Helper()
	image := newSavedImage("amd64")
	entries := append(image.blobs(), savedIndex(savedDescriptor(savedManifestType, image.manifest, savedName)))
	for _, body := range extra {
		entries = append(entries, savedBlob(body))
	}
	if withDocker {
		entries = append(entries, image.dockerManifest(savedBlob(image.config).name))
	}
	return mustContainerArchiveTar(t, append(entries, containerArchiveTestEntry{name: "repositories", body: `{}`})...)
}

// containerdSave is `docker save` of a multi-platform image from the containerd
// store. missing members are listed in the index and left out of the archive.
func containerdSave(t *testing.T, name string, members []string, extra ...containerArchiveTestEntry) []byte {
	t.Helper()
	index := `{"schemaVersion":2,"mediaType":"` + savedIndexType + `","manifests":[` + strings.Join(members, ",") + `]}`
	image := newSavedImage("amd64")
	entries := append(image.blobs(), savedBlob(index), savedIndex(savedDescriptor(savedIndexType, index, name)), image.dockerManifest(savedBlob(image.config).name))
	return mustContainerArchiveTar(t, append(entries, extra...)...)
}

// platformSave is `docker save --platform`: the image and its attestation are
// separate entries, and the attestation has no name.
func platformSave(t *testing.T, name, layerType string, indexed bool) []byte {
	t.Helper()
	image := newSavedImage("amd64")
	statement := `{"_type":"https://in-toto.io/Statement/v0.1"}`
	const config = `{"architecture":"unknown","os":"unknown","config":{},"rootfs":{"type":"layers","diff_ids":[]}}`
	attestation := `{"schemaVersion":2,"mediaType":"` + savedManifestType + `","config":` + savedDescriptor("application/vnd.oci.image.config.v1+json", config, "") + `,"layers":[` + savedDescriptor("application/vnd.in-toto+json", statement, "") + `,` + savedDescriptor(layerType, statement, "") + `]}`
	entries := append(image.blobs(), savedBlob(config), savedBlob(statement), image.dockerManifest(savedBlob(image.config).name),
		savedIndex(savedDescriptor(savedManifestType, image.manifest, savedName)+","+savedDescriptor(savedManifestType, attestation, name)))
	if indexed {
		entries = append(entries, savedBlob(attestation))
	}
	return mustContainerArchiveTar(t, entries...)
}

// podmanSave is `podman save`: a Docker archive with a link per layer.
func podmanSave(t *testing.T, link containerArchiveTestEntry) []byte {
	t.Helper()
	config := strings.Repeat("c", 64) + ".json"
	return mustContainerArchiveTar(t,
		containerArchiveTestEntry{name: strings.Repeat("a", 64) + ".tar", body: "layer"},
		containerArchiveTestEntry{name: config, body: ownerLabelConfig(map[string]string{ownerLabelTestKey: "mine"})},
		link,
		containerArchiveTestEntry{name: "manifest.json", body: fmt.Sprintf(`[{"Config":%q,"RepoTags":[%q],"Layers":["%s.tar"]}]`, config, savedArchiveReference, strings.Repeat("a", 64))},
	)
}

func TestImageLoadAcceptsWhatEnginesSave(t *testing.T) {
	const legacy = `{"id":"07f0d47ba59e52d9bc0f9570dbbed3d41855b04ccb71286402c1345f65ada155","created":"2026-12-26T06:08:40Z","container_config":{"Cmd":["sh"]},"config":{"Cmd":["sh"]},"architecture":"amd64","os":"linux"}`
	amd64, arm64 := newSavedImage("amd64"), newSavedImage("arm64")
	held := savedDescriptor(savedManifestType, amd64.manifest, `,"platform":{"architecture":"amd64","os":"linux"}`)
	absent := savedDescriptor(savedManifestType, arm64.manifest, `,"platform":{"architecture":"arm64","os":"linux"}`)
	id, layer := strings.Repeat("b", 64), strings.Repeat("a", 64)
	layerLink := func(name, target string, typ byte) containerArchiveTestEntry {
		return containerArchiveTestEntry{name: name, typ: typ, link: target}
	}

	for _, tt := range []struct {
		name    string
		payload []byte
		allowed bool
		// ownedAllowed is the outcome with owner isolation on, which also
		// refuses an archive with a config nobody read.
		ownedAllowed bool
	}{
		{name: "classic store", payload: classicSave(t, true, legacy), allowed: true, ownedAllowed: true},
		{name: "classic store, no manifest.json", payload: classicSave(t, false, legacy)},
		{name: "extra blob that isn't JSON", payload: classicSave(t, true, "unreferenced")},
		{name: "extra blob without an id", payload: classicSave(t, true, `{"os":"linux"}`)},
		{name: "extra blob with a short id", payload: classicSave(t, true, `{"id":"abc"}`)},
		{name: "extra image config", payload: classicSave(t, true, `{"id":"`+id+`","rootfs":{}}`)},
		{name: "extra image config in another case", payload: classicSave(t, true, `{"id":"`+id+`","RootFS":{}}`)},
		{name: "extra manifest", payload: classicSave(t, true, `{"id":"`+id+`","layers":[]}`)},
		{name: "extra index", payload: classicSave(t, true, `{"id":"`+id+`","manifests":[]}`)},
		{name: "one legacy config and one other blob", payload: classicSave(t, true, legacy, "unreferenced")},
		{name: "legacy config used by manifest.json", payload: mustContainerArchiveTar(t, append(amd64.blobs(),
			savedBlob(legacy), savedIndex(savedDescriptor(savedManifestType, amd64.manifest, savedName)), amd64.dockerManifest("./"+savedBlob(legacy).name))...)},

		{name: "containerd store with every platform", payload: containerdSave(t, savedName, []string{held, absent}, arm64.blobs()...), allowed: true, ownedAllowed: true},
		{name: "containerd store with one platform", payload: containerdSave(t, savedName, []string{absent, held}), allowed: true},
		{name: "containerd store with no listed platform", payload: containerdSave(t, savedName, []string{absent})},
		{name: "listed platform without its layer", payload: containerdSave(t, savedName, []string{held, absent}, savedBlob(arm64.manifest), savedBlob(arm64.config))},
		{name: "missing platform with an external URL", payload: containerdSave(t, savedName, []string{held, strings.TrimSuffix(absent, "}") + `,"urls":["https://example.com/m"]}`})},
		{name: "missing platform with a malformed digest", payload: containerdSave(t, savedName, []string{held, `{"mediaType":"` + savedManifestType + `","digest":"sha256:zz","size":1}`})},
		{name: "one platform under a name that isn't allowed", payload: containerdSave(t, `,"annotations":{"io.containerd.image.name":"evil.test/app:v1"}`, []string{held, absent})},

		{name: "one platform and its attestation", payload: platformSave(t, "", "application/vnd.in-toto+json", true), allowed: true, ownedAllowed: true},
		{name: "attestation with an image layer", payload: platformSave(t, "", "application/vnd.oci.image.layer.v1.tar", true)},
		{name: "attestation the archive doesn't hold", payload: platformSave(t, "", "application/vnd.in-toto+json", false)},
		{name: "attestation under a name that isn't allowed", payload: platformSave(t, `,"annotations":{"io.containerd.image.name":"evil.test/app:v1"}`, "application/vnd.in-toto+json", true)},
		{name: "two entries, one not in the archive", payload: platformSave(t, savedName, "application/vnd.in-toto+json", false), allowed: true},

		{name: "podman layer link", payload: podmanSave(t, layerLink(id+"/layer.tar", "../"+layer+".tar", tar.TypeSymlink)), allowed: true, ownedAllowed: true},
		{name: "older docker layer link", payload: podmanSave(t, layerLink(id+"/layer.tar", "../"+layer+"/layer.tar", tar.TypeSymlink)), allowed: true, ownedAllowed: true},
		{name: "layer hard link", payload: podmanSave(t, layerLink(id+"/layer.tar", "../"+layer+".tar", tar.TypeLink))},
		{name: "layer link to the manifest", payload: podmanSave(t, layerLink(id+"/layer.tar", "../manifest.json", tar.TypeSymlink))},
		{name: "layer link to a config", payload: podmanSave(t, layerLink(id+"/layer.tar", "../"+strings.Repeat("c", 64)+".json", tar.TypeSymlink))},
		{name: "layer link with a longer path", payload: podmanSave(t, layerLink(id+"/layer.tar", "../../"+layer+".tar", tar.TypeSymlink))},
		{name: "layer link with a trailing newline", payload: podmanSave(t, layerLink(id+"/layer.tar", "../"+layer+".tar\n", tar.TypeSymlink))},
		{name: "link at another name", payload: podmanSave(t, layerLink(id+"/json", "../"+layer+".tar", tar.TypeSymlink))},
		{name: "link at a layer directory", payload: podmanSave(t, layerLink(id, layer, tar.TypeSymlink))},
		{name: "link at an unclean name", payload: podmanSave(t, layerLink("x/../"+id+"/layer.tar", "../"+layer+".tar", tar.TypeSymlink))},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, path := range []string{"/images/load", "/libpod/images/load"} {
				for ownerKey, want := range map[string]bool{"": tt.allowed, ownerLabelTestKey: tt.ownedAllowed} {
					meta := &logging.RequestMeta{}
					req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(tt.payload))
					req = req.WithContext(logging.WithMeta(req.Context(), meta))
					policy := newImageLoadPolicy(ImageLoadOptions{AllowedRegistries: []string{"ghcr.io"}, OwnerLabelKey: ownerKey})
					reason, err := policy.inspect(nil, req, path)
					got := err == nil && reason == ""
					// Owner isolation also needs every config read.
					if ownerKey != "" {
						got = got && meta.ImageLoad != nil && !meta.ImageLoad.ConfigsUnreadable
					}
					if got != want {
						t.Errorf("%s owner key %q: allowed = %v, want %v (reason %q, error %v)", path, ownerKey, got, want, reason, err)
					}
					if err := req.Body.Close(); err != nil {
						t.Errorf("%s owner key %q: close body: %v", path, ownerKey, err)
					}
				}
			}
		})
	}
}
