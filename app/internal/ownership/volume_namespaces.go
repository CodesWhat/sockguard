package ownership

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

// A Docker daemon holds two volume namespaces. Local volumes live in the
// engine's own store and Swarm cluster (CSI) volumes live in the manager's,
// and the daemon lets the same name exist in both, because "there is no good
// way to prevent duplication of a volume name between local and cluster
// volumes" (moby api/server/router/volume/volume_routes.go). GET
// /volumes/{name} answers from the local store first, so an ownership
// decision made from that one inspect can describe a different volume than the
// request acts on:
//
//   - DELETE /volumes/{name}?force=1 removes the local volume and, because
//     force hides "not found", always goes on to remove the cluster volume the
//     same name or ID resolves to.
//   - PUT /volumes/{id} updates a cluster volume by ID, however a local volume
//     of that name answered the inspect.
//   - A service mount of Type=cluster binds the cluster volume of that name,
//     whatever a local volume of the same name looks like.
//
// A request marked with withVolumeNamespaces is authorized against every
// volume the identifier can address in either store, not the first one.

// volumeWriteSpansNamespaces reports whether a compat volume write can act on
// a cluster volume other than the one the local-first inspect resolves: a
// forced removal, which goes on to the cluster store even when the local
// removal succeeds, and an update, which only ever targets a cluster volume.
// A plain removal stops at the local volume when one exists, and the inspect
// has already authorized that one. Podman has no cluster volumes.
func volumeWriteSpansNamespaces(r *http.Request, normPath string, flavor upstreamflavor.Flavor) bool {
	if flavor == upstreamflavor.Podman {
		return false
	}
	if _, ok := volumeIdentifier(r.Method, normPath); !ok {
		return false
	}
	switch r.Method {
	case http.MethodPut:
		return true
	case http.MethodDelete:
		return slices.ContainsFunc(r.URL.Query()["force"], forceValueSet)
	default:
		return false
	}
}

// forceValueSet mirrors the daemon's boolean query parsing, where anything but
// an empty value or one of 0, no, false and none is true. Every repeated
// value is read, so the answer holds whichever one the daemon takes.
func forceValueSet(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "0", "no", "false", "none":
		return false
	default:
		return true
	}
}

// kindClusterVolume marks an embedded volume reference that Swarm resolves in
// the cluster namespace (a service mount of Type=cluster). It is never sent to
// the daemon as a kind; checkEmbeddedOwnershipReferences turns it into an
// all-namespaces volume lookup.
const kindClusterVolume dockerresource.Kind = "volumes:cluster"

type volumeNamespacesKey struct{}

// withVolumeNamespaces marks a volume inspect as one that has to answer for
// both volume stores. labelKey is the owner label the answer is compared on.
func withVolumeNamespaces(ctx context.Context, labelKey string) context.Context {
	return context.WithValue(ctx, volumeNamespacesKey{}, labelKey)
}

func volumeNamespacesLabelKey(ctx context.Context) (string, bool) {
	labelKey, ok := ctx.Value(volumeNamespacesKey{}).(string)
	return labelKey, ok
}

// volumeNamespacesListPath is the volume list restricted to the exact local
// name. The daemon applies a name filter as a regular expression to the local
// store and ignores filters for the cluster store, whose volumes all come
// back, which is what lets the decoder match cluster volumes by name or ID.
func volumeNamespacesListPath(identifier string) string {
	filters, _ := json.Marshal(map[string][]string{"name": {"^" + regexp.QuoteMeta(identifier) + "$"}})
	return "/volumes?filters=" + url.QueryEscape(string(filters))
}

// decodeVolumeNamespaces reads a volume list and reports the labels of the
// volumes identifier addresses, found only when at least one answers.
//
// The local store matches by exact name. The cluster store resolves a full
// ID first, then an exact name, then an ID prefix, and stops at the first
// step that finds one (moby daemon/cluster/helpers.go getVolume), so the
// decoder takes the same step. Every volume addressed has to carry the same
// owner label value; when they differ the returned labels hold an empty
// owner value, which no caller matches.
func decodeVolumeNamespaces(body io.Reader, identifier, labelKey string) (map[string]string, bool, error) {
	var payload struct {
		Volumes []struct {
			Name          string            `json:"Name"`
			Labels        map[string]string `json:"Labels"`
			ClusterVolume *struct {
				ID string `json:"ID"`
			} `json:"ClusterVolume"`
		} `json:"Volumes"`
	}
	if err := json.NewDecoder(io.LimitReader(body, maxOwnershipBodyBytes+1)).Decode(&payload); err != nil {
		return nil, false, err
	}

	var addressed []map[string]string
	var byID, byName, byPrefix []map[string]string
	for _, volume := range payload.Volumes {
		if volume.ClusterVolume == nil {
			if volume.Name == identifier {
				addressed = append(addressed, volume.Labels)
			}
			continue
		}
		switch {
		case volume.ClusterVolume.ID == identifier:
			byID = append(byID, volume.Labels)
		case volume.Name == identifier:
			byName = append(byName, volume.Labels)
		case identifier != "" && strings.HasPrefix(volume.ClusterVolume.ID, identifier):
			byPrefix = append(byPrefix, volume.Labels)
		}
	}
	switch {
	case len(byID) > 0:
		addressed = append(addressed, byID...)
	case len(byName) > 0:
		addressed = append(addressed, byName...)
	default:
		addressed = append(addressed, byPrefix...)
	}
	if len(addressed) == 0 {
		return nil, false, nil
	}

	for _, labels := range addressed[1:] {
		if labels[labelKey] != addressed[0][labelKey] {
			return map[string]string{labelKey: ""}, true, nil
		}
	}
	return addressed[0], true, nil
}
