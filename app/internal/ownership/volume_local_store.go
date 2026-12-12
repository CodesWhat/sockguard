package ownership

import (
	"context"
	"encoding/json"
)

// A container mount, and a service mount of Type=volume, binds a volume from
// the engine's local store. GET /volumes/{name} answers from the local store
// first and, on a Swarm manager, falls back to the cluster store when no local
// volume has that name (moby api/server/router/volume/volume_routes.go
// getVolumeByName). With no local volume of the name, the owner check would
// read a cluster volume's labels while the mount acts on a local volume the
// create doesn't have: a missing one, or one the daemon makes on the spot.
// withLocalVolumeOnly marks an inspect whose answer must come from the local
// store, so a cluster volume answers as missing.
//
// A cluster volume is recognized by its ClusterVolume field, which only the
// cluster store sets. Scope is no signal: a local volume from a global-scope
// driver reports Scope "global" too.

type localVolumeOnlyKey struct{}

func withLocalVolumeOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, localVolumeOnlyKey{}, true)
}

func localVolumeOnly(ctx context.Context) bool {
	only, _ := ctx.Value(localVolumeOnlyKey{}).(bool)
	return only
}

// isClusterVolumeInspect reports whether a GET /volumes/{name} body describes
// a cluster volume.
func isClusterVolumeInspect(body []byte) bool {
	var probe struct {
		ClusterVolume json.RawMessage `json:"ClusterVolume"`
	}
	if err := json.Unmarshal(body, &probe); err != nil {
		return false
	}
	return len(probe.ClusterVolume) > 0 && string(probe.ClusterVolume) != "null"
}
