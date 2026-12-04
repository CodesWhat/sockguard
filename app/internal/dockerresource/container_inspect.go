package dockerresource

import (
	"encoding/json"
	"io"
)

// ContainerInspect is what owner isolation and visibility read from one
// container inspect body.
type ContainerInspect struct {
	// ID is the top-level "Id".
	ID string
	// Labels is Config.Labels.
	Labels map[string]string
	// Names is "Names", or ["Name"] when only Name is set.
	Names []string
	// Image is the reference image_patterns match on. Docker and Podman compat
	// inspect set the top-level Image to the image ID (sha256:...) while the
	// container list reports the name, so the name comes from Config.Image (the
	// reference given at create, the same source the list uses) or, for libpod,
	// ImageName. The top-level Image is only a fallback when neither is present.
	// An empty result matches no pattern, so a body with no usable reference
	// stays hidden.
	Image string
	// Networks is the network names off NetworkSettings. Docker and Podman
	// (compat and libpod) all key NetworkSettings.Networks by network name; a
	// missing NetworkSettings or a null Networks reads as attached to nothing
	// and yields nil.
	Networks []string
}

// DecodeContainerInspect reads a container inspect body once so every layer
// that narrows on it (owner isolation, visibility) reads it the same way.
func DecodeContainerInspect(body io.Reader) (ContainerInspect, error) {
	var payload struct {
		ID        string   `json:"Id"`
		Name      string   `json:"Name"`
		Names     []string `json:"Names"`
		Image     string   `json:"Image"`
		ImageName string   `json:"ImageName"`
		Config    struct {
			Image  string            `json:"Image"`
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
		NetworkSettings *struct {
			Networks map[string]json.RawMessage `json:"Networks"`
		} `json:"NetworkSettings"`
	}
	if err := json.NewDecoder(body).Decode(&payload); err != nil {
		return ContainerInspect{}, err
	}
	names := payload.Names
	if len(names) == 0 && payload.Name != "" {
		names = []string{payload.Name}
	}
	image := payload.Config.Image
	if image == "" {
		image = payload.ImageName
	}
	if image == "" {
		image = payload.Image
	}
	var networks []string
	if payload.NetworkSettings != nil && len(payload.NetworkSettings.Networks) > 0 {
		networks = make([]string, 0, len(payload.NetworkSettings.Networks))
		for name := range payload.NetworkSettings.Networks {
			networks = append(networks, name)
		}
	}
	return ContainerInspect{
		ID:       payload.ID,
		Labels:   payload.Config.Labels,
		Names:    names,
		Image:    image,
		Networks: networks,
	}, nil
}
