package responsefilter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// The Engine API reports how many containers use an image or volume across the
// whole daemon, and the containerd image store lists the IDs of those
// containers under each manifest. A policy that scopes a caller to some of the
// daemon's containers keeps the image or volume while dropping the containers,
// so those figures would still describe the containers it hid. They are
// replaced with the API's own "not available" spelling instead of a recount,
// because the proxy sees only the containers the caller may see and a count
// derived from them would be as misleading as the daemon-wide one.

// unavailableUsageCount is the value the Engine API documents for a reference
// count that was not computed: ImageSummary.Containers and
// VolumeUsageData.RefCount are both -1 in that case, and every client already
// handles it.
var unavailableUsageCount = json.RawMessage("-1")

// ScopeImageSummary projects one ImageSummary object (a GET /images/json or
// /system/df image item) for a caller whose container visibility is narrower
// than the daemon's. It replaces Containers with -1 and empties the container
// ID list of every manifest. An item that carries neither is returned as it
// came, byte for byte.
func ScopeImageSummary(raw json.RawMessage) (json.RawMessage, error) {
	return scopeImageObject(raw, true)
}

// ScopeImageInspect is ScopeImageSummary for a GET /images/{name}/json body,
// which has no Containers count but carries the same manifest list.
func ScopeImageInspect(raw []byte) ([]byte, error) {
	return scopeImageObject(raw, false)
}

func scopeImageObject(raw []byte, withCount bool) (json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		// An empty body names nothing to scope.
		return raw, nil
	}
	var item map[string]json.RawMessage
	if err := json.Unmarshal(raw, &item); err != nil {
		return nil, fmt.Errorf("decode image object: %w", err)
	}
	changed := false
	if withCount {
		if value, ok := item["Containers"]; ok && !isJSONNull(value) {
			item["Containers"] = unavailableUsageCount
			changed = true
		}
	}
	if value, ok := item["Manifests"]; ok && !isJSONNull(value) {
		var manifests []map[string]json.RawMessage
		if err := json.Unmarshal(value, &manifests); err != nil {
			return nil, fmt.Errorf("decode image Manifests: %w", err)
		}
		for _, manifest := range manifests {
			data, ok := manifest["ImageData"]
			if !ok || isJSONNull(data) {
				continue
			}
			var imageData map[string]json.RawMessage
			if err := json.Unmarshal(data, &imageData); err != nil {
				return nil, fmt.Errorf("decode image manifest ImageData: %w", err)
			}
			if ids, ok := imageData["Containers"]; ok && !isJSONNull(ids) {
				imageData["Containers"] = json.RawMessage("[]")
				encoded, err := marshalJSONPreservingEscapes(imageData)
				if err != nil {
					return nil, err
				}
				manifest["ImageData"] = encoded
				changed = true
			}
		}
		if changed {
			encoded, err := marshalJSONPreservingEscapes(manifests)
			if err != nil {
				return nil, err
			}
			item["Manifests"] = encoded
		}
	}
	if !changed {
		return bytes.Clone(raw), nil
	}
	return marshalJSONPreservingEscapes(item)
}

// ScopeVolumeSummary projects one Volume object from /system/df, replacing
// UsageData.RefCount, the number of containers using the volume daemon-wide,
// with -1. Size stays: it describes the volume itself.
func ScopeVolumeSummary(raw json.RawMessage) (json.RawMessage, error) {
	var item map[string]json.RawMessage
	if err := json.Unmarshal(raw, &item); err != nil {
		return nil, fmt.Errorf("decode volume object: %w", err)
	}
	value, ok := item["UsageData"]
	if !ok || isJSONNull(value) {
		return bytes.Clone(raw), nil
	}
	var usage map[string]json.RawMessage
	if err := json.Unmarshal(value, &usage); err != nil {
		return nil, fmt.Errorf("decode volume UsageData: %w", err)
	}
	if count, ok := usage["RefCount"]; !ok || isJSONNull(count) {
		return bytes.Clone(raw), nil
	}
	usage["RefCount"] = unavailableUsageCount
	encoded, err := marshalJSONPreservingEscapes(usage)
	if err != nil {
		return nil, err
	}
	item["UsageData"] = encoded
	return marshalJSONPreservingEscapes(item)
}

// IsImageListPath reports whether normPath is the Docker-compat or native
// Podman image list, whose items are ImageSummary objects.
func IsImageListPath(normPath string) bool {
	return normPath == "/images/json" || normPath == LibpodPathPrefix+"/images/json"
}

// IsImageInspectPath reports whether normPath is GET /images/{name}/json on
// either spelling. An image reference may itself contain slashes, so
// everything between the prefix and the final /json counts as the name.
func IsImageInspectPath(normPath string) bool {
	for _, prefix := range [...]string{"/images/", LibpodPathPrefix + "/images/"} {
		if rest, ok := strings.CutPrefix(normPath, prefix); ok {
			if name, ok := strings.CutSuffix(rest, "/json"); ok && name != "" {
				return true
			}
		}
	}
	return false
}

// ScopeImageList applies ScopeImageSummary to every item of a JSON array body.
// An empty body passes; any other body that is not an array of objects is an error.
func ScopeImageList(body []byte) ([]byte, error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return body, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(body, &items); err != nil {
		return nil, fmt.Errorf("decode image list: %w", err)
	}
	if items == nil {
		return nil, fmt.Errorf("decode image list: expected a JSON array")
	}
	for i, item := range items {
		scoped, err := ScopeImageSummary(item)
		if err != nil {
			return nil, err
		}
		items[i] = scoped
	}
	return marshalJSONPreservingEscapes(items)
}

// ImageMetadataProjection returns the body rewrite for an image read whose
// response carries container counts or IDs, and a short name for log lines.
func ImageMetadataProjection(normPath string) (project func([]byte) ([]byte, error), what string, ok bool) {
	switch {
	case IsImageListPath(normPath):
		return ScopeImageList, "image list", true
	case IsImageInspectPath(normPath):
		return ScopeImageInspect, "image inspect", true
	}
	return nil, "", false
}
