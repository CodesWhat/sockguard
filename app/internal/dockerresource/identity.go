package dockerresource

import (
	"encoding/json"
	"io"
)

// maxIdentityLength bounds an immutable resource ID. Docker and Podman IDs are
// 64 hex characters (images carry a "sha256:" prefix, secrets are shorter).
const maxIdentityLength = 128

// DecodeID reads the top-level immutable ID out of a container, image or secret
// inspect body. Docker spells the field "Id" for containers and images and
// "ID" for secrets; encoding/json matches the key case-insensitively, so one
// tag covers both. Other kinds return "" because nothing pins them.
func DecodeID(body io.Reader, kind Kind) (string, error) {
	switch kind {
	case KindContainer, KindImage, KindSecret:
		var payload struct {
			ID string `json:"Id"`
		}
		if err := json.NewDecoder(body).Decode(&payload); err != nil {
			return "", err
		}
		return payload.ID, nil
	default:
		return "", nil
	}
}

// ValidID reports whether id is safe to splice into a request path as one
// path segment and to hand back to the daemon as an immutable reference. An ID
// that fails this check is treated as "identity could not be established".
func ValidID(id string) bool {
	if id == "" || len(id) > maxIdentityLength {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == ':', c == '_', c == '-', c == '.':
		default:
			return false
		}
	}
	return id != "." && id != ".."
}
