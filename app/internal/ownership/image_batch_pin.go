package ownership

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/imageselector"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// image_batch_pin.go binds DELETE /libpod/images/remove to what the owner
// check inspected.
//
// The route takes a list of references, and Podman treats each one by how it
// is spelled. A reference that is an image ID (or a prefix of one) removes the
// image and is refused while the image carries several names. A name or tag
// only untags that name when the image holds others, and removes the image
// when it was the last one. So a tag cannot simply be rewritten to the ID the
// inspect resolved: on a multi-tag image the ID spelling fails where the tag
// spelling untags.
//
// The reference is bound where the two spellings mean the same thing, and
// serialized where they don't:
//
//   - An ID prefix is rewritten to the full ID the inspect returned. Podman
//     already reads it as an ID, so the rewrite changes nothing but how much of
//     the ID is spelled.
//   - A name or tag is forwarded as the client sent it, which keeps the untag
//     semantics. The names it can land on are held in the keyed locks for the
//     whole request (imageBatchRemovalLockKeys), so a retag, pull, commit,
//     build or load through this instance can't move the name between the
//     owner check and the removal. Two inspects of the same name that disagree
//     still refuse the request, as they do for a container pin.
//   - A full ID, a bare digest and a name@digest reference name content, not a
//     movable pointer, and are forwarded unchanged.

// imageBatchRemovalLockKeys returns the image lock keys for every reference of
// a native batch removal that reads as a name or tag, under the names the
// daemon can store it as (imageTagNamedEitherWay), the same keys a retag, pull,
// commit, build or load of that name takes. A reference outside the image
// reference grammar is left out: the daemon's own parser refuses it, so it can
// name nothing a writer could move.
func imageBatchRemovalLockKeys(references []string) []lockKey {
	var keys []lockKey
	seen := make(map[lockKey]struct{})
	for _, reference := range references {
		if isImageContentReference(reference) {
			continue
		}
		dest, problem := imageDestinationFor(reference, "", imageTagNamedEitherWay)
		if problem != imageDestinationReadable {
			continue
		}
		for _, name := range []string{dest.target, dest.storedTarget} {
			if name == "" {
				continue
			}
			key := lockKey{kind: dockerresource.KindImage, name: canonicalImageLockName(name)}
			if _, dup := seen[key]; !dup {
				seen[key] = struct{}{}
				keys = append(keys, key)
			}
		}
	}
	return keys
}

// isImageContentReference reports a reference that names content rather than a
// name that can be moved: a full image ID, a digest, or name@digest.
func isImageContentReference(reference string) bool {
	if strings.Contains(reference, "@") || strings.HasPrefix(reference, "sha256:") || strings.HasPrefix(reference, "sha384:") || strings.HasPrefix(reference, "sha512:") {
		return true
	}
	return len(reference) == 64 && isLowerHex(reference)
}

func isLowerHex(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// pinImageBatchRemoval rewrites the ID-prefix members of an authorized native
// batch removal to the full ID the owner check inspected, and refuses the batch
// when a member's identity cannot be established. It reports whether the
// request may go on. A request whose check inspected nothing (stubbed
// dependencies, an admin scope) has nothing to bind and passes unchanged, and
// so does a batch with no ID prefix, byte for byte.
func pinImageBatchRemoval(logger *slog.Logger, w http.ResponseWriter, r *http.Request, normPath string) bool {
	if r.Method != http.MethodDelete || normPath != libpodPrefix+"images/remove" {
		return true
	}
	query, err := imageselector.Parse(r.URL.RawQuery)
	if err != nil {
		denyIdentityUnavailable(logger, w, r)
		return false
	}
	meta := logging.Meta(r.Context())
	refused, changed := false, false
	rewritten, ok := query.Rewrite("images", func(reference string) (string, bool) {
		id, found, inspected := meta.InspectedIdentity(string(dockerresource.KindImage), reference)
		if !inspected {
			return reference, true
		}
		if !found || !dockerresource.ValidID(id) {
			refused = true
			return "", false
		}
		// The compat inspect spells the ID sha256:<hex>. The native route reads
		// that as a digest, so the rewrite carries the bare hex ID.
		bare := strings.TrimPrefix(id, "sha256:")
		if isImageContentReference(reference) || !isLowerHex(reference) || !isLowerHex(bare) || !strings.HasPrefix(bare, reference) {
			return reference, true
		}
		changed = true
		return bare, true
	})
	if !ok || refused {
		denyIdentityUnavailable(logger, w, r)
		return false
	}
	if changed {
		r.URL.RawQuery = rewritten
	}
	return true
}
