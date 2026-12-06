package ownership

import (
	"bytes"
	"context"
	"encoding/json"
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
// serialized or refused where they don't:
//
//   - An ID prefix is rewritten to the full ID the inspect returned. Podman
//     already reads it as an ID, so the rewrite changes nothing but how much of
//     the ID is spelled.
//   - A registry-qualified name or tag is forwarded as the client sent it,
//     which keeps the untag semantics. The names it can land on are held in the
//     keyed locks for the whole request (imageBatchRemovalLockKeys), so a
//     retag, pull, commit, build or load through this instance can't move the
//     name between the owner check and the removal. Two inspects of the same
//     name that disagree still refuse the request, as they do for a container
//     pin.
//   - A short name (no registry) is resolved by Podman through a search: a
//     registries.conf alias, localhost/, the unqualified-search registries,
//     docker.io, a short ID, and finally a suffix match over every repo tag in
//     the store. The locks only stop writers that take the same name keys, so
//     they don't stop the caller from removing its own first match and having
//     the next lookup of the short name land on another owner's image. A short
//     name is therefore bound to the exact stored name the inspect proved it
//     resolved to (localhost/<name> or docker.io/<name>), which untags or
//     deletes exactly what the short spelling did, and refused when it cannot
//     be bound to one (bindImageBatchRemovalName).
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
// name that can be moved: a full image ID, a digest, or name@digest. A
// sha384: or sha512: spelling is not one: Podman reads it as a repository named
// sha384 or sha512, so it takes the name rules.
func isImageContentReference(reference string) bool {
	if strings.Contains(reference, "@") || strings.HasPrefix(reference, "sha256:") {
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

// imageBatchInspect is what one inspect of a batch member returned that the
// name binding needs: the image ID and the names the image carries.
type imageBatchInspect struct {
	id       string
	repoTags []string
}

// imageBatchInspects collects the inspects of one native batch removal, by the
// reference the member was inspected under. It is request scoped and written
// only from the owner check, which inspects the members one after another.
type imageBatchInspects struct {
	byReference map[string]imageBatchInspect
}

type imageBatchInspectsKey struct{}

func withImageBatchInspects(ctx context.Context) (context.Context, *imageBatchInspects) {
	sink := &imageBatchInspects{byReference: make(map[string]imageBatchInspect)}
	return context.WithValue(ctx, imageBatchInspectsKey{}, sink), sink
}

func imageBatchInspectsFrom(ctx context.Context) *imageBatchInspects {
	sink, _ := ctx.Value(imageBatchInspectsKey{}).(*imageBatchInspects)
	return sink
}

// record keeps the ID and names an inspect body carries. A body that does not
// decode records an empty entry, which binds nothing.
func (s *imageBatchInspects) record(identifier string, body []byte) {
	var payload struct {
		ID       string   `json:"Id"`
		RepoTags []string `json:"RepoTags"`
	}
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&payload); err != nil {
		s.byReference[identifier] = imageBatchInspect{}
		return
	}
	s.byReference[identifier] = imageBatchInspect{id: payload.ID, repoTags: payload.RepoTags}
}

// imageBatchDenyUnboundName is the refusal for a short name that cannot be
// bound to one stored name of the image the owner check inspected.
const imageBatchDenyUnboundName = "owner policy denied image batch removal by a short name that does not bind to one stored name of the inspected image: spell the registry (localhost/<name>:<tag>) or use the image ID"

// bindImageBatchRemovalName decides what a batch member is forwarded as, given
// the inspect the owner check made of it. A non-empty bound is the name to send
// instead of the reference. A non-empty deny refuses the whole batch. Both
// empty leaves the member to the other rules: content references, registry
// qualified names and ID prefixes.
//
// A short name goes to the one of localhost/<name> and docker.io/<name> the
// inspected image carries. Podman's own order (aliases and search registries
// first) is not visible from here, so an image carrying both is refused, and so
// is a short name the image reached through anything but those two names.
// Names are checked before ID prefixes, the order Podman resolves in.
func bindImageBatchRemovalName(reference string, inspected imageBatchInspect) (bound, deny string) {
	if isImageContentReference(reference) {
		return "", ""
	}
	dest, problem := imageDestinationFor(reference, "", imageTagNamedEitherWay)
	if problem == imageDestinationReadable {
		if dest.storedTarget == "" {
			return "", ""
		}
		stored := canonicalImageLockName(dest.storedTarget)
		hub := canonicalImageLockName(dest.target)
		hasStored, hasHub := false, false
		for _, tag := range inspected.repoTags {
			switch canonicalImageLockName(tag) {
			case stored:
				hasStored = true
			case hub:
				hasHub = true
			}
		}
		switch {
		case hasStored && hasHub:
			return "", imageBatchDenyUnboundName
		case hasStored:
			return stored, ""
		case hasHub:
			return hub, ""
		}
	}
	if isLowerHex(reference) && strings.HasPrefix(strings.TrimPrefix(inspected.id, "sha256:"), reference) {
		return "", ""
	}
	return "", imageBatchDenyUnboundName
}

// pinImageBatchRemoval rewrites the ID-prefix members of an authorized native
// batch removal to the full ID the owner check inspected, swaps each short
// name for the stored name batch.boundNames bound it to, and refuses the batch
// when a member's identity cannot be established. It reports whether the
// request may go on. A request whose check inspected nothing (stubbed
// dependencies, an admin scope) has nothing to bind and passes unchanged, and
// so does a batch with nothing to rewrite, byte for byte. A nil batch binds no
// names.
func pinImageBatchRemoval(logger *slog.Logger, w http.ResponseWriter, r *http.Request, normPath string, batch *imageBatchOwnershipReferences) bool {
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
		if inspected && (!found || !dockerresource.ValidID(id)) {
			refused = true
			return "", false
		}
		if bound, ok := batch.boundName(reference); ok {
			changed = true
			return bound, true
		}
		if !inspected {
			return reference, true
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
