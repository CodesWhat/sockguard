package ownership

import (
	"net/http"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

const (
	imageLoadPath       = "/images/load"
	libpodImageLoadPath = libpodPrefix + "images/load"

	// imageLoadMaxNames bounds the names one load is checked for, the way
	// buildMaxTags bounds a build. An archive's manifest can list far more.
	imageLoadMaxNames = buildMaxTags

	// imageLoadUntaggedName is the placeholder a Docker archive carries for
	// an image with no name.
	imageLoadUntaggedName = "<none>:<none>"

	imageLoadDenyUninspected  = "owner policy denied image load whose archive was not inspected for image names: request_body.image_load reads them"
	imageLoadDenyUnreadable   = "owner policy denied image load of an archive in no format its image names can be read from"
	imageLoadDenyTooManyNames = "owner policy denied image load of an archive with more image names than it can authorize"
	imageLoadDenyConfigUnread = "owner policy denied image load whose image configs could not be read for an owner label: an archive's config is where a client could forge another owner's label"
	imageLoadDenyForeignOwner = "owner policy denied image load of an image labeled as another owner's: the owner label on a loaded image is the requester's own or absent"
	imageLoadDenyLegacyNames  = "owner policy denied image load of an archive with a legacy repositories file and no manifest.json: dockerd before 29 can take image names from that file, and nobody read them"
)

// imageLoadRoute words the refusals of a load's image names. See
// imageDestinationRoute.
var imageLoadRoute = imageDestinationRoute{action: "image load", field: "name"}

// isImageLoadRoutePath reports whether normPath is an image load that carries
// its archive in the body: the Docker-compatible POST /images/load, which
// both engines serve, and Podman's native POST /libpod/images/load.
//
// POST /libpod/local/images/load is not matched. It names an archive by a
// path on the daemon's host, so there is no body for anyone to read a name
// out of, and the filter admits it only under
// insecure_allow_body_blind_writes, which is the operator saying so.
func isImageLoadRoutePath(method, normPath string) bool {
	return method == http.MethodPost && (normPath == imageLoadPath || normPath == libpodImageLoadPath)
}

// imageLoadOwnershipReferences reads the names a load gives its images, for
// the authorization pass. The names are in the archive, which the filter's
// image-load inspector has already spooled and parsed on the way here. It
// leaves what it read on the request metadata, and this reads that instead of
// the body. See logging.ImageLoadRecord.
func imageLoadOwnershipReferences(r *http.Request, normPath string, opts Options) *ownershipRequestReferences {
	var record *logging.ImageLoadRecord
	if meta := logging.Meta(r.Context()); meta != nil {
		record = meta.ImageLoad
	}
	destinations, denyReason := imageLoadDestinations(record, normPath, opts.UpstreamFlavor)
	if denyReason == "" {
		denyReason = imageLoadOwnerLabelDenial(record, opts)
	}
	return &ownershipRequestReferences{imageDestinations: destinations, denyReason: denyReason}
}

// imageLoadOwnerLabelDenial refuses a load whose archive carries an image
// labeled as another owner's. The destination check only covers a name another
// owner holds. A client can also load under a new name an image whose config
// already says owner=victim, and that image then passes the victim's ownership
// checks, so the client has planted content in the victim's namespace. An
// image with no owner label is left to allow_unowned_images, and one labeled
// with the requester's own owner is theirs.
//
// A record the filter read without ownership's label key, or one with a config
// it could not read, is refused: nothing says what the labels are.
func imageLoadOwnerLabelDenial(record *logging.ImageLoadRecord, opts Options) string {
	if record == nil || record.Unreadable {
		return ""
	}
	if record.OwnerLabelKey != opts.LabelKey || record.ConfigsUnreadable {
		return imageLoadDenyConfigUnread
	}
	for _, owner := range record.OwnerLabels {
		if owner != opts.Owner {
			return imageLoadDenyForeignOwner
		}
	}
	return ""
}

// imageLoadDestinations builds the references a load writes from the names
// its archive carries, or returns the reason the request is refused.
//
// A load is the one route where the client supplies everything: the content,
// the names, and the labels, the owner label among them. Both engines point
// each name at the loaded image and off whatever held it. So a client could
// load an archive naming another owner's image and labeled as that owner's:
// the name then resolves to the client's content and still passes every
// ownership check its real owner makes. Confirmed against dockerd 29.5.2.
//
// Where a name lands:
//
//   - dockerd holds it as the archive spells it. The classic store reads
//     manifest.json's RepoTags, and the containerd store reads the name
//     annotation of each index.json entry. The record carries both sets when
//     the archive has both, and each is checked.
//   - Podman completes every name with libimage's NormalizeName, on both
//     routes and for both archive formats, so a name with no registry is
//     stored under localhost/ without a lookup. The native route is checked
//     as stored. The compat route is checked the way a retag there is: as
//     spelled on dockerd, and under both names when the upstream is or may be
//     Podman.
//
// A name with a digest and no tag, name@sha256:..., is a destination too,
// checked as spelled. A containerd-store dockerd writes it as an image record
// of its own and does not compare the digest in the name with the image it
// loaded, so the record moves to the archive's image and the image that was
// held only under that reference loses it: `docker pull name@sha256:...` holds
// an image that way, and afterwards the reference answers "No such image".
// Confirmed against dockerd 29.5.2, where the inspect of name@digest before
// the load answers for the image holding it. Podman keeps a name by digest
// only where the digest is the loaded image's own (containers/image compares
// the two before it copies) and resolves an inspect of one to the image with
// that digest, and moby's classic store refuses to tag by digest at all, so on
// those the check only ever finds the same image or nothing. A name carrying a
// tag and a digest is refused: a containerd-store dockerd records a Docker
// archive's without the tag and an OCI archive's exactly as spelled.
//
// An entry with no name, or the "<none>:<none>" placeholder, names nothing.
//
// Refused: a load whose archive nobody inspected, which is a request that
// reached this layer without passing the filter's inspector; an archive in
// neither format, which request_body.image_load.allow_untagged admits
// unread; more names than imageLoadMaxNames; and every name
// imageDestinationFor refuses.
//
// Also refused, on the Docker-compatible route: an archive with a legacy
// `repositories` file and no manifest.json. moby's classic store, up to 28.x,
// loads such an archive in its pre-1.10 layout and names the images from that
// file, whatever else the archive holds, so the names the record carries are
// not the names that daemon writes: an index.json naming the caller's own
// image passed every check here while the file named another owner's. The
// filter does not parse the file, so there is nothing to authorize, and no
// `docker save` since 1.10 writes an archive of that shape. moby 29.0 removed
// the fallback and a containerd-store dockerd never had it, but which store is
// behind the socket is not visible here. Podman reads no such file, so its
// native route is left alone. See logging.ImageLoadRecord.LegacyNames.
//
// Read from moby 28.5.1 and 29.5.2 and libimage (go.podman.io/common v0.67.1).
func imageLoadDestinations(record *logging.ImageLoadRecord, normPath string, flavor upstreamflavor.Flavor) (*imageDestinationReferences, string) {
	switch {
	case record == nil:
		return nil, imageLoadDenyUninspected
	case record.Unreadable:
		return nil, imageLoadDenyUnreadable
	case record.LegacyNames && !route.IsLibpodPath(normPath):
		return nil, imageLoadDenyLegacyNames
	}
	naming := imageTagNamedAsStored
	if !route.IsLibpodPath(normPath) {
		naming = imageTagNamingFor(flavor)
	}

	refs := &imageDestinationReferences{route: imageLoadRoute}
	names := 0
	for _, name := range record.References {
		if name == "" || name == imageLoadUntaggedName {
			continue
		}
		if names++; names > imageLoadMaxNames {
			return nil, imageLoadDenyTooManyNames
		}
		var (
			dest    imageDestination
			problem imageDestinationProblem
		)
		if repository, digest, digested := strings.Cut(name, "@"); digested {
			dest, problem = imageDigestedDestinationFor(repository, digest, naming)
		} else {
			dest, problem = imageDestinationFor(name, "", naming)
		}
		if problem != imageDestinationReadable {
			return nil, imageLoadRoute.refusal(problem)
		}
		refs.add(dest)
	}
	if len(refs.destinations) == 0 {
		return nil, ""
	}
	return refs, ""
}
