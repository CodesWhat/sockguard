package visibility

import (
	"log/slog"
	"net/http"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/imageselector"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

const (
	reasonCodeVisibilityResourceMissing = "visibility_resource_missing"
	reasonCodeVisibilityIdentityUnknown = "visibility_identity_unavailable"

	identityUnavailableMessage = "visibility policy could not establish resource identity"
)

// pinTarget names the resource a single-resource read selects: its kind, the
// route prefix in front of the identifier, and the identifier the client sent.
type pinTarget struct {
	kind       dockerresource.Kind
	prefix     string
	identifier string
}

// readPinTarget classifies the reads requestVisibleWithPolicy resolves through
// an immutable-ID-bearing inspect: containers, images and secrets.
func readPinTarget(normPath string) (pinTarget, bool) {
	if identifier, ok := containerReadIdentifier(normPath); ok {
		return pinTarget{dockerresource.KindContainer, "/containers/", identifier}, true
	}
	if identifier, ok := libpodContainerReadIdentifier(normPath); ok {
		return pinTarget{dockerresource.KindContainer, libpodPrefix + "containers/", identifier}, true
	}
	if identifier, ok := imageReadIdentifier(normPath); ok {
		return pinTarget{dockerresource.KindImage, "/images/", identifier}, true
	}
	if identifier, ok := libpodImageReadIdentifier(normPath); ok {
		return pinTarget{dockerresource.KindImage, libpodPrefix + "images/", identifier}, true
	}
	if identifier, ok := secretInspectIdentifier(normPath); ok {
		return pinTarget{dockerresource.KindSecret, "/secrets/", identifier}, true
	}
	if identifier, ok := libpodSecretInspectIdentifier(normPath); ok {
		return pinTarget{dockerresource.KindSecret, libpodPrefix + "secrets/", identifier}, true
	}
	return pinTarget{}, false
}

// pinVisibleRead binds a read the policy just approved to the resource the
// policy inspected. The daemon resolves a name or tag again when it serves the
// request, and a name can be re-pointed at a hidden resource between the two
// lookups, so the forwarded path carries the inspected immutable ID instead.
//
// It reports whether the request may go on. A resource the policy inspected and
// did not find is answered here with the same 404 a hidden resource gets,
// because forwarding the name would let the daemon resolve it to something that
// appeared since. A resource found without a usable ID is refused with a 502.
// A request whose policy ran no inspect (no axis applies to the kind) has
// nothing to bind and passes unchanged.
func pinVisibleRead(logger *slog.Logger, w http.ResponseWriter, r *http.Request, normPath string) bool {
	target, ok := readPinTarget(normPath)
	if !ok {
		return true
	}
	meta := logging.Meta(r.Context())
	id, found, inspected := meta.InspectedIdentity(string(target.kind), target.identifier)
	if !inspected {
		return true
	}
	if !found {
		logging.SetDeniedWithCode(w, r, reasonCodeVisibilityResourceMissing, "visibility policy could not resolve resource", nil)
		_ = httpjson.Write(w, http.StatusNotFound, httpjson.ErrorResponse{Message: "resource not found"})
		return false
	}
	if id == target.identifier {
		return true
	}
	pinned, ok := apipath.PinIdentifier(r.URL.Path, target.prefix, target.identifier, id)
	if !ok || !dockerresource.ValidID(id) {
		logger.ErrorContext(r.Context(), "visibility identity pin failed", "method", logging.SafeString(r.Method), "path", logging.SafeString(r.URL.Path))
		logging.SetDeniedWithCode(w, r, reasonCodeVisibilityIdentityUnknown, identityUnavailableMessage, nil)
		_ = httpjson.Write(w, http.StatusBadGateway, httpjson.ErrorResponse{Message: identityUnavailableMessage})
		return false
	}
	r.URL.Path = pinned
	r.URL.RawPath = ""
	if meta != nil {
		meta.NormPath = filter.NormalizePath(pinned)
	}
	return true
}

// pinImageBatchReferences rewrites the selected references of a native image
// batch (key "references" on export) to the image IDs the policy inspected.
// A reference the policy never inspected, because no image axis applies, has no
// decision to bind and stays as sent. It reports whether the request may go on;
// on false the response is written.
func pinImageBatchReferences(logger *slog.Logger, w http.ResponseWriter, r *http.Request, key string) bool {
	query, err := imageselector.Parse(r.URL.RawQuery)
	if err != nil {
		writeInvalidImageExportQuery(w, r, err)
		return false
	}
	meta := logging.Meta(r.Context())
	missing := false
	rewritten, ok := query.Rewrite(key, func(reference string) (string, bool) {
		id, found, inspected := meta.InspectedIdentity(string(dockerresource.KindImage), reference)
		switch {
		case !inspected:
			return reference, true
		case !found:
			missing = true
			return "", false
		case !dockerresource.ValidID(id):
			return "", false
		}
		return id, true
	})
	if ok {
		r.URL.RawQuery = rewritten
		return true
	}
	if missing {
		logging.SetDeniedWithCode(w, r, reasonCodeVisibilityResourceMissing, "visibility policy could not resolve resource", nil)
		_ = httpjson.Write(w, http.StatusNotFound, httpjson.ErrorResponse{Message: "resource not found"})
		return false
	}
	logger.ErrorContext(r.Context(), "visibility identity pin failed", "method", logging.SafeString(r.Method), "path", logging.SafeString(r.URL.Path))
	logging.SetDeniedWithCode(w, r, reasonCodeVisibilityIdentityUnknown, identityUnavailableMessage, nil)
	_ = httpjson.Write(w, http.StatusBadGateway, httpjson.ErrorResponse{Message: identityUnavailableMessage})
	return false
}
