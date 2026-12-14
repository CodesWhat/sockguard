package ownership

import (
	"log/slog"
	"net/http"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

const identityUnavailableMessage = "owner policy could not establish resource identity"

// containerPinTarget returns the route prefix and container identifier of a
// per-container route, the shapes allowPathOwnershipRequest authorizes through
// containerIdentifier and libpodIdentifierOf.
func containerPinTarget(method, normPath string) (prefix, identifier string, ok bool) {
	if identifier, ok := containerIdentifier(method, normPath); ok {
		return "/containers/", identifier, true
	}
	if identifier, ok := libpodIdentifierOf(route.KindContainer, method, normPath); ok {
		return libpodPrefix + "containers/", identifier, true
	}
	return "", "", false
}

// removesLinkAlias reports a DELETE that asks for a legacy link to be removed.
// dockerd then resolves the name as a link edge and leaves the container
// alone, so forwarding the container's ID would delete it instead.
func removesLinkAlias(r *http.Request) bool {
	if r.Method != http.MethodDelete {
		return false
	}
	values, err := logging.ParseRequestQuery(r)
	if err != nil {
		return true
	}
	// Docker reads the key case-sensitively, so only the exact lowercase
	// spelling can remove an alias. Any other spelling is ignored by dockerd,
	// which would then delete the container by name; those requests stay pinned.
	// The value goes through the same reader dockerd uses (httputils.BoolValue):
	// "", "0", "no", "false" and "none" are false, anything else is true.
	// Only a value dockerd reads as true keeps the name; every other one is
	// pinned to the inspected ID.
	for _, v := range values["link"] {
		if filter.DockerBoolQueryValue(v) {
			return true
		}
	}
	return false
}

// pinOwnedContainer binds an authorized container request to the container the
// owner check inspected. The daemon resolves a name again when it executes the
// request, and a name can move to another owner's container between the two
// lookups, so the forwarded path carries the inspected immutable ID.
//
// It reports whether the request may go on. A request whose check inspected
// nothing (stubbed dependencies, an admin scope) has nothing to bind and passes
// unchanged. A found container without a usable ID is refused with a 502.
func pinOwnedContainer(logger *slog.Logger, w http.ResponseWriter, r *http.Request, normPath string) bool {
	prefix, identifier, ok := containerPinTarget(r.Method, normPath)
	if !ok {
		return true
	}
	meta := logging.Meta(r.Context())
	id, found, inspected := meta.InspectedIdentity(string(dockerresource.KindContainer), identifier)
	if !inspected || (found && id == identifier) {
		return true
	}
	if removesLinkAlias(r) {
		return true
	}
	pinned, ok := apipath.PinIdentifier(r.URL.Path, prefix, identifier, id)
	if !found || !ok || !dockerresource.ValidID(id) {
		denyIdentityUnavailable(logger, w, r)
		return false
	}
	r.URL.Path = pinned
	r.URL.RawPath = ""
	if meta != nil {
		meta.SetNormPath(r.Method, filter.NormalizePath(pinned))
	}
	return true
}

func denyIdentityUnavailable(logger *slog.Logger, w http.ResponseWriter, r *http.Request) {
	logger.ErrorContext(r.Context(), "owner policy identity pin failed", "method", logging.SafeString(r.Method), "path", logging.SafeString(r.URL.Path))
	logging.SetDeniedWithCode(w, r, reasonCodeOwnerPolicyLookupFailed, identityUnavailableMessage, nil)
	_ = httpjson.Write(w, http.StatusBadGateway, httpjson.ErrorResponse{Message: identityUnavailableMessage, ReasonCode: logging.ReasonCodeForRequest(w, r)})
}
