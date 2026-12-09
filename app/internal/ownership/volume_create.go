package ownership

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/bodycodec"
	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/responsefilter"
)

const volumeCreateForeignResponseReason = "owner policy denied access to volume"

// mutateVolumeCreateOwnershipBody stamps the owner label into a volume create
// and returns the volume the body names, if any.
//
// A create that names a volume which already exists does not fail on either
// engine: the daemon answers with the stored volume, its Labels, Driver and
// Options included (moby volume/service Create returns the existing volume,
// Podman's compat and native handlers do the same). Stamping the body alone
// therefore lets a tenant read another owner's volume metadata by naming it.
// The name goes to the existing-resource check, which passes a name nothing
// holds and denies one another owner or nobody holds. Docker and Podman both
// decode the body's keys case-insensitively, so every case variant of Name is
// collected.
//
// A Swarm cluster volume is created from the same body. Each entry of
// ClusterVolumeSpec.Secrets names a Swarm secret the daemon hands to the CSI
// plugin, so every one is authorized like a secret a service mounts: it must
// resolve and carry this owner's label.
func mutateVolumeCreateOwnershipBody(r *http.Request, labelKey, owner, labelField string) (*ownershipRequestReferences, error) {
	refs := &ownershipRequestReferences{}
	err := mutateJSONBody(r, func(decoded map[string]any) error {
		labels, err := filter.NestedObject(decoded, labelField)
		if err != nil {
			return err
		}
		labels[labelKey] = owner
		for _, name := range filter.FoldedStrings(decoded, "Name") {
			appendEmbeddedOwnershipReference(&refs.existingResources, dockerresource.KindVolume, name, "volume create Name")
			refs.addLockName(dockerresource.KindVolume, name)
		}
		secrets, overflow := collectClusterVolumeSecretReferences(decoded)
		refs.embeddedResources = secrets
		if overflow {
			refs.denyReason = fmt.Sprintf(embeddedReferencesDenyTooMany, "volume create")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return refs, nil
}

// collectClusterVolumeSecretReferences returns the Swarm secrets a volume
// create's ClusterVolumeSpec.Secrets entries name. Docker decodes the body's
// keys case-insensitively, so every case variant of each key is read.
func collectClusterVolumeSecretReferences(decoded map[string]any) ([]embeddedOwnershipReference, bool) {
	collector := &embeddedRefCollector{}
	for _, spec := range filter.FoldedObjects(decoded, "ClusterVolumeSpec") {
		for _, entries := range filter.FoldedArrays(spec, "Secrets") {
			for _, value := range entries {
				entry, ok := value.(map[string]any)
				if !ok {
					continue
				}
				for _, secret := range filter.FoldedStrings(entry, "Secret") {
					collector.add(dockerresource.KindSecret, secret, "volume create ClusterVolumeSpec.Secrets")
				}
			}
		}
	}
	return collector.list, collector.overflow
}

// serveVolumeCreateOwned forwards a volume create and checks the volume it
// returns before any byte reaches the client.
//
// The preflight lookup cannot close the window between it and the daemon's
// create: another owner can create the same name in between, and the daemon
// then answers this request with that volume. The returned Labels are the
// authority, so a success whose owner label is not this proxy's is replaced by
// a refusal and the foreign metadata is dropped unread.
func serveVolumeCreateOwned(logger *slog.Logger, next http.Handler, w http.ResponseWriter, r *http.Request, opts Options) {
	serveCreateResponseOwned(logger, next, w, r, "volume", volumeCreateForeignResponseReason, func(header http.Header, raw []byte) (bool, error) {
		return volumeCreateResponseOwned(header, raw, opts)
	})
}

// serveCreateResponseOwned is the buffer-and-verify core shared by the volume
// and native network create: kind names the resource in log lines, reason is
// the refusal message, and owned decides from the buffered response.
func serveCreateResponseOwned(logger *slog.Logger, next http.Handler, w http.ResponseWriter, r *http.Request, kind, reason string, owned func(http.Header, []byte) (bool, error)) {
	interceptingW := newOwnerFilterWriter(w)
	next.ServeHTTP(interceptingW, r)

	if interceptingW.overflow {
		logger.ErrorContext(r.Context(), "owner "+kind+" create check: upstream response exceeds size limit",
			"limit_bytes", filter.ResponseBodyLimit(), "method", logging.SafeString(r.Method), "path", logging.SafeString(r.URL.Path))
		logging.SetDeniedWithCode(w, r, reasonCodeOwnerResponseTooLarge, filter.ResponseTooLargeMessage(), nil)
		responsefilter.ClearUpstreamRepresentationHeaders(w.Header())
		_ = httpjson.Write(w, http.StatusBadGateway, httpjson.ErrorResponse{Message: filter.ResponseTooLargeMessage(), ReasonCode: logging.ReasonCodeForRequest(w, r)})
		return
	}

	status := interceptingW.statusCode
	if status >= http.StatusOK && status < http.StatusMultipleChoices && status != http.StatusNoContent {
		ok, err := owned(w.Header(), interceptingW.body.Bytes())
		if err != nil {
			logger.ErrorContext(r.Context(), "owner "+kind+" create check failed", "error", logging.SafeString(err.Error()))
			logging.SetDeniedWithCode(w, r, reasonCodeOwnerResponseFilterFail, "owner response filter failed", nil)
			responsefilter.ClearUpstreamRepresentationHeaders(w.Header())
			_ = httpjson.Write(w, http.StatusBadGateway, httpjson.ErrorResponse{Message: "owner response filter failed", ReasonCode: logging.ReasonCodeForRequest(w, r)})
			return
		}
		if !ok {
			if meta := logging.MetaForRequest(w, r); meta.AllowsPassThrough() {
				logging.SetWouldDenyWithCode(w, r, reasonCodeOwnerPolicyDeniedAccess, reason, nil)
			} else {
				logging.SetDeniedWithCode(w, r, reasonCodeOwnerPolicyDeniedAccess, reason, nil)
				responsefilter.ClearUpstreamRepresentationHeaders(w.Header())
				_ = httpjson.Write(w, http.StatusForbidden, httpjson.ErrorResponse{Message: reason, ReasonCode: logging.ReasonCodeForRequest(w, r)})
				return
			}
		}
	}

	// Verbatim: the body was only read, so it keeps the daemon's headers and
	// coding.
	w.WriteHeader(status)
	_, _ = w.Write(interceptingW.body.Bytes())
}

// volumeCreateResponseOwned reports whether a created volume's own Labels carry
// this proxy's owner label. Docker's response is volume.Volume and Podman's
// compat and native responses carry the same Labels key.
func volumeCreateResponseOwned(header http.Header, raw []byte, opts Options) (bool, error) {
	body, err := bodycodec.Bytes(header, raw, filter.ResponseBodyLimit())
	if err != nil {
		return false, err
	}
	var volume struct {
		Labels map[string]string `json:"Labels"`
	}
	if err := json.NewDecoder(strings.NewReader(string(body))).Decode(&volume); err != nil {
		return false, fmt.Errorf("decode volume create response: %w", err)
	}
	return volume.Labels[opts.LabelKey] == opts.Owner, nil
}

const networkCreateForeignResponseReason = "owner policy denied access to network"

// mutateLibpodNetworkCreateOwnershipBody stamps the owner label into a native
// network create and returns the network the body names, if any.
//
// With ignoreIfExists=true, Podman answers a create over an existing network
// with that network and a 200, labels and topology included, so stamping the
// body alone let a tenant read another owner's network by naming it. The name
// goes to the existing-resource check, which passes a name nothing holds and
// denies one another owner or nobody holds. Podman decodes the body's keys
// case-insensitively, so every case variant of name is collected.
func mutateLibpodNetworkCreateOwnershipBody(r *http.Request, labelKey, owner string) (*ownershipRequestReferences, error) {
	refs := &ownershipRequestReferences{}
	err := mutateJSONBody(r, func(decoded map[string]any) error {
		labels, err := filter.NestedObject(decoded, "labels")
		if err != nil {
			return err
		}
		labels[labelKey] = owner
		for _, name := range filter.FoldedStrings(decoded, "name") {
			appendEmbeddedOwnershipReference(&refs.existingResources, dockerresource.KindNetwork, name, "network create name")
			refs.addLockName(dockerresource.KindNetwork, name)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return refs, nil
}

// serveLibpodNetworkCreateOwned forwards a native network create and releases
// the response only when the returned network carries this proxy's owner
// label, closing the window between the preflight lookup and the create.
func serveLibpodNetworkCreateOwned(logger *slog.Logger, next http.Handler, w http.ResponseWriter, r *http.Request, opts Options) {
	serveCreateResponseOwned(logger, next, w, r, "network", networkCreateForeignResponseReason, func(header http.Header, raw []byte) (bool, error) {
		return libpodNetworkCreateResponseOwned(header, raw, opts)
	})
}

// libpodNetworkCreateResponseOwned reports whether the created network's own
// labels carry this proxy's owner label. The native handler answers with
// types.Network, whose labels key is lowercase.
func libpodNetworkCreateResponseOwned(header http.Header, raw []byte, opts Options) (bool, error) {
	body, err := bodycodec.Bytes(header, raw, filter.ResponseBodyLimit())
	if err != nil {
		return false, err
	}
	var network struct {
		Labels map[string]string `json:"labels"`
	}
	if err := json.NewDecoder(strings.NewReader(string(body))).Decode(&network); err != nil {
		return false, fmt.Errorf("decode network create response: %w", err)
	}
	return network.Labels[opts.LabelKey] == opts.Owner, nil
}
