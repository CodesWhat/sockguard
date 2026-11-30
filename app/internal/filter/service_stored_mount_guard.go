package filter

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

type serviceUpdateIntent struct {
	UpdateConfig *struct {
		FailureAction string `json:"FailureAction"`
	} `json:"UpdateConfig"`
}

func (req serviceUpdateIntent) failureActionIsRollback() bool {
	return req.UpdateConfig != nil && strings.EqualFold(strings.TrimSpace(req.UpdateConfig.FailureAction), "rollback")
}

// guardStoredServiceMounts checks the mount portion of the daemon-owned
// rollback spec. For a rollback it returns a request-local guard carrying
// that same snapshot for the existing network and CPU checks.
func (g *resourceLimitGuard) guardStoredServiceMounts(w http.ResponseWriter, r *http.Request, normPath string, policy PolicyConfig) *resourceLimitGuard {
	id, isUpdate := serviceUpdateIdentifier(normPath)
	if !isUpdate {
		return g
	}
	verbosity := policy.DenyResponseVerbosity
	manual, valid := serviceManualRollbackQuery(r)
	if !valid {
		g.denyServiceNetwork(w, r, http.StatusBadRequest, reasonCodeResourceLimitRequestInvalid,
			"service update denied: rollback query parameter must have exactly one value", verbosity)
		return nil
	}
	if !manual {
		body, err := readBoundedBodyUnchecked(r, maxServiceBodyBytes)
		if isBodyTooLargeError(err) {
			g.denyServiceNetwork(w, r, http.StatusRequestEntityTooLarge, reasonCodeRequestBodyTooLarge,
				"service update denied: request body exceeds the inspection limit", verbosity)
			return nil
		}
		if err != nil {
			g.denyServiceNetwork(w, r, http.StatusBadRequest, reasonCodeRequestBodyInspectionFailed,
				"service update denied: request body could not be read", verbosity)
			return nil
		}
		if len(body) == 0 {
			return g
		}
		if rejectAmbiguousBodyKeys(body) != nil {
			g.denyServiceNetwork(w, r, http.StatusBadRequest, reasonCodeRequestBodyAmbiguous,
				ambiguousRequestBodyStaticReason("service update"), verbosity)
			return nil
		}
		var proposed serviceUpdateIntent
		if json.Unmarshal(body, &proposed) != nil {
			g.denyServiceNetwork(w, r, http.StatusBadRequest, reasonCodeRequestBodyInspectionFailed,
				"service update denied: automatic rollback intent could not be inspected", verbosity)
			return nil
		}
		if !proposed.failureActionIsRollback() {
			return g
		}
	}
	version, ok := serviceVersionQuery(r)
	if !ok {
		g.denyServiceNetwork(w, r, http.StatusBadRequest, reasonCodeResourceLimitRequestInvalid,
			"service update denied: a single numeric version query parameter is required", verbosity)
		return nil
	}
	const unavailable = "service update denied: stored rollback mounts could not be verified"
	if g.inspectService == nil {
		g.denyServiceNetwork(w, r, http.StatusBadGateway, reasonCodeRequestBodyInspectionFailed, unavailable, verbosity)
		return nil
	}
	current, found, err := g.inspectService(r.Context(), id)
	if err != nil {
		g.denyServiceNetwork(w, r, http.StatusBadGateway, reasonCodeRequestBodyInspectionFailed, unavailable, verbosity)
		return nil
	}
	if !found {
		g.denyServiceNetwork(w, r, http.StatusNotFound, reasonCodeResourceLimitPolicyStateChanged,
			"service update denied: service no longer exists", verbosity)
		return nil
	}
	if current.Version != version {
		g.denyServiceNetwork(w, r, http.StatusConflict, reasonCodeResourceLimitPolicyStateChanged,
			"service update denied: the service state changed since it was inspected; retry with the current version", verbosity)
		return nil
	}
	stored := current.specMounts
	if manual {
		if !current.HasPreviousSpec {
			g.denyServiceNetwork(w, r, http.StatusConflict, reasonCodeResourceLimitPolicyStateChanged,
				"service update denied: no previous service spec is available", verbosity)
			return nil
		}
		stored = current.previousSpecMounts
	}
	if stored == nil {
		g.denyServiceNetwork(w, r, http.StatusBadGateway, reasonCodeRequestBodyInspectionFailed, unavailable, verbosity)
		return nil
	}
	for _, mount := range stored.Mounts {
		if strings.EqualFold(strings.TrimSpace(mount.Type), "npipe") {
			g.denyServiceNetwork(w, r, http.StatusBadGateway, reasonCodeRequestBodyInspectionFailed, unavailable, verbosity)
			return nil
		}
	}
	mountPolicy := servicePolicy{
		allowedBindMounts: compileHostMountGrants(policy.Service.AllowedBindMounts),
	}
	if mountPolicy.denyMountReason(stored.Mounts) != "" &&
		g.denyServiceNetwork(w, r, http.StatusForbidden, reasonCodeRequestBodyPolicyDenied,
			"service update denied: stored rollback mounts violate the service mount policy", verbosity) {
		return nil
	}

	guard := *g
	guard.inspectService = func(context.Context, string) (ServiceInspectResult, bool, error) {
		return current, true, nil
	}
	return &guard
}
