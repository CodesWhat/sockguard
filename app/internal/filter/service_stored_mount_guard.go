package filter

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/imagetrust"
)

// guardStoredServiceMounts checks the daemon-owned rollback spec against the
// workload rules of the service policy (mounts, capabilities, sysctls, the
// hardening and confinement rails, log driver, registry). For a rollback it returns a request-local guard carrying
// that same snapshot for the existing network, exposure and CPU checks.
func (g *resourceLimitGuard) guardStoredServiceMounts(w http.ResponseWriter, r *http.Request, normPath string, policy PolicyConfig) *resourceLimitGuard {
	id, isUpdate := serviceUpdateIdentifier(normPath)
	if !isUpdate {
		return g
	}
	verbosity := policy.DenyResponseVerbosity
	manual, valid := serviceManualRollbackQuery(r)
	if !valid {
		g.denyServiceGuard(w, r, http.StatusBadRequest, reasonCodeResourceLimitRequestInvalid,
			"service update denied: rollback query parameter must have exactly one value", verbosity)
		return nil
	}
	if !manual {
		body, err := readBoundedBodyUnchecked(r, maxServiceBodyBytes)
		if isBodyTooLargeError(err) {
			g.denyServiceGuard(w, r, http.StatusRequestEntityTooLarge, reasonCodeRequestBodyTooLarge,
				"service update denied: request body exceeds the inspection limit", verbosity)
			return nil
		}
		if err != nil {
			g.denyServiceGuard(w, r, http.StatusBadRequest, reasonCodeRequestBodyInspectionFailed,
				"service update denied: request body could not be read", verbosity)
			return nil
		}
		if len(body) == 0 {
			return g
		}
		if rejectAmbiguousBodyKeys(body) != nil {
			g.denyServiceGuard(w, r, http.StatusBadRequest, reasonCodeRequestBodyAmbiguous,
				ambiguousRequestBodyStaticReason("service update"), verbosity)
			return nil
		}
		var proposed serviceUpdateIntent
		if json.Unmarshal(body, &proposed) != nil {
			g.denyServiceGuard(w, r, http.StatusBadRequest, reasonCodeRequestBodyInspectionFailed,
				"service update denied: automatic rollback intent could not be inspected", verbosity)
			return nil
		}
		if !proposed.failureActionIsRollback() {
			return g
		}
	}
	version, ok := serviceVersionQuery(r)
	if !ok {
		g.denyServiceGuard(w, r, http.StatusBadRequest, reasonCodeResourceLimitRequestInvalid,
			"service update denied: a single numeric version query parameter is required", verbosity)
		return nil
	}
	const unavailable = "service update denied: stored rollback mounts could not be verified"
	if g.inspectService == nil {
		g.denyServiceGuard(w, r, http.StatusBadGateway, reasonCodeRequestBodyInspectionFailed, unavailable, verbosity)
		return nil
	}
	current, found, err := g.inspectService(r.Context(), id)
	if err != nil {
		g.denyServiceGuard(w, r, http.StatusBadGateway, reasonCodeRequestBodyInspectionFailed, unavailable, verbosity)
		return nil
	}
	if !found {
		g.denyServiceGuard(w, r, http.StatusNotFound, reasonCodeResourceLimitPolicyStateChanged,
			"service update denied: service no longer exists", verbosity)
		return nil
	}
	if current.Version != version {
		g.denyServiceGuard(w, r, http.StatusConflict, reasonCodeResourceLimitPolicyStateChanged,
			"service update denied: the service state changed since it was inspected; retry with the current version", verbosity)
		return nil
	}
	stored := current.specStored
	if manual {
		if !current.HasPreviousSpec {
			g.denyServiceGuard(w, r, http.StatusConflict, reasonCodeResourceLimitPolicyStateChanged,
				"service update denied: no previous service spec is available", verbosity)
			return nil
		}
		stored = current.previousSpecStored
	}
	if stored == nil {
		g.denyServiceGuard(w, r, http.StatusBadGateway, reasonCodeRequestBodyInspectionFailed, unavailable, verbosity)
		return nil
	}
	for _, mount := range stored.Container.Mounts {
		if strings.EqualFold(strings.TrimSpace(mount.Type), "npipe") {
			g.denyServiceGuard(w, r, http.StatusBadGateway, reasonCodeRequestBodyInspectionFailed, unavailable, verbosity)
			return nil
		}
	}
	// The daemon re-applies the stored spec whole, so it answers to every
	// workload rule a submitted spec does. Image trust is the one it can't
	// answer here: that needs a live signature lookup bound to the digest the
	// daemon will pull, which a stored tag can't give, and the proxy can't
	// rewrite a stored spec to pin it. Under enforce mode a stored rollback is
	// refused rather than restoring an image nobody verified.
	if imagetrust.Mode(policy.Service.ImageTrust.Mode) == imagetrust.ModeEnforce {
		if g.denyServiceGuard(w, r, http.StatusForbidden, reasonCodeRequestBodyPolicyDenied,
			"service update denied: stored rollback is not supported with image_trust enforce", verbosity) {
			return nil
		}
	}
	storedPolicy := policy.Service
	storedPolicy.ImageTrust = ImageTrustOptions{}
	checker := newServicePolicy(storedPolicy)
	if len(checker.allowedImages) > 0 {
		if g.denyServiceGuard(w, r, http.StatusForbidden, reasonCodeRequestBodyPolicyDenied,
			"service update denied: stored rollback is not supported with allowed_images", verbosity) {
			return nil
		}
	} else if checker.denyContainerSpecReason(stored.Container, stored.LogDriver) != "" &&
		g.denyServiceGuard(w, r, http.StatusForbidden, reasonCodeRequestBodyPolicyDenied,
			"service update denied: stored rollback spec violates the service policy", verbosity) {
		return nil
	}

	guard := *g
	guard.inspectService = func(context.Context, string) (ServiceInspectResult, bool, error) {
		return current, true, nil
	}
	return &guard
}
