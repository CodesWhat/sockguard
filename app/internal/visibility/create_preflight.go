package visibility

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

const reasonCodeVisibilityCreateBody = "visibility_create_body_unreadable"

// maxCreatePreflightBodyBytes caps the create body read for the existing-name
// check. These payloads are a few KiB, so 1 MiB leaves room and keeps an
// admitted client from making the proxy buffer an unbounded body.
const maxCreatePreflightBodyBytes = 1 << 20

// createPreflightKind maps the create routes that answer an existing name with
// the stored resource, instead of refusing it, to the kind that resource is
// looked up as.
//
// A volume create over an existing name returns the stored volume on both
// engines, Labels, Driver and Options included. Podman's native network create
// does the same when ignoreIfExists is set. So a client whose selectors hide a
// volume or network could read its metadata by creating it again, which the
// GET inspect gate on the same resource would have refused. Docker's own
// network create answers a duplicate name with a conflict, so the compat
// network route carries no such read and is not listed.
func createPreflightKind(normPath string) (dockerresource.Kind, bool) {
	switch normPath {
	case "/volumes/create", libpodPrefix + "volumes/create":
		return dockerresource.KindVolume, true
	case libpodPrefix + "networks/create":
		return dockerresource.KindLibpodNetwork, true
	}
	return "", false
}

// handleVisibilityCreatePreflight refuses a create that names a resource the
// policy hides, before the daemon can answer it with the stored metadata. A
// name nothing holds passes. Docker and Podman both decode the body's keys
// case-insensitively, so every case variant of Name is checked. The daemon's
// own create stays the authority on the body itself, so a body this check
// cannot decode is forwarded for the daemon to refuse.
//
// The lookup and the daemon's create are two requests: another actor can
// create the name between them, and the daemon then answers this request with
// that resource. The window is the same one the ownership create preflight
// carries, and is only reachable by an actor who can create resources the
// caller's policy hides.
func handleVisibilityCreatePreflight(logger *slog.Logger, next http.Handler, w http.ResponseWriter, r *http.Request, deps visibilityDeps, policy *compiledPolicy, normPath string, kind dockerresource.Kind) {
	names, err := readCreateNames(r)
	if err != nil {
		logger.ErrorContext(r.Context(), "visibility create preflight failed", "error", logging.SafeString(err.Error()), "method", logging.SafeString(r.Method), "path", logging.SafeString(r.URL.Path))
		logging.SetDeniedWithCode(w, r, reasonCodeVisibilityCreateBody, "visibility policy could not read create body", nil)
		_ = httpjson.Write(w, http.StatusBadRequest, httpjson.ErrorResponse{Message: "visibility policy could not read create body"})
		return
	}
	for _, name := range names {
		visible, found, err := lookupResourceVisibilityWithPolicy(r.Context(), deps, kind, name, policy)
		if err != nil {
			logger.ErrorContext(r.Context(), "visibility policy lookup failed", "error", logging.SafeString(err.Error()), "method", logging.SafeString(r.Method), "path", logging.SafeString(r.URL.Path))
			logging.SetDeniedWithCode(w, r, reasonCodeVisibilityPolicyLookupFailed, "visibility policy lookup failed", nil)
			_ = httpjson.Write(w, http.StatusBadGateway, httpjson.ErrorResponse{Message: "visibility policy lookup failed"})
			return
		}
		if !found || visible {
			continue
		}
		reason := "visibility policy hid resource"
		if isLibpodVisibilityPath(normPath) {
			reason = "libpod " + reason
		}
		if meta := logging.MetaForRequest(w, r); meta.AllowsPassThrough() {
			logging.SetWouldDenyWithCode(w, r, reasonCodeVisibilityPolicyHidResource, reason, nil)
			continue
		}
		logging.SetDeniedWithCode(w, r, reasonCodeVisibilityPolicyHidResource, reason, nil)
		_ = httpjson.Write(w, http.StatusNotFound, httpjson.ErrorResponse{Message: "resource not found"})
		return
	}
	next.ServeHTTP(w, r)
}

// readCreateNames reads the create body, restores it for the daemon, and
// returns every string value of a Name key at any letter case. A missing,
// empty or undecodable body names nothing. A body past the cap is an error: the
// daemon would read all of it, and this check cannot.
func readCreateNames(r *http.Request) ([]string, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxCreatePreflightBodyBytes+1))
	if closeErr := r.Body.Close(); err == nil && closeErr != nil {
		err = closeErr
	}
	if err != nil {
		return nil, fmt.Errorf("read create body: %w", err)
	}
	if int64(len(body)) > maxCreatePreflightBodyBytes {
		return nil, fmt.Errorf("create body exceeds %d byte limit", maxCreatePreflightBodyBytes)
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, nil
	}
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		return nil, nil
	}
	return filter.FoldedStrings(decoded, "Name"), nil
}
