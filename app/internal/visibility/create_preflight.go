package visibility

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

const (
	reasonCodeVisibilityCreateBody        = "visibility_create_body_unreadable"
	reasonCodeVisibilityCreateBodyTimeout = "visibility_create_body_timeout"
)

// defaultBodyReadTimeout bounds how long the create preflight waits on the
// client for the request body. It mirrors the filter's and ownership's
// inspection deadline.
const defaultBodyReadTimeout = 30 * time.Second

// errCreateBodyTooLarge marks a create body past maxCreatePreflightBodyBytes.
// The body is left readable in full, so a rollout mode that passes the request
// through can forward it intact.
var errCreateBodyTooLarge = fmt.Errorf("create body exceeds %d byte limit", maxCreatePreflightBodyBytes)

// prefixedBody is a request body some of which has already been read: Reader
// gives that part back and then the rest, and Closer closes the original.
type prefixedBody struct {
	io.Reader
	io.Closer
}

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
func handleVisibilityCreatePreflight(logger *slog.Logger, next http.Handler, w http.ResponseWriter, r *http.Request, deps visibilityDeps, policy *compiledPolicy, normPath string, kind dockerresource.Kind, bodyReadTimeout time.Duration) {
	names, err := readCreateNamesBounded(logger, w, r, bodyReadTimeout)
	if err != nil {
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
			const message = "request body read timed out"
			logging.SetDeniedWithCode(w, r, reasonCodeVisibilityCreateBodyTimeout, message, nil)
			_ = httpjson.Write(w, http.StatusRequestTimeout, httpjson.ErrorResponse{Message: message, ReasonCode: logging.ReasonCodeForRequest(w, r)})
			return
		case errors.Is(err, errCreateBodyTooLarge):
			// The daemon reads all of an oversized body and this check cannot,
			// so enforce refuses it. warn and audit record the verdict and
			// forward the whole body, as the filter does for its own cap.
			if meta := logging.MetaForRequest(w, r); meta.AllowsPassThrough() {
				logging.SetWouldDenyWithCode(w, r, reasonCodeVisibilityCreateBody, "visibility policy could not read create body", nil)
				next.ServeHTTP(w, r)
				return
			}
		}
		logger.ErrorContext(r.Context(), "visibility create preflight failed", "error", logging.SafeString(err.Error()), "method", logging.SafeString(r.Method), "path", logging.SafeString(r.URL.Path))
		logging.SetDeniedWithCode(w, r, reasonCodeVisibilityCreateBody, "visibility policy could not read create body", nil)
		_ = httpjson.Write(w, http.StatusBadRequest, httpjson.ErrorResponse{Message: "visibility policy could not read create body", ReasonCode: logging.ReasonCodeForRequest(w, r)})
		return
	}
	for _, name := range names {
		visible, found, err := lookupResourceVisibilityWithPolicy(r.Context(), deps, kind, name, policy)
		if err != nil {
			logger.ErrorContext(r.Context(), "visibility policy lookup failed", "error", logging.SafeString(err.Error()), "method", logging.SafeString(r.Method), "path", logging.SafeString(r.URL.Path))
			logging.SetDeniedWithCode(w, r, reasonCodeVisibilityPolicyLookupFailed, "visibility policy lookup failed", nil)
			_ = httpjson.Write(w, http.StatusBadGateway, httpjson.ErrorResponse{Message: "visibility policy lookup failed", ReasonCode: logging.ReasonCodeForRequest(w, r)})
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
		_ = httpjson.Write(w, http.StatusNotFound, httpjson.ErrorResponse{Message: "resource not found", ReasonCode: logging.ReasonCodeForRequest(w, r)})
		return
	}
	next.ServeHTTP(w, r)
}

// readCreateNamesBounded is readCreateNames under a read deadline, so a client
// that stalls mid-body cannot hold the connection open: the main server sets no
// ReadTimeout. The deadline is cleared as soon as the read ends, because a
// lingering one can cut the proxied request or response short. A writer with no
// deadline support (httptest, custom writers) just reads without one.
func readCreateNamesBounded(logger *slog.Logger, w http.ResponseWriter, r *http.Request, timeout time.Duration) ([]string, error) {
	if timeout <= 0 {
		timeout = defaultBodyReadTimeout
	}
	rc := http.NewResponseController(w)
	if err := rc.SetReadDeadline(time.Now().Add(timeout)); err == nil {
		defer func() {
			if err := rc.SetReadDeadline(time.Time{}); err != nil && logger != nil {
				logger.Error("visibility: failed to clear body read deadline", "error", err)
			}
		}()
	}
	return readCreateNames(r)
}

// readCreateNames reads the create body, restores it for the daemon, and
// returns every string value of a Name key at any letter case. A missing,
// empty or undecodable body names nothing. A body past the cap is
// errCreateBodyTooLarge: the daemon would read all of it, and this check
// cannot. That body is restored whole, what was read plus the unread rest.
func readCreateNames(r *http.Request) ([]string, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	if r.ContentLength > maxCreatePreflightBodyBytes {
		return nil, errCreateBodyTooLarge
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxCreatePreflightBodyBytes+1))
	if err != nil {
		_ = r.Body.Close()
		return nil, fmt.Errorf("read create body: %w", err)
	}
	if int64(len(body)) > maxCreatePreflightBodyBytes {
		r.Body = prefixedBody{Reader: io.MultiReader(bytes.NewReader(body), r.Body), Closer: r.Body}
		return nil, errCreateBodyTooLarge
	}
	if err := r.Body.Close(); err != nil {
		return nil, fmt.Errorf("read create body: %w", err)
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
