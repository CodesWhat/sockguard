package ownership

import (
	"context"
	"net/http"

	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// The ownership middleware authorizes a volume delete or update from an
// inspect made before the request holds the volume's name lock, because the
// executor takes that lock last, just before the proxy (see
// VolumeCreateExecutor.lockVolumeWrite). A request queued behind another
// write to the same name can then be forwarded on a stale answer: owner A's
// second delete passes its check while A's first delete is still running, and
// by the time it holds the lock the name may belong to a volume owner B
// created in between.
//
// So the middleware leaves the check on the request, and the executor runs it
// again once the lock is held and before anything is forwarded. The rerun is
// the same check as the first one, answered by a fresh inspect instead of the
// request's memoized result, so it reports whatever owner the name has now.

type volumeWriteRecheckKey struct{}

type volumeWriteRecheck func(ctx context.Context) (ownershipVerdict, string, error)

func withVolumeWriteRecheck(ctx context.Context, recheck volumeWriteRecheck) context.Context {
	return context.WithValue(ctx, volumeWriteRecheckKey{}, recheck)
}

func volumeWriteRecheckFrom(ctx context.Context) volumeWriteRecheck {
	recheck, _ := ctx.Value(volumeWriteRecheckKey{}).(volumeWriteRecheck)
	return recheck
}

type freshInspectKey struct{}

func withFreshInspect(ctx context.Context) context.Context {
	return context.WithValue(ctx, freshInspectKey{}, true)
}

func freshInspect(ctx context.Context) bool {
	fresh, _ := ctx.Value(freshInspectKey{}).(bool)
	return fresh
}

// isOwnerCheckedVolumeWrite reports whether the request is a volume delete or
// a cluster volume update, the two writes the executor serializes by name.
func isOwnerCheckedVolumeWrite(method, normPath string) bool {
	if method != http.MethodDelete && method != http.MethodPut {
		return false
	}
	if _, ok := volumeIdentifier(method, normPath); ok {
		return true
	}
	if method == http.MethodDelete {
		_, ok := libpodIdentifierOf(route.KindVolume, method, normPath)
		return ok
	}
	return false
}

// recheckVolumeWrite runs the request's recheck, if it has one, now that its
// name lock is held. It reports whether the request may go on, and has
// answered for it when it may not.
func recheckVolumeWrite(w http.ResponseWriter, r *http.Request) bool {
	recheck := volumeWriteRecheckFrom(r.Context())
	if recheck == nil {
		return true
	}
	verdict, reason, err := recheck(withFreshInspect(r.Context()))
	if err != nil {
		logging.SetDeniedWithCode(w, r, reasonCodeOwnerPolicyLookupFailed, "owner policy lookup failed", nil)
		_ = httpjson.Write(w, http.StatusBadGateway, httpjson.ErrorResponse{Message: "owner policy lookup failed", ReasonCode: logging.ReasonCodeForRequest(w, r)})
		return false
	}
	if !verdict.denied() {
		return true
	}
	if logging.MetaForRequest(w, r).AllowsPassThrough() {
		logging.SetWouldDenyWithCode(w, r, reasonCodeOwnerPolicyDeniedAccess, reason, nil)
		return true
	}
	logging.SetDeniedWithCode(w, r, reasonCodeOwnerPolicyDeniedAccess, reason, nil)
	_ = httpjson.Write(w, verdict.denialStatus(), httpjson.ErrorResponse{Message: reason, ReasonCode: logging.ReasonCodeForRequest(w, r)})
	return false
}
