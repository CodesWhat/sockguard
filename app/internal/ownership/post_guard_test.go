package ownership

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Network membership and commit are POST-only body-reading routes. A body-less
// GET or HEAD on the same path must fall through untouched instead of being
// rejected for a missing body.
func TestMutateOwnershipRequestIgnoresNonPostMembershipAndCommit(t *testing.T) {
	t.Parallel()
	paths := []string{
		"/networks/x/connect",
		"/networks/x/disconnect",
		"/commit",
		"/libpod/networks/x/connect",
		"/libpod/networks/x/disconnect",
		"/libpod/commit",
	}
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		for _, path := range paths {
			t.Run(method+" "+path, func(t *testing.T) {
				t.Parallel()
				req := httptest.NewRequest(method, path, nil)
				refs, err := mutateOwnershipRequest(req, path, opts)
				if err != nil {
					t.Fatalf("mutateOwnershipRequest(%s %s) error = %v, want nil", method, path, err)
				}
				if refs != nil {
					t.Fatalf("mutateOwnershipRequest(%s %s) refs = %#v, want nil", method, path, refs)
				}
			})
		}
	}
}
