package ownership

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// libpodID is libpodIdentifierOf for one kind, for tables that name a
// classifier per family.
func libpodID(kind route.Kind) func(method, normPath string) (string, bool) {
	return func(method, normPath string) (string, bool) {
		return libpodIdentifierOf(kind, method, normPath)
	}
}

func TestLibpodResourceSCP(t *testing.T) {
	for _, tc := range []struct {
		name      string
		norm      string
		routePath string
		want      libpodTarget
	}{
		{"local", "/libpod/images/scp/app", "/libpod/images/scp/app", libpodTarget{route.KindImage, "app", scpLocal}},
		{"local user", "/libpod/images/scp/u@localhost::app", "/libpod/images/scp/u@localhost::app", libpodTarget{route.KindImage, "app", scpLocal}},
		{"remote", "/libpod/images/scp/u@host::app", "/libpod/images/scp/u@host::app", libpodTarget{route.KindImage, "", scpRemote}},
		{"malformed", "/libpod/images/scp/u@localhost::", "/libpod/images/scp/u@localhost::", libpodTarget{route.KindImage, "", scpMalformed}},
		{"bare route", "/libpod/images/scp", "/libpod/images/scp/", libpodTarget{route.KindImage, "", scpMalformed}},
		{"push of an image named scp/app", "/libpod/images/scp/app/push", "/libpod/images/scp/app/push", libpodTarget{route.KindImage, "scp/app", scpNone}},
		{"escaped slash is no SCP", "/libpod/images/scp/app", "/libpod/images/scp%2Fapp", libpodTarget{route.KindImage, "scp/app", scpNone}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := libpodResource(http.MethodPost, tc.norm, tc.routePath)
			if !ok || got != tc.want {
				t.Fatalf("libpodResource = %+v, %v; want %+v", got, ok, tc.want)
			}
		})
	}
}

func TestPostRouteForAnyMethodLibpod(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		membership   bool
		commit       bool
	}{
		{http.MethodGet, "/libpod/networks/web/connect", true, false},
		{http.MethodDelete, "/libpod/networks/web/disconnect", true, false},
		{http.MethodPut, "/libpod/commit", false, true},
		{http.MethodGet, "/networks/web/connect", false, false},
		{http.MethodGet, "/libpod/networks/web/update", false, false},
		{http.MethodPost, "/libpod/networks/web/connect", true, false},
	} {
		r := &http.Request{Method: tc.method, URL: &url.URL{Path: tc.path}}
		p := postRouteFor(r, tc.path)
		if p.networkMembershipChange() != tc.membership || p.commit() != tc.commit {
			t.Errorf("%s %s: membership=%v commit=%v, want %v %v", tc.method, tc.path, p.networkMembershipChange(), p.commit(), tc.membership, tc.commit)
		}
	}
}
