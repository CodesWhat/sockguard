package ownership_test

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/ownership"
	"github.com/codeswhat/sockguard/v3/app/internal/visibility"
)

// membershipDaemon answers inspects the way a daemon does and counts the
// container and service ones, which are the membership lookups a network
// response costs. Everything it serves carries both the owner label and the
// visibility label, so no member is dropped and every lookup is a pass.
type membershipDaemon struct {
	members atomic.Int64
}

func (d *membershipDaemon) RoundTrip(r *http.Request) (*http.Response, error) {
	path := r.URL.Path
	var body string
	switch {
	case strings.HasPrefix(path, "/containers/"):
		d.members.Add(1)
		body = `{"Id":"` + strings.Repeat("a", 64) + `","Name":"/m","Config":{"Labels":{"com.sockguard.owner":"job-1","v":"1"}}}`
	case strings.HasPrefix(path, "/services/"):
		d.members.Add(1)
		body = `{"ID":"svc","Spec":{"Labels":{"com.sockguard.owner":"job-1","v":"1"}}}`
	default:
		body = `{"Name":"shared","Labels":{"com.sockguard.owner":"job-1","v":"1"}}`
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    r,
	}, nil
}

func membershipNetworkBody(containers, services int) string {
	var cs, ss []string
	for i := range containers {
		cs = append(cs, fmt.Sprintf(`"c%d":{"Name":"c%d"}`, i, i))
	}
	for i := range services {
		ss = append(ss, fmt.Sprintf(`"s%d":{"VIP":"10.0.0.1"}`, i))
	}
	return fmt.Sprintf(`{"Name":"shared","Id":"n1","Containers":{%s},"Services":{%s}}`, strings.Join(cs, ","), strings.Join(ss, ","))
}

// serveMembership runs GET /networks/shared through the layers in the order the
// proxy runs them (visibility outside, ownership inside) and reports the
// response, the member lookups the daemon saw, and the request's reason code.
func serveMembership(t *testing.T, withVisibility bool, upstreamBody string) (*httptest.ResponseRecorder, int64, string) {
	t.Helper()
	daemon := &membershipDaemon{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, upstreamBody)
	})
	handler := ownership.MiddlewareWithRoundTripper(daemon, logger, ownership.Options{Owner: "job-1", LabelKey: "com.sockguard.owner"})(upstream)
	if withVisibility {
		handler = visibility.MiddlewareWithRoundTripper(daemon, logger, visibility.Options{VisibleResourceLabels: []string{"v=1"}})(handler)
	}
	meta := &logging.RequestMeta{}
	req := httptest.NewRequest(http.MethodGet, "/networks/shared", nil)
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec, daemon.members.Load(), meta.ReasonCode
}

func TestOwnerNetworkMembershipLookupsStopAtTheBudget(t *testing.T) {
	t.Parallel()

	rec, calls, _ := serveMembership(t, false, membershipNetworkBody(200, 56))
	if rec.Code != http.StatusOK || calls != 256 {
		t.Fatalf("at the budget: status = %d, daemon lookups = %d, want 200 and 256", rec.Code, calls)
	}

	rec, calls, reason := serveMembership(t, false, membershipNetworkBody(200, 57))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("over the budget: status = %d, want 502; body %s", rec.Code, rec.Body.String())
	}
	if calls != 256 {
		t.Fatalf("over the budget: daemon lookups = %d, want the 257th never issued", calls)
	}
	if reason != "owner_membership_lookup_budget_exceeded" {
		t.Fatalf("reason code = %q", reason)
	}
	for _, leaked := range []string{"Containers", "Services", "10.0.0.1", "c0"} {
		if strings.Contains(rec.Body.String(), leaked) {
			t.Fatalf("overflow wrote part of the buffered body (%s): %s", leaked, rec.Body.String())
		}
	}
	if rec.Header().Get("Etag") != "" {
		t.Fatalf("upstream representation header survived: %v", rec.Header())
	}
}

// Owner isolation narrows a network response first and leaves each member's
// labels on the request, so visibility reuses them: a member costs one daemon
// lookup across both layers, and 256 distinct members pass the full chain.
func TestOwnerAndVisibilityShareOneLookupPerMember(t *testing.T) {
	t.Parallel()

	rec, calls, _ := serveMembership(t, true, membershipNetworkBody(200, 56))
	if rec.Code != http.StatusOK || calls != 256 {
		t.Fatalf("256 distinct members: status = %d, daemon lookups = %d, want 200 and 256", rec.Code, calls)
	}
	for _, kept := range []string{`"c0"`, `"c199"`, `"s0"`, `"s55"`} {
		if !strings.Contains(rec.Body.String(), kept) {
			t.Fatalf("member %s was dropped by the full chain: %.200s", kept, rec.Body.String())
		}
	}

	rec, calls, reason := serveMembership(t, true, membershipNetworkBody(200, 57))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("257 distinct members: status = %d, want 502; body %s", rec.Code, rec.Body.String())
	}
	if calls != 256 {
		t.Fatalf("257 distinct members: daemon lookups = %d, want 256 across both layers", calls)
	}
	if reason != "owner_membership_lookup_budget_exceeded" {
		t.Fatalf("reason code = %q, want the layer that ran out", reason)
	}
	if strings.Contains(rec.Body.String(), "Containers") || strings.Contains(rec.Body.String(), "c0") {
		t.Fatalf("overflow wrote part of the buffered body: %s", rec.Body.String())
	}
}
