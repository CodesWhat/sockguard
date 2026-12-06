package ownership_test

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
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
	// name returns the container name for an id; nil keeps "/m".
	name func(id string) string
}

func (d *membershipDaemon) RoundTrip(r *http.Request) (*http.Response, error) {
	path := r.URL.Path
	var body string
	switch {
	case strings.HasPrefix(path, "/containers/"):
		d.members.Add(1)
		name := "/m"
		if d.name != nil {
			id := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/json")
			name = d.name(id)
		}
		body = `{"Id":"` + strings.Repeat("a", 64) + `","Name":"` + name + `","Config":{"Image":"app:1","Labels":{"com.sockguard.owner":"job-1","v":"1"}},"NetworkSettings":{"Networks":{"shared":{}}}}`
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
	var vis *visibility.Options
	if withVisibility {
		vis = &visibility.Options{VisibleResourceLabels: []string{"v=1"}}
	}
	return serveMembershipWith(t, "/networks/shared", vis, &membershipDaemon{}, upstreamBody)
}

// serveMembershipWith is serveMembership for a chosen route, visibility policy
// (nil runs owner isolation alone) and daemon.
func serveMembershipWith(t *testing.T, target string, vis *visibility.Options, daemon *membershipDaemon, upstreamBody string) (*httptest.ResponseRecorder, int64, string) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, upstreamBody)
	})
	handler := ownership.MiddlewareWithRoundTripper(daemon, logger, ownership.Options{Owner: "job-1", LabelKey: "com.sockguard.owner"})(upstream)
	if vis != nil {
		handler = visibility.MiddlewareWithRoundTripper(daemon, logger, *vis)(handler)
	}
	meta := &logging.RequestMeta{}
	req := httptest.NewRequest(http.MethodGet, target, nil)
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
// labels and pattern metadata on the request, so visibility reuses them: a member costs one daemon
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

// Owner isolation leaves each container member's name, image and networks on
// the request next to its labels, so a visibility policy on any of those axes
// reuses the inspect: a member costs one daemon lookup, not two.
func TestOwnerAndPatternVisibilityInspectEachMemberOnce(t *testing.T) {
	t.Parallel()

	policies := []struct {
		name string
		opts visibility.Options
	}{
		{"name patterns", visibility.Options{NamePatterns: []string{"m*"}}},
		{"labels and name patterns", visibility.Options{VisibleResourceLabels: []string{"v=1"}, NamePatterns: []string{"m*"}}},
		{"image patterns", visibility.Options{ImagePatterns: []string{"app:*"}}},
		{"visible networks", visibility.Options{Networks: []string{"shared"}}},
	}
	routes := []struct {
		name   string
		target string
		wrap   bool
	}{
		{"network inspect", "/networks/shared", false},
		{"network list", "/networks", true},
	}
	for _, pol := range policies {
		for _, route := range routes {
			t.Run(pol.name+"/"+route.name, func(t *testing.T) {
				t.Parallel()
				wrap := func(body string) string {
					if route.wrap {
						return "[" + body + "]"
					}
					return body
				}
				opts := pol.opts

				rec, calls, reason := serveMembershipWith(t, route.target, &opts, &membershipDaemon{}, wrap(membershipNetworkBody(256, 0)))
				if rec.Code != http.StatusOK || calls != 256 {
					t.Fatalf("256 members: status = %d, daemon lookups = %d, want 200 and 256; body %.200s", rec.Code, calls, rec.Body.String())
				}
				if reason != "" {
					t.Fatalf("256 members: reason code = %q, want none", reason)
				}
				for _, kept := range []string{`"c0"`, `"c255"`} {
					if !strings.Contains(rec.Body.String(), kept) {
						t.Fatalf("member %s was dropped: %.200s", kept, rec.Body.String())
					}
				}

				rec, calls, reason = serveMembershipWith(t, route.target, &opts, &membershipDaemon{}, wrap(membershipNetworkBody(257, 0)))
				if rec.Code != http.StatusBadGateway {
					t.Fatalf("257 members: status = %d, want 502; body %.200s", rec.Code, rec.Body.String())
				}
				if calls != 256 {
					t.Fatalf("257 members: daemon lookups = %d, want 256", calls)
				}
				if reason != "owner_membership_lookup_budget_exceeded" {
					t.Fatalf("257 members: reason code = %q", reason)
				}
				if strings.Contains(rec.Body.String(), "Containers") || strings.Contains(rec.Body.String(), "c0") {
					t.Fatalf("overflow wrote part of the buffered body: %s", rec.Body.String())
				}
			})
		}
	}
}

// Visibility judges the name owner isolation's own inspect returned, so the
// pattern still narrows the members, and each one is still inspected once.
func TestOwnerAndPatternVisibilityNarrowFromOneInspect(t *testing.T) {
	t.Parallel()

	daemon := &membershipDaemon{name: func(id string) string {
		n := strings.TrimPrefix(id, "c")
		if v, err := strconv.Atoi(n); err == nil && v%2 == 0 {
			return "/keep-" + n
		}
		return "/drop-" + n
	}}
	vis := &visibility.Options{NamePatterns: []string{"keep-*"}}
	rec, calls, _ := serveMembershipWith(t, "/networks/shared", vis, daemon, membershipNetworkBody(200, 0))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body %.200s", rec.Code, rec.Body.String())
	}
	if calls != 200 {
		t.Fatalf("daemon lookups = %d, want 200", calls)
	}
	var network struct {
		Containers map[string]json.RawMessage `json:"Containers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &network); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(network.Containers) != 100 {
		t.Fatalf("kept %d containers, want the 100 even ones", len(network.Containers))
	}
	for id := range network.Containers {
		n, err := strconv.Atoi(strings.TrimPrefix(id, "c"))
		if err != nil || n%2 != 0 {
			t.Fatalf("kept %s, want only even-numbered members", id)
		}
	}
}
