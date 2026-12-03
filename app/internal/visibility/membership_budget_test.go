package visibility

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/lookupbudget"
)

// countingDeps judges every resource visible and counts the container and
// service inspects, which are the membership lookups a response costs. The
// network's own inspect is the request's policy check, not a member lookup.
func countingDeps(calls *atomic.Int64) visibilityDeps {
	return visibilityDeps{
		inspectResource: func(_ context.Context, kind dockerresource.Kind, _ string) (map[string]string, bool, error) {
			if kind == dockerresource.KindContainer || kind == dockerresource.KindService {
				calls.Add(1)
			}
			return map[string]string{"v": "1"}, true, nil
		},
	}
}

var budgetPolicy = Options{VisibleResourceLabels: []string{"v=1"}}

// networkBody names containers c0..c{n-1} and services s0..s{m-1}.
func networkBody(containers, services int) string {
	var cs, ss []string
	for i := range containers {
		cs = append(cs, fmt.Sprintf(`"c%d":{"Name":"c%d"}`, i, i))
	}
	for i := range services {
		ss = append(ss, fmt.Sprintf(`"s%d":{"VIP":"10.0.0.1"}`, i))
	}
	return fmt.Sprintf(`{"Name":"shared","Id":"n1","Containers":{%s},"Services":{%s}}`, strings.Join(cs, ","), strings.Join(ss, ","))
}

func TestNetworkInspectMembershipLookupsStopAtTheBudget(t *testing.T) {
	t.Parallel()
	limit := lookupbudget.DefaultLimit
	if limit != 256 {
		t.Fatalf("default budget = %d, want 256", limit)
	}

	var calls atomic.Int64
	meta := &logging.RequestMeta{}
	rec := serveNetworkRead(t, budgetPolicy, countingDeps(&calls), http.StatusOK, networkBody(200, 56), http.MethodGet, "/networks/shared", meta)
	if rec.Code != http.StatusOK || calls.Load() != 256 {
		t.Fatalf("at the budget: status = %d, calls = %d, want 200 and 256", rec.Code, calls.Load())
	}

	calls.Store(0)
	meta = &logging.RequestMeta{}
	rec = serveNetworkRead(t, budgetPolicy, countingDeps(&calls), http.StatusOK, networkBody(200, 57), http.MethodGet, "/networks/shared", meta)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("over the budget: status = %d, want 502; body %s", rec.Code, rec.Body.String())
	}
	if calls.Load() != 256 {
		t.Fatalf("over the budget: calls = %d, want the 257th lookup never issued", calls.Load())
	}
	if meta.ReasonCode != reasonCodeVisibilityMembershipBudget {
		t.Fatalf("reason code = %q, want %q", meta.ReasonCode, reasonCodeVisibilityMembershipBudget)
	}
	for _, leaked := range []string{`"Containers"`, `"Services"`, "10.0.0.1", `"c0"`} {
		if strings.Contains(rec.Body.String(), leaked) {
			t.Fatalf("overflow wrote part of the buffered body (%s): %s", leaked, rec.Body.String())
		}
	}
	if rec.Header().Get("Etag") != "" {
		t.Fatalf("upstream representation header survived the refusal: %v", rec.Header())
	}
}

func TestNetworkListSharesOneBudgetAcrossItems(t *testing.T) {
	t.Parallel()
	item := func(name, prefix string, n int) string {
		var cs []string
		for i := range n {
			cs = append(cs, fmt.Sprintf(`"%s%d":{}`, prefix, i))
		}
		return fmt.Sprintf(`{"Name":%q,"Containers":{%s}}`, name, strings.Join(cs, ","))
	}

	// 3 x 100 distinct containers is 300 lookups against one budget.
	var calls atomic.Int64
	body := "[" + strings.Join([]string{item("a", "a", 100), item("b", "b", 100), item("c", "c", 100)}, ",") + "]"
	rec := serveNetworkRead(t, budgetPolicy, countingDeps(&calls), http.StatusOK, body, http.MethodGet, "/networks", nil)
	if rec.Code != http.StatusBadGateway || calls.Load() != 256 {
		t.Fatalf("distinct members: status = %d, calls = %d, want 502 and 256", rec.Code, calls.Load())
	}

	// The same 100 containers on every network cost 100 lookups, not 300.
	calls.Store(0)
	body = "[" + strings.Join([]string{item("a", "x", 100), item("b", "x", 100), item("c", "x", 100)}, ",") + "]"
	rec = serveNetworkRead(t, budgetPolicy, countingDeps(&calls), http.StatusOK, body, http.MethodGet, "/networks", nil)
	if rec.Code != http.StatusOK || calls.Load() != 100 {
		t.Fatalf("repeated members: status = %d, calls = %d, want 200 and 100", rec.Code, calls.Load())
	}
}

func TestLibpodNetworkInspectStopsAtTheBudget(t *testing.T) {
	t.Parallel()
	var calls atomic.Int64
	var cs []string
	for i := range 257 {
		cs = append(cs, fmt.Sprintf(`"c%d":{}`, i))
	}
	body := fmt.Sprintf(`{"name":"shared","containers":{%s}}`, strings.Join(cs, ","))
	rec := serveNetworkRead(t, budgetPolicy, countingDeps(&calls), http.StatusOK, body, http.MethodGet, "/libpod/networks/shared/json", nil)
	if rec.Code != http.StatusBadGateway || calls.Load() != 256 {
		t.Fatalf("status = %d, calls = %d, want 502 and 256", rec.Code, calls.Load())
	}
}

func podBody(pods, membersPerPod int, memberID func(pod, member int) string) string {
	var ps []string
	for p := range pods {
		var ms []string
		for m := range membersPerPod {
			ms = append(ms, fmt.Sprintf(`{"Id":%q}`, memberID(p, m)))
		}
		ps = append(ps, fmt.Sprintf(`{"Id":"pod%d","InfraId":"infra","Containers":[%s]}`, p, strings.Join(ms, ",")))
	}
	return "[" + strings.Join(ps, ",") + "]"
}

func TestPodListChargesEachDistinctContainerOnce(t *testing.T) {
	t.Parallel()
	var calls atomic.Int64
	// 300 pods all naming the same infra container and the same 5 members.
	body := podBody(300, 5, func(_, m int) string { return fmt.Sprintf("shared%d", m) })
	rec := serveNetworkRead(t, budgetPolicy, countingDeps(&calls), http.StatusOK, body, http.MethodGet, "/libpod/pods/json", nil)
	if rec.Code != http.StatusOK || calls.Load() != 6 {
		t.Fatalf("status = %d, calls = %d, want 200 and 6 (infra plus 5 members)", rec.Code, calls.Load())
	}
}

func TestPodListSharesOneBudgetAcrossPods(t *testing.T) {
	t.Parallel()
	var calls atomic.Int64
	meta := &logging.RequestMeta{}
	// 26 pods x 10 distinct members plus the shared infra: 261 lookups.
	body := podBody(26, 10, func(p, m int) string { return fmt.Sprintf("p%dm%d", p, m) })
	rec := serveNetworkRead(t, budgetPolicy, countingDeps(&calls), http.StatusOK, body, http.MethodGet, "/libpod/pods/json", meta)
	if rec.Code != http.StatusBadGateway || calls.Load() != 256 {
		t.Fatalf("status = %d, calls = %d, want 502 and 256", rec.Code, calls.Load())
	}
	if meta.ReasonCode != reasonCodeVisibilityMembershipBudget {
		t.Fatalf("reason code = %q, want %q", meta.ReasonCode, reasonCodeVisibilityMembershipBudget)
	}
	if strings.Contains(rec.Body.String(), "pod0") {
		t.Fatalf("overflow wrote part of the buffered pod list: %s", rec.Body.String())
	}

	// 25 pods x 10 distinct members plus the infra is exactly 251, within budget.
	calls.Store(0)
	body = podBody(25, 10, func(p, m int) string { return fmt.Sprintf("p%dm%d", p, m) })
	rec = serveNetworkRead(t, budgetPolicy, countingDeps(&calls), http.StatusOK, body, http.MethodGet, "/libpod/pods/json", nil)
	if rec.Code != http.StatusOK || calls.Load() != 251 {
		t.Fatalf("status = %d, calls = %d, want 200 and 251", rec.Code, calls.Load())
	}
}

// Labels an inner layer already left on the request stand in for the inspect:
// a selector-only policy judges the member from them without a daemon lookup or
// a charge, and a policy that also reads names still dials when no name and image metadata was left.
func TestNetworkMembershipReusesRecordedLabels(t *testing.T) {
	t.Parallel()
	meta := &logging.RequestMeta{}
	var cs []string
	for i := range 300 {
		id := fmt.Sprintf("c%d", i)
		tier := "1"
		if i%2 == 1 {
			tier = "0"
		}
		meta.RecordInspectedLabels(string(dockerresource.KindContainer), id, map[string]string{"v": tier}, true)
		cs = append(cs, fmt.Sprintf(`%q:{}`, id))
	}
	body := fmt.Sprintf(`{"Name":"shared","Containers":{%s}}`, strings.Join(cs, ","))

	var calls atomic.Int64
	rec := serveNetworkRead(t, budgetPolicy, countingDeps(&calls), http.StatusOK, body, http.MethodGet, "/networks/shared", meta)
	if rec.Code != http.StatusOK || calls.Load() != 0 {
		t.Fatalf("status = %d, member lookups = %d, want 200 and none", rec.Code, calls.Load())
	}
	if !strings.Contains(rec.Body.String(), `"c0"`) || strings.Contains(rec.Body.String(), `"c1"`) {
		t.Fatalf("recorded labels were not applied to the members: %.200s", rec.Body.String())
	}

	calls.Store(0)
	withName := Options{VisibleResourceLabels: []string{"v=1"}, NamePatterns: []string{"*"}}
	deps := countingDeps(&calls)
	deps.inspectResourceMeta = func(_ context.Context, _ dockerresource.Kind, _ string) (*resourceMeta, bool, error) {
		calls.Add(1)
		return &resourceMeta{names: []string{"/web"}}, true, nil
	}
	rec = serveNetworkRead(t, withName, deps, http.StatusOK, body, http.MethodGet, "/networks/shared", meta)
	// Labels settle the 150 hidden members; the 150 that pass still need their
	// name from the daemon.
	if rec.Code != http.StatusOK || calls.Load() != 150 {
		t.Fatalf("name axis: status = %d, lookups = %d, want 200 and 150 dials for the names", rec.Code, calls.Load())
	}
}

// networkBodyOf names the containers c0..c{n-1}.
func networkBodyOf(n int) string {
	return networkBody(n, 0)
}

// countingPatternDeps counts every dial the visibility layer makes for the
// name, image and network axes, so a reuse path that dials shows up.
func countingPatternDeps(calls *atomic.Int64) visibilityDeps {
	return visibilityDeps{
		inspectResource: func(_ context.Context, kind dockerresource.Kind, _ string) (map[string]string, bool, error) {
			if kind == dockerresource.KindContainer {
				calls.Add(1)
			}
			return map[string]string{"v": "1"}, true, nil
		},
		inspectResourceMeta: func(_ context.Context, _ dockerresource.Kind, _ string) (*resourceMeta, bool, error) {
			calls.Add(1)
			return &resourceMeta{names: []string{"/dialed"}, image: "dialed:1"}, true, nil
		},
		inspectResourceDetails: func(_ context.Context, _ dockerresource.Kind, _ string) (*resourceDetails, bool, error) {
			calls.Add(1)
			return &resourceDetails{labels: map[string]string{"v": "1"}, meta: &resourceMeta{names: []string{"/dialed"}, image: "dialed:1"}}, true, nil
		},
	}
}

// Name, image and network metadata that owner isolation left on the request
// stand in for the inspect: the axes are judged from the record, nothing is
// dialed and nothing is charged, so 300 members (over the 256 budget) pass.
func TestNetworkMembershipReusesRecordedAttributes(t *testing.T) {
	t.Parallel()
	const members = 300
	body := networkBodyOf(members)

	seed := func() *logging.RequestMeta {
		meta := &logging.RequestMeta{}
		for i := range members {
			id := fmt.Sprintf("c%d", i)
			prefix := "web"
			image := "web:1"
			networks := []string{"front"}
			if i%2 == 1 {
				prefix = "db"
				image = "db:1"
				networks = []string{"back"}
			}
			meta.RecordInspectedLabels(string(dockerresource.KindContainer), id, map[string]string{"v": "1"}, true)
			meta.RecordInspectedAttributes(string(dockerresource.KindContainer), id, logging.InspectedAttributes{
				Names:    []string{fmt.Sprintf("/%s-%d", prefix, i)},
				Image:    image,
				Networks: networks,
			})
		}
		return meta
	}

	tests := []struct {
		name string
		opts Options
	}{
		{"name patterns", Options{NamePatterns: []string{"web-*"}}},
		{"labels and name patterns", Options{VisibleResourceLabels: []string{"v=1"}, NamePatterns: []string{"web-*"}}},
		{"image patterns", Options{ImagePatterns: []string{"web:*"}}},
		{"visible networks", Options{Networks: []string{"front", "shared"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int64
			rec := serveNetworkRead(t, tt.opts, countingPatternDeps(&calls), http.StatusOK, body, http.MethodGet, "/networks/shared", seed())
			if rec.Code != http.StatusOK || calls.Load() != 0 {
				t.Fatalf("status = %d, dials = %d, want 200 and none; body %.200s", rec.Code, calls.Load(), rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), `"c0"`) || !strings.Contains(rec.Body.String(), `"c298"`) {
				t.Fatalf("matching members were dropped: %.200s", rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), `"c1"`) || strings.Contains(rec.Body.String(), `"c299"`) {
				t.Fatalf("non-matching members were kept: %.200s", rec.Body.String())
			}
		})
	}
}

// A member owner isolation found missing stays hidden without a dial.
func TestNetworkMembershipRecordedNotFoundIsHiddenWithoutADial(t *testing.T) {
	t.Parallel()
	meta := &logging.RequestMeta{}
	meta.RecordInspectedLabels(string(dockerresource.KindContainer), "c0", nil, false)

	for name, opts := range map[string]Options{
		"meta path":    {NamePatterns: []string{"*"}},
		"details path": {VisibleResourceLabels: []string{"v=1"}, NamePatterns: []string{"*"}},
	} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int64
			rec := serveNetworkRead(t, opts, countingPatternDeps(&calls), http.StatusOK, networkBodyOf(1), http.MethodGet, "/networks/shared", meta)
			if rec.Code != http.StatusOK || calls.Load() != 0 {
				t.Fatalf("status = %d, dials = %d, want 200 and none", rec.Code, calls.Load())
			}
			if strings.Contains(rec.Body.String(), `"c0"`) {
				t.Fatalf("a member recorded as missing was shown: %s", rec.Body.String())
			}
		})
	}
}

// Labels alone are not a full record: with no attributes left, the pattern axes
// dial and are charged as before.
func TestNetworkMembershipWithoutRecordedAttributesStillDials(t *testing.T) {
	t.Parallel()
	meta := &logging.RequestMeta{}
	for i := range 100 {
		meta.RecordInspectedLabels(string(dockerresource.KindContainer), fmt.Sprintf("c%d", i), map[string]string{"v": "1"}, true)
	}
	var calls atomic.Int64
	opts := Options{VisibleResourceLabels: []string{"v=1"}, NamePatterns: []string{"*"}}
	rec := serveNetworkRead(t, opts, countingPatternDeps(&calls), http.StatusOK, networkBodyOf(100), http.MethodGet, "/networks/shared", meta)
	if rec.Code != http.StatusOK || calls.Load() != 100 {
		t.Fatalf("status = %d, dials = %d, want 200 and 100", rec.Code, calls.Load())
	}
}
