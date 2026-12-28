package filter

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

const (
	overLimitAppImage   = "ghcr.io/acme/app:1"
	overLimitDebugImage = "ghcr.io/acme/debug:1"

	gib = int64(1) << 30
)

func overLimitNormalConfig() PolicyConfig {
	return PolicyConfig{
		DenyResponseVerbosity: DenyResponseVerbosityVerbose,
		ContainerCreate: ContainerCreateOptions{
			AllowedImages: []string{overLimitAppImage}, AllowedCapabilities: []string{"CHOWN"},
			MaxMemoryBytes: gib, MaxMemorySwapBytes: 2 * gib, MaxPids: 100, MaxNanoCPUs: 1_000_000_000,
		},
		LibpodContainerCreate: LibpodContainerCreateOptions{
			AllowedImages: []string{overLimitAppImage}, AllowedCapabilities: []string{"CHOWN"},
			MaxMemoryBytes: gib, MaxMemorySwapBytes: 2 * gib, MaxPids: 100, MaxNanoCPUs: 1_000_000_000,
		},
	}
}

func overLimitBlock() *OverLimit {
	return &OverLimit{
		AllowedCapabilities: []string{"NET_ADMIN"}, AllowedImages: []string{overLimitDebugImage},
		MaxMemoryBytes: 4 * gib, MaxMemorySwapBytes: 8 * gib, MaxPids: 1000, MaxNanoCPUs: 4_000_000_000,
	}
}

// overLimitRules matches both create routes with an allow or hold rule that
// carries over, which may be nil.
func overLimitRules(t *testing.T, hold bool, over *OverLimit) []*CompiledRule {
	t.Helper()
	rule := Rule{Methods: []string{"POST"}, Action: ActionAllow, Reason: "creates", OverLimit: over}
	if hold {
		rule.Action, rule.Hold = ActionDeny, true
	}
	compat, libpod := rule, rule
	compat.Pattern, compat.Index = "/containers/create", 0
	libpod.Pattern, libpod.Index = "/libpod/containers/create", 1
	return []*CompiledRule{
		mustCompileRule(t, compat),
		mustCompileRule(t, libpod),
		mustCompileRule(t, Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Index: 2}),
	}
}

// createBody is one create request in both dialects. The zero value is inside
// the normal limits.
type createBody struct {
	image                        string
	capability                   string
	memory, swap, pids, nanoCPUs int64
	privileged                   bool
	bind                         string
}

func (b createBody) filled() createBody {
	if b.image == "" {
		b.image = overLimitAppImage
	}
	if b.memory == 0 {
		b.memory = gib / 2
	}
	if b.swap == 0 {
		b.swap = max(gib, b.memory)
	}
	if b.pids == 0 {
		b.pids = 50
	}
	if b.nanoCPUs == 0 {
		b.nanoCPUs = 500_000_000
	}
	return b
}

func (b createBody) docker() string {
	b = b.filled()
	host := fmt.Sprintf(`"Memory":%d,"MemorySwap":%d,"PidsLimit":%d,"NanoCpus":%d`, b.memory, b.swap, b.pids, b.nanoCPUs)
	if b.capability != "" {
		host += fmt.Sprintf(`,"CapAdd":[%q]`, b.capability)
	}
	if b.privileged {
		host += `,"Privileged":true`
	}
	if b.bind != "" {
		host += fmt.Sprintf(`,"Binds":[%q]`, b.bind)
	}
	return fmt.Sprintf(`{"Image":%q,"Cmd":["true"],"HostConfig":{%s}}`, b.image, host)
}

func (b createBody) libpod() string {
	b = b.filled()
	// A quota over a 100ms period is nano CPUs divided by 10,000.
	out := fmt.Sprintf(`{"image":%q,"command":["true"],"systemd":"false","resource_limits":{"memory":{"limit":%d,"swap":%d},"pids":{"limit":%d},"cpu":{"quota":%d,"period":100000}}`,
		b.image, b.memory, b.swap, b.pids, b.nanoCPUs/10_000)
	if b.capability != "" {
		out += fmt.Sprintf(`,"cap_add":[%q]`, b.capability)
	}
	if b.privileged {
		out += `,"privileged":true`
	}
	if b.bind != "" {
		source, destination, _ := strings.Cut(b.bind, ":")
		out += fmt.Sprintf(`,"mounts":[{"type":"bind","source":%q,"destination":%q}]`, source, destination)
	}
	return out + "}"
}

type createRoute struct {
	name string
	path string
	body func(createBody) string
}

var createRoutes = []createRoute{
	{"docker", "/v1.45/containers/create", createBody.docker},
	{"libpod", "/v5.0.0/libpod/containers/create", createBody.libpod},
}

func createRequest(path, body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "@"
	return req
}

func overLimitStamp(o *Options) {
	o.Mutation = MutationOptions{Rules: []MutationRuleOptions{{
		ID: "stamp", Mode: "enforce", Surfaces: []string{mutationSurfaceContainerCreate},
		InjectLabels: &InjectLabelsMutationOptions{Labels: map[string]string{"owner": "sockguard"}},
	}}}
}

func newOverLimitHarness(t *testing.T, hold bool, over *OverLimit, mutate ...func(*holdHarnessConfig)) *holdHarness {
	t.Helper()
	cfg := holdHarnessConfig{
		wait:         10 * time.Millisecond,
		policyConfig: overLimitNormalConfig(),
		rules:        overLimitRules(t, hold, over),
		options:      overLimitStamp,
		perProfile:   16,
		perHour:      200,
	}
	for _, m := range mutate {
		m(&cfg)
	}
	return newHoldHarness(t, cfg)
}

// assertFirstRefusal checks that got is answered exactly as a rule without
// over_limit answers the same request, and that nobody was asked.
func assertFirstRefusal(t *testing.T, got, control holdResult, h *holdHarness) {
	t.Helper()
	if control.status() == http.StatusOK {
		t.Fatalf("control forwarded the request; the case proves nothing")
	}
	if got.status() != control.status() || got.rec.Body.String() != control.rec.Body.String() {
		t.Fatalf("response = %d %s, want the normal refusal %d %s", got.status(), got.rec.Body.String(), control.status(), control.rec.Body.String())
	}
	if got.meta.Decision != control.meta.Decision || got.meta.ReasonCode != control.meta.ReasonCode || got.meta.Reason != control.meta.Reason || got.meta.ApprovalID != "" {
		t.Fatalf("meta = %+v, want %+v", got.meta, control.meta)
	}
	if (got.meta.Mutation == nil) != (control.meta.Mutation == nil) ||
		got.meta.Mutation != nil && !slices.Equal(got.meta.Mutation.Rules, control.meta.Mutation.Rules) {
		t.Fatalf("mutation record = %+v, want %+v", got.meta.Mutation, control.meta.Mutation)
	}
	if asks := h.reg.List(approvals.StatePending); len(asks) != 0 {
		t.Fatalf("an operator was asked: %+v", asks)
	}
	if n := len(h.forwardedRequests()); n != 0 {
		t.Fatalf("forwarded %d requests", n)
	}
}

func TestOverLimitEachKey(t *testing.T) {
	keys := []struct {
		key    string
		over   createBody
		beyond createBody
		line   string
	}{
		{"allowed_capabilities", createBody{capability: "NET_ADMIN"}, createBody{capability: "SYS_ADMIN"}, capabilityLine},
		{"allowed_images", createBody{image: overLimitDebugImage}, createBody{image: "ghcr.io/acme/other:1"}, imageLine},
		{"max_memory_bytes", createBody{memory: 2 * gib, swap: 2 * gib}, createBody{memory: 8 * gib}, memoryLine},
		{"max_memory_swap_bytes", createBody{swap: 4 * gib}, createBody{swap: 16 * gib}, swapLine},
		{"max_pids", createBody{pids: 500}, createBody{pids: 5000}, pidsLine},
		{"max_nano_cpus", createBody{nanoCPUs: 2_000_000_000}, createBody{nanoCPUs: 8_000_000_000}, cpuLine},
	}
	for _, route := range createRoutes {
		for _, hold := range []bool{false, true} {
			for _, key := range keys {
				t.Run(fmt.Sprintf("%s/hold=%t/%s", route.name, hold, key.key), func(t *testing.T) {
					over := route.body(key.over)

					h := newOverLimitHarness(t, hold, overLimitBlock())
					inside := h.do(createRequest(route.path, route.body(createBody{})))
					if hold {
						if inside.reason() != reasonCodeApprovalPending {
							t.Fatalf("inside the limits = %d %s, want a hold", inside.status(), inside.rec.Body.String())
						}
						if ask, err := h.reg.Get(inside.approvalID()); err != nil || ask.Info.OverLimit || slices.Contains(ask.Info.Flags, approvals.FlagOverLimit) {
							t.Fatalf("ask inside the limits = %+v, %v, want no over_limit", ask.Info, err)
						}
					} else if inside.status() != http.StatusOK || len(h.reg.List()) != 0 {
						t.Fatalf("inside the limits = %d %s, want it forwarded without an ask", inside.status(), inside.rec.Body.String())
					}

					h = newOverLimitHarness(t, hold, overLimitBlock())
					first := h.do(createRequest(route.path, over))
					if first.status() != http.StatusForbidden || first.reason() != reasonCodeApprovalPending {
						t.Fatalf("over the limits = %d %s, want a hold", first.status(), first.rec.Body.String())
					}
					ask, err := h.reg.Get(first.approvalID())
					if err != nil {
						t.Fatal(err)
					}
					if !ask.Info.OverLimit || !slices.Contains(ask.Info.Flags, approvals.FlagOverLimit) {
						t.Fatalf("ask info = %+v, want over_limit", ask.Info)
					}
					assertPastLimits(t, ask.Render, key.line)
					if len(h.forwardedRequests()) != 0 {
						t.Fatal("forwarded before approval")
					}

					h.decide(first.approvalID(), true)
					retry := h.do(createRequest(route.path, over))
					if retry.status() != http.StatusOK || retry.meta.ReasonCode != reasonCodeApprovedByOperator {
						t.Fatalf("approved retry = %d %s", retry.status(), retry.rec.Body.String())
					}
					forwarded := h.forwardedRequests()
					if len(forwarded) != 1 {
						t.Fatalf("forwarded %d requests, want 1", len(forwarded))
					}
					got := forwarded[0].Body
					if route.name == "libpod" {
						if got != over {
							t.Fatalf("forwarded %s, want the original %s", got, over)
						}
					} else if strings.Count(got, `"owner":"sockguard"`) != 1 || !jsonContains(t, got, over) {
						t.Fatalf("forwarded %s, want %s with one injected label", got, over)
					}

					beyond := route.body(key.beyond)
					h = newOverLimitHarness(t, hold, overLimitBlock())
					refused := h.do(createRequest(route.path, beyond))
					control := newOverLimitHarness(t, false, nil).do(createRequest(route.path, beyond))
					assertFirstRefusal(t, refused, control, h)
				})
			}
		}
	}
}

// The rendering's line for each key, for the values TestOverLimitEachKey sends.
const (
	capabilityLine = `allowed_capabilities: requests "NET_ADMIN", not in the normal list`
	imageLine      = `allowed_images: requests "ghcr.io/acme/debug:1", not in the normal list`
	memoryLine     = "max_memory_bytes: requests 2147483648, normal limit 1073741824, this rule allows 4294967296"
	swapLine       = "max_memory_swap_bytes: requests 4294967296, normal limit 2147483648, this rule allows 8589934592"
	pidsLine       = "max_pids: requests 500, normal limit 100, this rule allows 1000"
	cpuLine        = "max_nano_cpus: requests 2000000000, normal limit 1000000000, this rule allows 4000000000"
)

// assertPastLimits checks that the rendering's summary lists exactly lines as
// the limits the request is past.
func assertPastLimits(t *testing.T, render []byte, lines ...string) {
	t.Helper()
	summary := string(approvals.Summary(render))
	_, after, ok := strings.Cut(summary, "over limit: the normal limits refuse this request\n  refused: \"")
	if !ok {
		t.Fatalf("no over limit section:\n%s", render)
	}
	_, after, ok = strings.Cut(after, "\n  past the normal limits:\n")
	if !ok {
		t.Fatalf("no list of limits:\n%s", render)
	}
	var got []string
	for line := range strings.SplitSeq(after, "\n") {
		entry, listed := strings.CutPrefix(line, "    ")
		if !listed {
			break
		}
		got = append(got, entry)
	}
	if !slices.Equal(got, lines) {
		t.Errorf("limits = %q, want %q", got, lines)
	}
}

func TestOverLimitListsEveryLimit(t *testing.T) {
	two := createBody{pids: 500, capability: "NET_ADMIN"}
	three := createBody{image: overLimitDebugImage, pids: 500, nanoCPUs: 2_000_000_000}
	six := createBody{
		image: overLimitDebugImage, capability: "cap_net_admin",
		memory: 2 * gib, swap: 4 * gib, pids: 500, nanoCPUs: 2_000_000_000,
	}
	tests := []struct {
		name  string
		body  createBody
		lines []string
	}{
		{"two", two, []string{capabilityLine, pidsLine}},
		{"three", three, []string{imageLine, pidsLine, cpuLine}},
		{"all six", six, []string{capabilityLine, imageLine, memoryLine, swapLine, pidsLine, cpuLine}},
	}
	for _, route := range createRoutes {
		for _, hold := range []bool{false, true} {
			for _, tt := range tests {
				t.Run(fmt.Sprintf("%s/hold=%t/%s", route.name, hold, tt.name), func(t *testing.T) {
					h := newOverLimitHarness(t, hold, overLimitBlock())
					res := h.do(createRequest(route.path, route.body(tt.body)))
					if res.reason() != reasonCodeApprovalPending {
						t.Fatalf("response = %d %s, want a hold", res.status(), res.rec.Body.String())
					}
					ask, err := h.reg.Get(res.approvalID())
					if err != nil {
						t.Fatal(err)
					}
					assertPastLimits(t, ask.Render, tt.lines...)
				})
			}
		}
	}
}

// Docker reads a create with no swap value as memory plus as much swap again.
// Libpod reads it as unlimited swap, which no ceiling passes.
func TestOverLimitUnsetSwapAndOmittedValues(t *testing.T) {
	roomy := func(c *holdHarnessConfig) {
		c.policyConfig.ContainerCreate.MaxMemoryBytes = 2 * gib
		c.policyConfig.LibpodContainerCreate.MaxMemoryBytes = 2 * gib
	}
	h := newOverLimitHarness(t, false, overLimitBlock(), roomy)
	res := h.do(createRequest("/containers/create", `{"Image":"ghcr.io/acme/app:1","HostConfig":{"Memory":1610612736,"PidsLimit":50,"NanoCpus":500000000}}`))
	if res.reason() != reasonCodeApprovalPending {
		t.Fatalf("unset swap = %d %s, want a hold", res.status(), res.rec.Body.String())
	}
	ask, err := h.reg.Get(res.approvalID())
	if err != nil {
		t.Fatal(err)
	}
	assertPastLimits(t, ask.Render, "max_memory_swap_bytes: requests no swap value, so memory plus swap is twice the memory limit, 3221225472, normal limit 2147483648, this rule allows 8589934592")

	// A ceiling refuses a value the create leaves out, and a wider one does too.
	for name, body := range map[string]struct{ path, body string }{
		"no memory":      {"/containers/create", `{"Image":"ghcr.io/acme/app:1","HostConfig":{"PidsLimit":500,"NanoCpus":500000000}}`},
		"no pids":        {"/containers/create", `{"Image":"ghcr.io/acme/app:1","HostConfig":{"Memory":2147483648,"NanoCpus":500000000}}`},
		"no cpu":         {"/containers/create", `{"Image":"ghcr.io/acme/app:1","HostConfig":{"Memory":1073741824,"PidsLimit":500}}`},
		"libpod no swap": {"/libpod/containers/create", `{"image":"ghcr.io/acme/app:1","systemd":"false","resource_limits":{"memory":{"limit":1073741824},"pids":{"limit":500},"cpu":{"quota":50000,"period":100000}}}`},
	} {
		h := newOverLimitHarness(t, false, overLimitBlock(), roomy)
		control := newOverLimitHarness(t, false, nil, roomy)
		t.Run(name, func(t *testing.T) {
			assertFirstRefusal(t, h.do(createRequest(body.path, body.body)), control.do(createRequest(body.path, body.body)), h)
		})
	}
}

// A require_* refusal isn't one of the six keys, even beside a limit the
// request is past.
func TestOverLimitRequiredLimitsNeverAsk(t *testing.T) {
	require := func(c *holdHarnessConfig) { c.policyConfig.ContainerCreate.RequireMemoryLimit = true }
	const body = `{"Image":"ghcr.io/acme/app:1","HostConfig":{"PidsLimit":500,"NanoCpus":500000000}}`
	for _, hold := range []bool{false, true} {
		h := newOverLimitHarness(t, hold, overLimitBlock(), require)
		control := newOverLimitHarness(t, false, nil, require)
		assertFirstRefusal(t, h.do(createRequest("/containers/create", body)), control.do(createRequest("/containers/create", body)), h)
	}
}

func TestOverLimitLongDeclaredListStillAsks(t *testing.T) {
	over := overLimitBlock()
	for i := range 800 {
		over.AllowedImages = append(over.AllowedImages, fmt.Sprintf("ghcr.io/acme/a-rather-long-repository-name/tool-%d:1", i))
	}
	h := newOverLimitHarness(t, false, over)
	res := h.do(createRequest("/containers/create", createBody{image: overLimitDebugImage}.docker()))
	if res.reason() != reasonCodeApprovalPending {
		t.Fatalf("response = %d %s, want a hold", res.status(), res.rec.Body.String())
	}
	ask, err := h.reg.Get(res.approvalID())
	if err != nil {
		t.Fatal(err)
	}
	assertPastLimits(t, ask.Render, imageLine)
}

// jsonContains reports whether every field of want is in got with the same
// value.
func jsonContains(t *testing.T, got, want string) bool {
	t.Helper()
	gotTree, wantTree := decodeTree(t, got), decodeTree(t, want)
	for key, value := range wantTree {
		if fmt.Sprint(gotTree[key]) != fmt.Sprint(value) {
			return false
		}
	}
	return true
}

func decodeTree(t *testing.T, body string) map[string]any {
	t.Helper()
	var tree map[string]any
	decoder := json.NewDecoder(strings.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&tree); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	return tree
}

func TestOverLimitApprovedInsideWaitForwardsOnce(t *testing.T) {
	for _, hold := range []bool{false, true} {
		t.Run(fmt.Sprintf("hold=%t", hold), func(t *testing.T) {
			h := newOverLimitHarness(t, hold, overLimitBlock(), func(c *holdHarnessConfig) { c.wait = 5 * time.Second })
			body := createBody{pids: 500}.docker()
			done := make(chan holdResult, 1)
			go func() { done <- h.do(createRequest("/containers/create", body)) }()
			h.decide(h.waitPendingOrDone(done).ID, true)
			res := <-done
			if res.status() != http.StatusOK {
				t.Fatalf("status = %d %s", res.status(), res.rec.Body.String())
			}
			forwarded := h.forwardedRequests()
			if len(forwarded) != 1 || strings.Count(forwarded[0].Body, `"owner":"sockguard"`) != 1 || forwarded[0].HasGetBody {
				t.Fatalf("forwarded = %+v, want one unreplayable mutated request", forwarded)
			}
		})
	}
}

func TestOverLimitDenialSticks(t *testing.T) {
	for _, hold := range []bool{false, true} {
		t.Run(fmt.Sprintf("hold=%t", hold), func(t *testing.T) {
			h := newOverLimitHarness(t, hold, overLimitBlock())
			body := createBody{capability: "NET_ADMIN"}.docker()
			first := h.do(createRequest("/containers/create", body))
			h.decide(first.approvalID(), false)
			for range 2 {
				res := h.do(createRequest("/containers/create", body))
				if res.status() != http.StatusForbidden || res.reason() != reasonCodeApprovalDenied || res.approvalID() != first.approvalID() {
					t.Fatalf("retry of a denial = %d %s", res.status(), res.rec.Body.String())
				}
			}
			if len(h.forwardedRequests()) != 0 || len(h.reg.List(approvals.StatePending)) != 0 {
				t.Fatal("a denied request was forwarded or asked about again")
			}
		})
	}
}

// An approval covers a request on one side of the normal limits. Two chains
// share a registry and epoch and differ only in where the limit sits, so the
// same request is inside one and over the other.
func TestOverLimitApprovalDoesNotCrossTheLimit(t *testing.T) {
	body := createBody{pids: 500}.docker()
	raised := func(c *holdHarnessConfig) {
		c.policyConfig.ContainerCreate.MaxPids = 1000
	}
	tests := []struct {
		name             string
		askOver, useOver bool
	}{
		{"approved inside, used over", false, true},
		{"approved over, used inside", true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			build := func(over bool, shared *holdHarness) *holdHarness {
				return newOverLimitHarness(t, true, overLimitBlockAbove(2000), func(c *holdHarnessConfig) {
					if !over {
						raised(c)
					}
					if shared != nil {
						c.registry, c.clock = shared.reg, shared.clock
					}
				})
			}
			one := build(tt.askOver, nil)
			two := build(tt.useOver, one)

			first := one.do(createRequest("/containers/create", body))
			one.decide(first.approvalID(), true)
			res := two.do(createRequest("/containers/create", body))
			if res.status() != http.StatusForbidden || res.reason() != reasonCodeApprovalStale {
				t.Fatalf("approval used across the limit = %d %s, want approval_stale", res.status(), res.rec.Body.String())
			}
			if len(two.forwardedRequests()) != 0 || len(one.forwardedRequests()) != 0 {
				t.Fatal("forwarded on an approval for the other side of the limit")
			}
		})
	}
}

func overLimitBlockAbove(pids int64) *OverLimit {
	over := overLimitBlock()
	over.MaxPids = pids
	return over
}

func TestOverLimitUnholdableKeepsFirstRefusal(t *testing.T) {
	over := createBody{pids: 500}.docker()
	padded := strings.Replace(over, `"Cmd":["true"]`, `"Cmd":["`+strings.Repeat("x", 4000)+`"]`, 1)
	longLabel := strings.Replace(over, `"Cmd":["true"]`, `"Labels":{"a":"`+strings.Repeat("x", 600)+`"}`, 1)

	tests := []struct {
		name  string
		body  string
		req   func(*http.Request)
		setup func(*holdHarness)
	}{
		{name: "body over max_body_bytes", body: padded},
		{name: "chunked body over max_body_bytes", body: padded, req: func(r *http.Request) { r.ContentLength = -1 }},
		{name: "encoded body", body: over, req: func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }},
		{name: "declared trailer", body: over, req: func(r *http.Request) { r.Trailer = http.Header{"X-Late": nil} }},
		{name: "not JSON by content type", body: over, req: func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }},
		{name: "connection header strips a header", body: over, req: func(r *http.Request) { r.Header.Set("Connection", "X-Registry-Auth") }},
		{name: "upgrade", body: over, req: func(r *http.Request) { r.Header.Set("Upgrade", "tcp") }},
		{name: "no principal", body: over, setup: func(h *holdHarness) { h.principal.Store("") }},
		{name: "not renderable", body: longLabel},
		{name: "body that fails mid-read", req: func(r *http.Request) {
			r.Body = io.NopCloser(io.MultiReader(strings.NewReader(`{"Ima`), iotest.ErrReader(errors.New("connection reset"))))
			r.ContentLength = -1
		}},
	}
	for _, hold := range []bool{false, true} {
		for _, tt := range tests {
			// A hold rule refuses a request it cannot hold before any
			// inspector runs, the block or not.
			if hold && tt.name != "not renderable" {
				continue
			}
			t.Run(fmt.Sprintf("hold=%t/%s", hold, tt.name), func(t *testing.T) {
				small := func(c *holdHarnessConfig) { c.maxBody = 2048 }
				h := newOverLimitHarness(t, hold, overLimitBlock(), small)
				control := newOverLimitHarness(t, false, nil, small)
				if tt.setup != nil {
					tt.setup(h)
				}
				build := func() *http.Request {
					req := createRequest("/containers/create", tt.body)
					if tt.req != nil {
						tt.req(req)
					}
					return req
				}
				assertFirstRefusal(t, h.do(build()), control.do(build()), h)
			})
		}
		if hold {
			continue
		}
		for _, tt := range tests {
			t.Run("hold rule/"+tt.name, func(t *testing.T) {
				h := newOverLimitHarness(t, true, overLimitBlock(), func(c *holdHarnessConfig) { c.maxBody = 2048 })
				if tt.setup != nil {
					tt.setup(h)
				}
				req := createRequest("/containers/create", tt.body)
				if tt.req != nil {
					tt.req(req)
				}
				res := h.do(req)
				if res.status() != http.StatusForbidden || len(h.forwardedRequests()) != 0 || len(h.reg.List()) != 0 {
					t.Fatalf("unholdable request = %d %s", res.status(), res.rec.Body.String())
				}
			})
		}
	}
}

func TestOverLimitFullQueueAndSpentBudgetKeepFirstRefusal(t *testing.T) {
	tests := []struct {
		name  string
		limit func(*holdHarnessConfig)
	}{
		{"queue full", func(c *holdHarnessConfig) { c.perProfile = 1 }},
		{"rate limited", func(c *holdHarnessConfig) { c.perHour = 1 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newOverLimitHarness(t, false, overLimitBlock(), tt.limit)
			if res := h.do(createRequest("/containers/create", createBody{pids: 500}.docker())); res.reason() != reasonCodeApprovalPending {
				t.Fatalf("first = %d %s", res.status(), res.rec.Body.String())
			}
			next := createBody{pids: 600}.docker()
			got := h.do(createRequest("/containers/create", next))
			control := newOverLimitHarness(t, false, nil).do(createRequest("/containers/create", next))
			if got.status() != control.status() || got.rec.Body.String() != control.rec.Body.String() || got.rec.Header().Get("Retry-After") != "" {
				t.Fatalf("response = %d %s, want the normal refusal %s", got.status(), got.rec.Body.String(), control.rec.Body.String())
			}
			if len(h.reg.List(approvals.StatePending)) != 1 {
				t.Fatal("a second ask was made")
			}
		})
	}
}

// Nothing outside the six keys can be approved, and a failure no limit can
// lift is final.
func TestOverLimitOtherChecksStillRefuse(t *testing.T) {
	over := createBody{pids: 500}
	privileged, bound := over, over
	privileged.privileged = true
	bound.bind = "/etc:/host-etc"
	tests := []struct {
		name string
		body string
	}{
		{"privileged", privileged.docker()},
		{"host bind", bound.docker()},
		{"privileged only", createBody{privileged: true}.docker()},
		{"duplicate keys", `{"Image":"ghcr.io/acme/app:1","image":"ghcr.io/acme/debug:1"}`},
		{"malformed", `{"Image":`},
		{"over the inspector's body limit", `{"Image":"` + strings.Repeat("x", maxContainerCreateBodyBytes) + `"}`},
	}
	for _, hold := range []bool{false, true} {
		for _, tt := range tests {
			t.Run(fmt.Sprintf("hold=%t/%s", hold, tt.name), func(t *testing.T) {
				big := func(c *holdHarnessConfig) { c.maxBody = 2 * maxContainerCreateBodyBytes }
				h := newOverLimitHarness(t, hold, overLimitBlock(), big)
				got := h.do(createRequest("/containers/create", tt.body))
				if hold && (got.reason() == reasonCodeApprovalNotHoldable) {
					// Duplicate and malformed bodies never reach a hold rule's inspectors.
					if len(h.reg.List()) != 0 || len(h.forwardedRequests()) != 0 {
						t.Fatal("asked about or forwarded")
					}
					return
				}
				control := newOverLimitHarness(t, false, nil, big).do(createRequest("/containers/create", tt.body))
				assertFirstRefusal(t, got, control, h)
			})
		}
	}
}

func TestOverLimitImageTrustStillApplies(t *testing.T) {
	// Nothing listens on port 1, so no signature can be fetched.
	const image = "127.0.0.1:1/acme/app:1"
	trusted := func(mode string) func(*holdHarnessConfig) {
		return func(c *holdHarnessConfig) {
			c.policyConfig.ContainerCreate.AllowedImages = []string{image}
			c.policyConfig.ContainerCreate.ImageTrust = ImageTrustOptions{
				Mode:               mode,
				AllowedSigningKeys: []SigningKeyOptions{{PEM: generateTestECDSAPEM(t)}},
				AllowedRegistries:  []string{"127.0.0.1:1"},
				VerifyTimeout:      "2s",
			}
		}
	}
	body := createBody{image: image, capability: "NET_ADMIN"}.docker()

	h := newOverLimitHarness(t, false, overLimitBlock(), trusted("enforce"))
	control := newOverLimitHarness(t, false, nil, trusted("enforce"))
	assertFirstRefusal(t, h.do(createRequest("/containers/create", body)), control.do(createRequest("/containers/create", body)), h)

	// The same request is held once trust only warns, so trust was what
	// refused the wider pass.
	h = newOverLimitHarness(t, false, overLimitBlock(), trusted("warn"))
	if res := h.do(createRequest("/containers/create", body)); res.reason() != reasonCodeApprovalPending {
		t.Fatalf("with trust in warn mode = %d %s, want a hold", res.status(), res.rec.Body.String())
	}
}

func TestOverLimitRolloutModesNeverAsk(t *testing.T) {
	for _, mode := range []string{"warn", "audit"} {
		for _, hold := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/hold=%t", mode, hold), func(t *testing.T) {
				h := newOverLimitHarness(t, hold, overLimitBlock())
				res := h.doWithMeta(createRequest("/containers/create", createBody{pids: 500}.docker()), &logging.RequestMeta{RolloutMode: mode})
				if res.status() != http.StatusOK || res.meta.Decision != logging.DecisionWouldDeny || len(h.reg.List()) != 0 {
					t.Fatalf("%s = %d %+v, want would_deny and no ask", mode, res.status(), res.meta)
				}
			})
		}
	}
}

func TestOverLimitWithApprovalsOffDoesNothing(t *testing.T) {
	body := createBody{pids: 500}.docker()
	off := func(c *holdHarnessConfig) {
		c.options = func(o *Options) {
			overLimitStamp(o)
			o.Approvals = nil
		}
	}
	h := newOverLimitHarness(t, false, overLimitBlock(), off)
	control := newOverLimitHarness(t, false, nil, off)
	assertFirstRefusal(t, h.do(createRequest("/containers/create", body)), control.do(createRequest("/containers/create", body)), h)
}

func TestOverLimitReloadCancels(t *testing.T) {
	h := newOverLimitHarness(t, false, overLimitBlock(), func(c *holdHarnessConfig) { c.wait = 5 * time.Second })
	body := createBody{pids: 500}.docker()
	done := make(chan holdResult, 1)
	go func() { done <- h.do(createRequest("/containers/create", body)) }()
	h.waitPendingOrDone(done)
	epoch := h.reg.ReserveEpoch()
	if err := h.reg.ActivateEpoch(epoch); err != nil {
		t.Fatal(err)
	}
	if res := <-done; res.reason() != reasonCodeApprovalCancelled {
		t.Fatalf("woken request = %d %s", res.status(), res.rec.Body.String())
	}

	// The old chain can't hold anything new, so it answers the normal refusal.
	got := h.do(createRequest("/containers/create", body))
	control := newOverLimitHarness(t, false, nil).do(createRequest("/containers/create", body))
	assertFirstRefusal(t, got, control, h)
}

func TestOverLimitWidenOnlyLoosensWhatIsSet(t *testing.T) {
	over := *overLimitBlock()

	open := over.widen(createLimits{}, true)
	if len(open.images) != 0 || len(open.capabilities) != 0 || open.ceilings != (resourceCeilings{}) {
		t.Fatalf("widening an open profile set a limit: %+v", open)
	}

	base := createLimits{
		images:       newCreateImageAllowlist([]string{overLimitAppImage}),
		capabilities: append(make([]string, 0, 4), "CHOWN"),
		ceilings:     resourceCeilings{memoryBytes: gib, pids: 5000},
	}
	wide := over.widen(base, false)
	if wide.ceilings.pids != 5000 || wide.ceilings.memoryBytes != 4*gib || wide.ceilings.memorySwapBytes != 0 {
		t.Fatalf("ceilings = %+v", wide.ceilings)
	}
	if !slices.Equal(wide.capabilities, []string{"CHOWN", "NET_ADMIN"}) || len(wide.images) != 2 {
		t.Fatalf("lists = %v %v", wide.capabilities, wide.images)
	}
	if len(base.images) != 1 || base.capabilities[:cap(base.capabilities)][1] != "" {
		t.Fatalf("widening wrote into the profile's lists: %v %v", base.images, base.capabilities)
	}
}

func TestRequestedNanoCPUs(t *testing.T) {
	for _, tt := range []struct {
		res  resIntent
		want int64
	}{
		{resIntent{NanoCPUs: 7}, 7},
		{resIntent{CPUQuota: 200_000}, 2_000_000_000},
		{resIntent{CPUQuota: 1, CPUPeriod: 3}, 333_333_334},
		{resIntent{CPUQuota: 50_000, CPUPeriod: 100_000, NanoCPUs: 900_000_000}, 900_000_000},
		{resIntent{CPUQuota: 1, CPUPeriod: -1, NanoCPUs: 5}, 5},
		{resIntent{CPUQuota: math.MaxInt64, CPUPeriod: 1}, math.MaxInt64},
		{resIntent{CPUQuota: math.MaxInt64, CPUPeriod: 500_000_000}, math.MaxInt64},
	} {
		if got := requestedNanoCPUs(&tt.res); got != tt.want {
			t.Errorf("requestedNanoCPUs(%+v) = %d, want %d", tt.res, got, tt.want)
		}
	}
	if got := twice(math.MaxInt64); got != math.MaxInt64 {
		t.Errorf("twice(max) = %d", got)
	}
}

func TestOverLimitRuleCompileAndAttribution(t *testing.T) {
	if _, err := CompileRule(Rule{Methods: []string{"POST"}, Pattern: "/containers/create", Action: ActionDeny, OverLimit: overLimitBlock()}); err == nil {
		t.Fatal("over_limit compiled on a deny rule")
	}
	rules := overLimitRules(t, false, overLimitBlock())
	compiled := func() map[int]*overLimitPolicy {
		base, creates := compileRuntimePolicyParts(rules, overLimitNormalConfig(), newMutationEngine(MutationOptions{}))
		return compileOverLimitPolicies(base, creates, overLimitNormalConfig())
	}
	if got := compiled(); len(got) != 2 {
		t.Fatalf("policies = %d, want 2", len(got))
	}
	rules[1].Index = 0
	if got := compiled(); len(got) != 0 {
		t.Fatalf("policies = %d for an index two rules share, want 0", len(got))
	}
}

// FuzzOverLimitForwardsNothingUnapproved checks that with no approval given,
// an allow rule with over_limit forwards only what it forwards without the
// block, byte for byte.
func FuzzOverLimitForwardsNothingUnapproved(f *testing.F) {
	for _, b := range []createBody{{}, {pids: 500}, {capability: "NET_ADMIN"}, {image: overLimitDebugImage}, {privileged: true}} {
		f.Add(b.docker(), false, false, "")
		f.Add(b.libpod(), true, true, "")
	}
	f.Add(`{"Image":`, false, false, "gzip")

	small := func(c *holdHarnessConfig) { c.maxBody, c.wait, c.perHour = 4096, 0, 1<<30 }
	f.Fuzz(func(t *testing.T, body string, libpod, chunked bool, encoding string) {
		path := createRoutes[0].path
		if libpod {
			path = createRoutes[1].path
		}
		send := func(h *holdHarness) (holdResult, []forwardedRequest) {
			req := createRequest(path, body)
			if chunked {
				req.ContentLength = -1
			}
			if encoding != "" {
				req.Header.Set("Content-Encoding", encoding)
			}
			res := h.do(req)
			return res, h.forwardedRequests()
		}
		with, forwardedWith := send(newOverLimitHarness(t, false, overLimitBlock(), small))
		without, forwardedWithout := send(newOverLimitHarness(t, false, nil, small))

		if len(forwardedWith) != len(forwardedWithout) || len(forwardedWith) == 1 && forwardedWith[0].Body != forwardedWithout[0].Body {
			t.Fatalf("forwarded %+v with the block, %+v without", forwardedWith, forwardedWithout)
		}
		if with.reason() != reasonCodeApprovalPending &&
			(with.status() != without.status() || with.rec.Body.String() != without.rec.Body.String()) {
			t.Fatalf("answered %d %s with the block, %d %s without", with.status(), with.rec.Body.String(), without.status(), without.rec.Body.String())
		}
	})
}
