package filter

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// holdClock is the registry's clock in these tests, so ask and grant expiry
// is driven by hand. The wait inside the filter is a context timeout and runs
// on the real clock, so the tests keep it short.
type holdClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *holdClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *holdClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type forwardedRequest struct {
	Method string
	Path   string
	Query  string
	Body   string
	Header http.Header
	// HasGetBody reports whether the forwarded request could be replayed by the
	// transport.
	HasGetBody bool
}

type holdHarness struct {
	t     *testing.T
	reg   *approvals.Registry
	clock *holdClock
	opts  *ApprovalOptions

	handler http.Handler

	mu        sync.Mutex
	forwarded []forwardedRequest
	nextCalls atomic.Int64
	// downstream, when set, answers instead of the 200 the stub gives.
	downstream func(w http.ResponseWriter, r *http.Request)

	principal atomic.Value
	profile   atomic.Value
	upstream  atomic.Int64
	observed  sync.Map
}

type holdHarnessConfig struct {
	wait         time.Duration
	maxBody      int64
	perProfile   int
	perHour      int
	policyConfig PolicyConfig
	options      func(*Options)
	epoch        uint64
	registry     *approvals.Registry
	clock        *holdClock
	// rules replaces the default rule set, and observer sees registry events.
	rules    []*CompiledRule
	observer func(approvals.Event)
	// logger replaces the discarding logger the middleware gets.
	logger *slog.Logger
}

func newHoldHarness(t *testing.T, cfg holdHarnessConfig) *holdHarness {
	t.Helper()
	h := &holdHarness{t: t, clock: cfg.clock}
	if h.clock == nil {
		h.clock = &holdClock{t: time.Unix(1_700_000_000, 0)}
	}
	h.principal.Store("unix:uid=1000;gid=1000")
	h.profile.Store("")

	if cfg.perProfile == 0 {
		cfg.perProfile = 4
	}
	if cfg.perHour == 0 {
		cfg.perHour = 20
	}
	if cfg.maxBody == 0 {
		cfg.maxBody = 64 << 10
	}

	reg := cfg.registry
	if reg == nil {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			t.Fatal(err)
		}
		var err error
		reg, err = approvals.New(approvals.Config{
			AskTTL:               10 * time.Minute,
			GrantTTL:             10 * time.Minute,
			MaxPendingPerProfile: cfg.perProfile,
			MaxNewPerHour:        cfg.perHour,
			Key:                  key,
			Clock:                h.clock,
			JanitorInterval:      -1,
			Observer:             cfg.observer,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(reg.Close)
	}
	h.reg = reg
	epoch := cfg.epoch
	if epoch == 0 {
		epoch = reg.Epoch()
	}

	h.opts = &ApprovalOptions{
		Registry:     reg,
		Epoch:        epoch,
		Wait:         cfg.wait,
		GrantTTL:     10 * time.Minute,
		MaxBodyBytes: cfg.maxBody,
		Principal: func(*http.Request) (string, error) {
			p, _ := h.principal.Load().(string)
			if p == "" {
				return "", errors.New("no principal")
			}
			return p, nil
		},
		IsStreaming: func(_ http.ResponseWriter, r *http.Request) bool {
			return strings.HasSuffix(r.URL.Path, "/events")
		},
		UpstreamIndex: func(*http.Request) int { return int(h.upstream.Load()) },
		Gates:         []string{"request_body", "ownership"},
		Observe: func(profile, outcome string) {
			h.observed.Store(profile+"/"+outcome, true)
		},
	}

	rules := []*CompiledRule{
		mustCompileRule(t, Rule{Methods: []string{"POST"}, Pattern: "/containers/create", Action: ActionDeny, Hold: true, Reason: "creates need sign-off", Index: 0}),
		mustCompileRule(t, Rule{Methods: []string{"POST"}, Pattern: "/images/create", Action: ActionDeny, Hold: true, Index: 1}),
		mustCompileRule(t, Rule{Methods: []string{"GET"}, Pattern: "/events", Action: ActionDeny, Hold: true, Index: 2}),
		mustCompileRule(t, Rule{Methods: []string{"POST"}, Pattern: "/containers/*/attach", Action: ActionDeny, Hold: true, Index: 3}),
		mustCompileRule(t, Rule{Methods: []string{"POST"}, Pattern: "/build", Action: ActionDeny, Hold: true, Index: 4}),
		mustCompileRule(t, Rule{Methods: []string{"POST"}, Pattern: "/containers/*/exec", Action: ActionDeny, Hold: true, Index: 5}),
		mustCompileRule(t, Rule{Methods: []string{"GET"}, Pattern: "/**", Action: ActionAllow, Index: 6}),
		mustCompileRule(t, Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Index: 7}),
	}

	if cfg.rules != nil {
		rules = cfg.rules
	}
	opts := Options{
		PolicyConfig: cfg.policyConfig,
		Approvals:    h.opts,
		Profiles: map[string]Policy{
			"a": {Rules: rules, PolicyConfig: cfg.policyConfig},
			"b": {Rules: rules, PolicyConfig: cfg.policyConfig},
		},
		ResolveProfile: func(*http.Request) (string, bool) {
			p, _ := h.profile.Load().(string)
			return p, p != ""
		},
	}
	if cfg.options != nil {
		cfg.options(&opts)
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.nextCalls.Add(1)
		body, _ := io.ReadAll(r.Body)
		h.mu.Lock()
		h.forwarded = append(h.forwarded, forwardedRequest{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Body: string(body), Header: r.Header.Clone(), HasGetBody: r.GetBody != nil})
		h.mu.Unlock()
		if h.downstream != nil {
			h.downstream(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"Id":"abc"}`))
	})
	logger := cfg.logger
	if logger == nil {
		logger = testLogger()
	}
	h.handler = MiddlewareWithOptions(rules, logger, opts)(next)
	return h
}

func (h *holdHarness) forwardedRequests() []forwardedRequest {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]forwardedRequest(nil), h.forwarded...)
}

type holdResult struct {
	rec  *httptest.ResponseRecorder
	meta *logging.RequestMeta
}

func (r holdResult) status() int { return r.rec.Code }

func (r holdResult) reason() string {
	var body struct {
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(r.rec.Body.Bytes(), &body)
	return body.Reason
}

func (r holdResult) approvalID() string {
	var body struct {
		Approval struct {
			ID string `json:"id"`
		} `json:"approval"`
	}
	_ = json.Unmarshal(r.rec.Body.Bytes(), &body)
	return body.Approval.ID
}

func (h *holdHarness) do(req *http.Request) holdResult {
	h.t.Helper()
	meta := &logging.RequestMeta{}
	return h.doWithMeta(req, meta)
}

func (h *holdHarness) doWithMeta(req *http.Request, meta *logging.RequestMeta) holdResult {
	h.t.Helper()
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return holdResult{rec: rec, meta: meta}
}

func holdCreateRequest(body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/v1.45/containers/create?name=web", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "@"
	return req
}

func (h *holdHarness) waitPending() approvals.Entry {
	h.t.Helper()
	deadline := time.Now().Add(holdSafetyNet)
	for time.Now().Before(deadline) {
		if list := h.reg.List(approvals.StatePending); len(list) > 0 {
			return list[0]
		}
		time.Sleep(2 * time.Millisecond)
	}
	h.t.Fatal("no ask became pending")
	return approvals.Entry{}
}

// waitPendingOrDone is waitPending for a request running in a goroutine: it
// fails at once if the request finishes before any ask becomes pending, rather
// than polling for the full safety net.
func (h *holdHarness) waitPendingOrDone(done <-chan holdResult) approvals.Entry {
	h.t.Helper()
	deadline := time.Now().Add(holdSafetyNet)
	for time.Now().Before(deadline) {
		if list := h.reg.List(approvals.StatePending); len(list) > 0 {
			return list[0]
		}
		select {
		case res := <-done:
			h.t.Fatalf("request finished before an ask became pending: %d %s (%s)",
				res.status(), res.rec.Body.String(), res.meta.Reason)
		case <-time.After(2 * time.Millisecond):
		}
	}
	h.t.Fatal("no ask became pending")
	return approvals.Entry{}
}

func (h *holdHarness) decide(id string, approve bool) {
	h.t.Helper()
	e, err := h.reg.Get(id)
	if err != nil {
		h.t.Fatalf("Get(%s) error = %v", id, err)
	}
	if _, err := h.reg.Decide(id, approvals.Decision{Approve: approve, Seen: e.RenderSHA256, Approver: "test"}); err != nil {
		h.t.Fatalf("Decide(%s) error = %v", id, err)
	}
}

const holdAlpineBody = `{"Image":"alpine:3.21","Cmd":["echo","hi"]}`

func TestApprovalHoldApprovedInsideWaitForwardsOnce(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{
		wait: 5 * time.Second,
		options: func(o *Options) {
			o.Mutation = MutationOptions{Rules: []MutationRuleOptions{{
				ID:           "stamp",
				Mode:         "enforce",
				Surfaces:     []string{mutationSurfaceContainerCreate},
				InjectLabels: &InjectLabelsMutationOptions{Labels: map[string]string{"owner": "sockguard"}},
			}}}
		},
	})

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		e := h.waitPending()
		if got := h.nextCalls.Load(); got != 0 {
			t.Errorf("downstream ran %d times while the request was held, want 0", got)
		}
		h.decide(e.ID, true)
	}()
	res := h.do(holdCreateRequest(holdAlpineBody))
	wg.Wait()

	if res.status() != http.StatusOK {
		t.Fatalf("status = %d, body %s", res.status(), res.rec.Body.String())
	}
	fwd := h.forwardedRequests()
	if len(fwd) != 1 {
		t.Fatalf("forwarded %d requests, want exactly 1", len(fwd))
	}
	if !strings.Contains(fwd[0].Body, `"owner":"sockguard"`) {
		t.Fatalf("upstream body = %s, want the post-mutation body", fwd[0].Body)
	}
	if res.meta.ReasonCode != reasonCodeApprovedByOperator || res.meta.Decision != "allow" || res.meta.ApprovalID == "" {
		t.Fatalf("meta = %+v, want an allow approved_by_operator with an approval id", res.meta)
	}

	// The approval was single use: the same request asks again.
	h.opts.Wait = 20 * time.Millisecond
	again := h.do(holdCreateRequest(holdAlpineBody))
	if again.status() != http.StatusForbidden || again.reason() != reasonCodeApprovalPending {
		t.Fatalf("third identical call = %d %s, want a new pending ask", again.status(), again.reason())
	}
	if len(h.forwardedRequests()) != 1 {
		t.Fatal("the repeat reached the upstream")
	}
}

func TestApprovalHoldApprovedAfterTheWaitIsUsedOnRetry(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: 20 * time.Millisecond})

	first := h.do(holdCreateRequest(holdAlpineBody))
	if first.status() != http.StatusForbidden || first.reason() != reasonCodeApprovalPending {
		t.Fatalf("first call = %d %s, want 403 approval_pending", first.status(), first.reason())
	}
	id := first.approvalID()
	if id == "" {
		t.Fatalf("pending response carries no hold id: %s", first.rec.Body.String())
	}
	msg := first.rec.Body.String()
	for _, want := range []string{"hold " + id, "Not approved within 20ms", "within 10m"} {
		if !strings.Contains(msg, want) {
			t.Errorf("pending message %q is missing %q", msg, want)
		}
	}
	if len(h.forwardedRequests()) != 0 {
		t.Fatal("an unapproved request reached the upstream")
	}

	h.decide(id, true)

	second := h.do(holdCreateRequest(holdAlpineBody))
	if second.status() != http.StatusOK {
		t.Fatalf("retry = %d %s, want it forwarded", second.status(), second.rec.Body.String())
	}
	if got := len(h.forwardedRequests()); got != 1 {
		t.Fatalf("forwarded %d, want 1", got)
	}
	if second.meta.ApprovalID != id {
		t.Fatalf("approval id = %q, want %q", second.meta.ApprovalID, id)
	}

	third := h.do(holdCreateRequest(holdAlpineBody))
	if third.status() != http.StatusForbidden || third.reason() != reasonCodeApprovalPending {
		t.Fatalf("third call = %d %s, want a new ask", third.status(), third.reason())
	}
	if third.approvalID() == id {
		t.Fatal("the third call reused a consumed approval id")
	}
	if got := len(h.forwardedRequests()); got != 1 {
		t.Fatalf("forwarded %d, want still 1", got)
	}
}

func TestApprovalHoldDeniedIsRememberedWithoutANewAsk(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: 5 * time.Second})

	go func() { h.decide(h.waitPending().ID, false) }()
	res := h.do(holdCreateRequest(holdAlpineBody))
	if res.status() != http.StatusForbidden || res.reason() != reasonCodeApprovalDenied {
		t.Fatalf("denied call = %d %s", res.status(), res.rec.Body.String())
	}

	before := h.reg.List()
	repeat := h.do(holdCreateRequest(holdAlpineBody))
	if repeat.status() != http.StatusForbidden || repeat.reason() != reasonCodeApprovalDenied {
		t.Fatalf("repeat = %d %s, want approval_denied", repeat.status(), repeat.rec.Body.String())
	}
	if after := h.reg.List(); len(after) != len(before) {
		t.Fatalf("the repeat changed the registry: %d -> %d entries", len(before), len(after))
	}
	if pending := h.reg.List(approvals.StatePending); len(pending) != 0 {
		t.Fatalf("a repeated denial created %d pending asks", len(pending))
	}
	if len(h.forwardedRequests()) != 0 {
		t.Fatal("a denied request reached the upstream")
	}
}

// An approval is bound to the whole request: any change is a different ask and
// leaves the approval it did not match unused.
func TestApprovalHoldBindsTheWholeRequest(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond, perProfile: 16})
	h.profile.Store("a")

	first := h.do(holdCreateRequest(holdAlpineBody))
	id := first.approvalID()
	h.decide(id, true)

	variants := []struct {
		name  string
		apply func()
		req   func() *http.Request
	}{
		{name: "one body byte", req: func() *http.Request { return holdCreateRequest(`{"Image":"alpine:3.22","Cmd":["echo","hi"]}`) }},
		{name: "the query", req: func() *http.Request {
			r := holdCreateRequest(holdAlpineBody)
			r.URL.RawQuery = "name=db"
			return r
		}},
		{name: "a header", req: func() *http.Request {
			r := holdCreateRequest(holdAlpineBody)
			r.Header.Set("X-Registry-Auth", "other")
			return r
		}},
		{name: "the profile", apply: func() { h.profile.Store("b") }},
		{name: "the upstream", apply: func() { h.upstream.Store(1) }},
		{name: "the client", apply: func() { h.principal.Store("unix:uid=2000;gid=2000") }},
	}
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			h.profile.Store("a")
			h.upstream.Store(0)
			h.principal.Store("unix:uid=1000;gid=1000")
			if v.apply != nil {
				v.apply()
			}
			req := holdCreateRequest(holdAlpineBody)
			if v.req != nil {
				req = v.req()
			}
			res := h.do(req)
			if res.status() != http.StatusForbidden || res.reason() != reasonCodeApprovalPending {
				t.Fatalf("changed request = %d %s, want a pending ask", res.status(), res.rec.Body.String())
			}
			if res.approvalID() == id {
				t.Fatal("a changed request was matched to the approved ask")
			}
			if got := len(h.forwardedRequests()); got != 0 {
				t.Fatalf("a changed request reached the upstream (%d)", got)
			}
		})
	}

	if stats := h.reg.Stats(); stats.GrantsUnused != 1 {
		t.Fatalf("unused approvals = %d, want the original still waiting", stats.GrantsUnused)
	}
	h.profile.Store("a")
	h.upstream.Store(0)
	h.principal.Store("unix:uid=1000;gid=1000")
	if res := h.do(holdCreateRequest(holdAlpineBody)); res.status() != http.StatusOK {
		t.Fatalf("the original retry = %d %s, want it forwarded", res.status(), res.rec.Body.String())
	}
}

func TestApprovalHoldInspectorRefusalAsksNobody(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond})

	res := h.do(holdCreateRequest(`{"Image":"alpine","HostConfig":{"Privileged":true}}`))
	if res.status() != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", res.status())
	}
	if strings.HasPrefix(res.meta.ReasonCode, "approval_") || res.meta.ReasonCode == reasonCodeMatchedHoldRule {
		t.Fatalf("reason code = %q, want the inspector's own", res.meta.ReasonCode)
	}
	if res.meta.ReasonCode != reasonCodeRequestBodyPolicyDenied {
		t.Fatalf("reason code = %q, want %q", res.meta.ReasonCode, reasonCodeRequestBodyPolicyDenied)
	}
	if got := len(h.reg.List()); got != 0 {
		t.Fatalf("an inspector-refused request created %d entries", got)
	}
}

func TestApprovalHoldNotHoldable(t *testing.T) {
	tests := []struct {
		name string
		req  func() *http.Request
		cfg  holdHarnessConfig
	}{
		{name: "hijack", req: func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "/containers/abc/attach?stream=1", nil)
			r.RemoteAddr = "@"
			return r
		}},
		{name: "upgrade header", req: func() *http.Request {
			r := holdCreateRequest(holdAlpineBody)
			r.Header.Set("Upgrade", "tcp")
			return r
		}},
		{name: "streaming", req: func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "/events", nil)
			r.RemoteAddr = "@"
			return r
		}},
		{name: "tar body", req: func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "/build?t=x", strings.NewReader("tar bytes"))
			r.Header.Set("Content-Type", "application/x-tar")
			return r
		}},
		{name: "body with no content type", req: func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(holdAlpineBody))
			return r
		}},
		{name: "encoded body", req: func() *http.Request {
			r := holdCreateRequest(holdAlpineBody)
			r.Header.Set("Content-Encoding", "gzip")
			return r
		}},
		{name: "oversize body", cfg: holdHarnessConfig{maxBody: 1024}, req: func() *http.Request {
			return holdCreateRequest(`{"Image":"alpine","Cmd":["` + strings.Repeat("a", 4096) + `"]}`)
		}},
		{name: "not renderable", req: func() *http.Request {
			var b strings.Builder
			b.WriteString(`{"Image":"alpine","Labels":{`)
			for i := 0; i < 300; i++ {
				if i > 0 {
					b.WriteByte(',')
				}
				b.WriteString(`"k` + strconv.Itoa(i) + `":"v"`)
			}
			b.WriteString(`}}`)
			return holdCreateRequest(b.String())
		}},
		{name: "ambiguous keys", req: func() *http.Request {
			return holdCreateRequest(`{"Image":"alpine","Cmd":["a"],"cmd":["b"]}`)
		}},
		{name: "no principal", req: func() *http.Request { return holdCreateRequest(holdAlpineBody) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.cfg.wait = 10 * time.Millisecond
			h := newHoldHarness(t, tt.cfg)
			if tt.name == "no principal" {
				h.principal.Store("")
			}
			res := h.do(tt.req())
			if res.status() != http.StatusForbidden || res.reason() != reasonCodeApprovalNotHoldable {
				t.Fatalf("status %d, body %s, want 403 approval_not_holdable", res.status(), res.rec.Body.String())
			}
			if res.meta.ReasonCode != reasonCodeApprovalNotHoldable {
				t.Fatalf("meta reason code = %q", res.meta.ReasonCode)
			}
			if got := len(h.reg.List()); got != 0 {
				t.Fatalf("a non-holdable request created %d entries", got)
			}
			if got := len(h.forwardedRequests()); got != 0 {
				t.Fatalf("a non-holdable request reached the upstream (%d)", got)
			}
			if _, ok := h.observed.Load("_anonymous/not_holdable"); !ok {
				t.Fatal("the not_holdable outcome was not observed")
			}
		})
	}
}

func TestApprovalHoldImagePullAndExecCreateAreHoldable(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond, policyConfig: PolicyConfig{ImagePull: ImagePullOptions{AllowOfficial: true}, Exec: ExecOptions{AllowRootUser: true, AllowedCommands: [][]string{{"sh", "-c", "id"}}}}})

	pull := httptest.NewRequest(http.MethodPost, "/images/create?fromImage=alpine&tag=3.21", nil)
	pull.RemoteAddr = "@"
	if res := h.do(pull); res.reason() != reasonCodeApprovalPending {
		t.Fatalf("image pull = %d %s, want a pending ask", res.status(), res.rec.Body.String())
	}

	exec := httptest.NewRequest(http.MethodPost, "/containers/abc/exec", strings.NewReader(`{"Cmd":["sh","-c","id"],"AttachStdout":true}`))
	exec.Header.Set("Content-Type", "application/json; charset=utf-8")
	exec.RemoteAddr = "@"
	if res := h.do(exec); res.reason() != reasonCodeApprovalPending {
		t.Fatalf("exec create = %d %s, want a pending ask", res.status(), res.rec.Body.String())
	}
	if got := len(h.reg.List(approvals.StatePending)); got != 2 {
		t.Fatalf("pending asks = %d, want 2", got)
	}
}

func TestApprovalHoldQueueFloodCaps(t *testing.T) {
	distinct := func(i int) *http.Request {
		return holdCreateRequest(`{"Image":"alpine","Cmd":["` + strconv.Itoa(i) + `"]}`)
	}

	t.Run("pending cap", func(t *testing.T) {
		h := newHoldHarness(t, holdHarnessConfig{wait: 0})
		for i := 0; i < 4; i++ {
			if res := h.do(distinct(i)); res.reason() != reasonCodeApprovalPending {
				t.Fatalf("ask %d = %d %s", i, res.status(), res.rec.Body.String())
			}
		}
		res := h.do(distinct(4))
		if res.status() != http.StatusTooManyRequests || res.reason() != reasonCodeApprovalQueueFull {
			t.Fatalf("fifth ask = %d %s, want 429 approval_queue_full", res.status(), res.rec.Body.String())
		}
		if got := res.rec.Header().Get("Retry-After"); got != "30" {
			t.Fatalf("Retry-After = %q, want 30", got)
		}
		if got := len(h.reg.List(approvals.StatePending)); got != 4 {
			t.Fatalf("pending asks = %d, want the cap of 4", got)
		}
		// A duplicate of a pending ask costs nothing against the cap.
		if res := h.do(distinct(0)); res.reason() != reasonCodeApprovalPending {
			t.Fatalf("duplicate = %d %s, want it to share the existing ask", res.status(), res.rec.Body.String())
		}
	})

	t.Run("hourly budget", func(t *testing.T) {
		h := newHoldHarness(t, holdHarnessConfig{wait: 0, perHour: 2, perProfile: 8})
		for i := 0; i < 2; i++ {
			if res := h.do(distinct(i)); res.reason() != reasonCodeApprovalPending {
				t.Fatalf("ask %d = %d %s", i, res.status(), res.rec.Body.String())
			}
		}
		res := h.do(distinct(2))
		if res.status() != http.StatusTooManyRequests || res.reason() != reasonCodeApprovalRateLimited {
			t.Fatalf("over budget = %d %s, want 429 approval_rate_limited", res.status(), res.rec.Body.String())
		}
		if secs, err := strconv.Atoi(res.rec.Header().Get("Retry-After")); err != nil || secs < 1 {
			t.Fatalf("Retry-After = %q, want a positive number of seconds", res.rec.Header().Get("Retry-After"))
		}
		if got := len(h.forwardedRequests()); got != 0 {
			t.Fatalf("a limited request reached the upstream (%d)", got)
		}
	})
}

func TestApprovalHoldTimeoutFallsBackToDenyAndExpiryIsRespected(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: 30 * time.Millisecond})

	start := time.Now()
	res := h.do(holdCreateRequest(holdAlpineBody))
	if res.status() != http.StatusForbidden || res.reason() != reasonCodeApprovalPending {
		t.Fatalf("timed out wait = %d %s, want 403 approval_pending", res.status(), res.rec.Body.String())
	}
	if time.Since(start) < 25*time.Millisecond {
		t.Fatalf("answered in %v, want it to have waited", time.Since(start))
	}
	id := res.approvalID()
	ask, err := h.reg.Get(id)
	if err != nil {
		t.Fatalf("read pending ask: %v", err)
	}

	// The ask outlives the wait but not ask_ttl.
	h.clock.Advance(11 * time.Minute)
	decision := approvals.Decision{Approve: true, Approver: "late", Seen: ask.RenderSHA256}
	if _, err := h.reg.Decide(id, decision); !errors.Is(err, approvals.ErrExpired) {
		t.Fatalf("decide expired ask: got %v, want ErrExpired", err)
	}
	again := h.do(holdCreateRequest(holdAlpineBody))
	if again.reason() != reasonCodeApprovalPending || again.approvalID() == id {
		t.Fatalf("after expiry = %d %s, want a fresh ask", again.status(), again.rec.Body.String())
	}
	if len(h.forwardedRequests()) != 0 {
		t.Fatal("nothing was ever approved, but a request was forwarded")
	}
}

func TestApprovalHoldAnApprovalExpiresWithTheGrantTTL(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond})
	first := h.do(holdCreateRequest(holdAlpineBody))
	h.decide(first.approvalID(), true)

	h.clock.Advance(11 * time.Minute)
	res := h.do(holdCreateRequest(holdAlpineBody))
	if res.reason() != reasonCodeApprovalPending || res.approvalID() == first.approvalID() {
		t.Fatalf("a retry after the grant ran out = %d %s, want a fresh ask", res.status(), res.rec.Body.String())
	}
	if len(h.forwardedRequests()) != 0 {
		t.Fatal("an expired approval was used")
	}
}

func TestApprovalHoldReloadCancelsPendingAndRevokesApprovals(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: 5 * time.Second})

	// A request blocked in the wait is woken and refused.
	done := make(chan holdResult, 1)
	go func() { done <- h.do(holdCreateRequest(holdAlpineBody)) }()
	h.waitPending()
	epoch := h.reg.ReserveEpoch()
	if err := h.reg.ActivateEpoch(epoch); err != nil {
		t.Fatal(err)
	}
	select {
	case res := <-done:
		if res.status() != http.StatusForbidden || res.reason() != reasonCodeApprovalCancelled {
			t.Fatalf("woken request = %d %s, want 403 "+reasonCodeApprovalCancelled, res.status(), res.rec.Body.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a reload did not wake the waiter")
	}

	// An approval granted before the reload cannot be used by the old chain,
	// or by a request still in flight on it.
	h.opts.Wait = 10 * time.Millisecond
	staleChain := newHoldHarness(t, holdHarnessConfig{registry: h.reg, epoch: epoch, wait: 10 * time.Millisecond})
	first := staleChain.do(holdCreateRequest(`{"Image":"busybox"}`))
	staleChain.decide(first.approvalID(), true)
	next := h.reg.ReserveEpoch()
	if err := h.reg.ActivateEpoch(next); err != nil {
		t.Fatal(err)
	}
	if res := staleChain.do(holdCreateRequest(`{"Image":"busybox"}`)); res.reason() != reasonCodeApprovalCancelled {
		t.Fatalf("old-epoch retry = %d %s, want "+reasonCodeApprovalCancelled, res.status(), res.rec.Body.String())
	}
	if len(staleChain.forwardedRequests()) != 0 {
		t.Fatal("an approval of an older epoch was used")
	}

	// The new chain starts clean: it asks again.
	fresh := newHoldHarness(t, holdHarnessConfig{registry: h.reg, epoch: next, wait: 10 * time.Millisecond})
	if res := fresh.do(holdCreateRequest(`{"Image":"busybox"}`)); res.reason() != reasonCodeApprovalPending {
		t.Fatalf("new-epoch call = %d %s, want a fresh ask", res.status(), res.rec.Body.String())
	}
}

func TestApprovalHoldShutdownReturnsPromptly(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: 30 * time.Second})

	done := make(chan holdResult, 1)
	go func() { done <- h.do(holdCreateRequest(holdAlpineBody)) }()
	h.waitPending()
	h.reg.Close()

	select {
	case res := <-done:
		if res.status() != http.StatusForbidden || res.reason() != reasonCodeApprovalCancelled {
			t.Fatalf("shutdown = %d %s, want 403 "+reasonCodeApprovalCancelled, res.status(), res.rec.Body.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown left a request blocked in its wait")
	}
	if len(h.forwardedRequests()) != 0 {
		t.Fatal("a canceled hold reached the upstream")
	}
}

// The first pre-flight proves nothing about the moment the approval lands:
// inspectors read daemon state. The request is decided again from the
// original bytes before it runs.
func TestApprovalHoldIsRedecidedAfterTheWait(t *testing.T) {
	var cgroupV1 atomic.Bool
	cgroupV1.Store(true)
	h := newHoldHarness(t, holdHarnessConfig{
		wait: 5 * time.Second,
		policyConfig: PolicyConfig{ContainerCreate: ContainerCreateOptions{
			AllowHostCgroupNSOnCgroupV1: true,
			UpstreamCgroupV1Func:        cgroupV1.Load,
		}},
	})
	const body = `{"Image":"alpine","HostConfig":{"CgroupnsMode":"host"}}`

	done := make(chan holdResult, 1)
	go func() { done <- h.do(holdCreateRequest(body)) }()
	e := h.waitPendingOrDone(done)
	// The daemon's cgroup version changes while the operator is deciding.
	cgroupV1.Store(false)
	h.decide(e.ID, true)

	select {
	case res := <-done:
		if res.status() != http.StatusForbidden ||
			res.meta.ReasonCode != reasonCodeRequestBodyPolicyDenied ||
			res.meta.Reason != "container create denied: host cgroup namespace mode is not allowed" {
			t.Fatalf("redecided request = %d %s (%s, %s), want the cgroup inspector's refusal",
				res.status(), res.rec.Body.String(), res.meta.ReasonCode, res.meta.Reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the request never finished")
	}
	if len(h.forwardedRequests()) != 0 {
		t.Fatal("a request an inspector now refuses was forwarded on a stale approval")
	}
}

// If what the filter would forward changes between the ask and the approval,
// the approval does not apply.
func TestApprovalHoldStaleForwardDigestIsRevoked(t *testing.T) {
	mutating := func(gen string) func(*Options) {
		return func(o *Options) {
			o.Mutation = MutationOptions{Rules: []MutationRuleOptions{{
				ID: "stamp", Mode: "enforce", Surfaces: []string{mutationSurfaceContainerCreate},
				InjectLabels: &InjectLabelsMutationOptions{Labels: map[string]string{"gen": gen}},
			}}}
		}
	}
	one := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond, options: mutating("one")})
	// A second chain on the same registry and epoch whose mutation rewrites the
	// same request into different bytes.
	two := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond, options: mutating("two"), registry: one.reg, clock: one.clock})

	first := one.do(holdCreateRequest(holdAlpineBody))
	one.decide(first.approvalID(), true)

	res := two.do(holdCreateRequest(holdAlpineBody))
	if res.status() != http.StatusForbidden || res.reason() != reasonCodeApprovalStale {
		t.Fatalf("changed forward = %d %s, want 403 approval_stale", res.status(), res.rec.Body.String())
	}
	if len(two.forwardedRequests()) != 0 {
		t.Fatal("a request whose forwarded bytes changed was sent on a stale approval")
	}

	// The approval was revoked, not just skipped: the original chain asks again.
	again := one.do(holdCreateRequest(holdAlpineBody))
	if again.reason() != reasonCodeApprovalPending || again.approvalID() == first.approvalID() {
		t.Fatalf("after revoke = %d %s, want a fresh ask", again.status(), again.rec.Body.String())
	}
	if len(one.forwardedRequests()) != 0 {
		t.Fatal("a revoked approval was used")
	}
}

// Approval overrides only the hold rule's verdict. Whatever the downstream
// gates decide still stands, and nothing downstream (ownership name locks,
// for one) is held while the request waits.
func TestApprovalHoldDoesNotOverrideDownstreamGates(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: 5 * time.Second})
	h.downstream = func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"ownership: foreign resource"}`, http.StatusForbidden)
	}

	go func() {
		e := h.waitPending()
		if got := h.nextCalls.Load(); got != 0 {
			t.Errorf("downstream ran %d times during the wait", got)
		}
		h.decide(e.ID, true)
	}()
	res := h.do(holdCreateRequest(holdAlpineBody))
	if res.status() != http.StatusForbidden || !strings.Contains(res.rec.Body.String(), "ownership") {
		t.Fatalf("status %d body %s, want the downstream gate's refusal", res.status(), res.rec.Body.String())
	}
	if got := h.nextCalls.Load(); got != 1 {
		t.Fatalf("downstream ran %d times, want exactly once after approval", got)
	}
}

func TestApprovalHoldWarnRolloutKeepsWouldDeny(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond})
	meta := &logging.RequestMeta{RolloutMode: "warn"}
	res := h.doWithMeta(holdCreateRequest(holdAlpineBody), meta)
	if res.status() != http.StatusOK || res.meta.Decision != logging.DecisionWouldDeny {
		t.Fatalf("warn rollout = %d decision %q, want a would_deny pass-through", res.status(), res.meta.Decision)
	}
	if got := len(h.reg.List()); got != 0 {
		t.Fatalf("a warn rollout created %d asks", got)
	}
}

func TestApprovalHoldOffLeavesAPlainDeny(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond, options: func(o *Options) { o.Approvals = nil }})
	res := h.do(holdCreateRequest(holdAlpineBody))
	if res.status() != http.StatusForbidden || res.meta.ReasonCode != reasonCodeMatchedHoldRule {
		t.Fatalf("with approvals off = %d reason %q, want matched_hold_rule", res.status(), res.meta.ReasonCode)
	}
}

func TestApprovalHoldRendersTheAskForTheOperator(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond})
	h.profile.Store("a")
	h.do(holdCreateRequest(`{"Image":"alpine","HostConfig":{"Privileged":true}}`))
	if len(h.reg.List()) != 0 {
		t.Fatal("an inspector refusal produced an ask")
	}

	h.do(holdCreateRequest(`{"Image":"alpine:3.21","Cmd":["echo","hi"],"Env":["TOKEN_LIKE=hunter2"]}`))
	pending := h.reg.List(approvals.StatePending)
	if len(pending) != 1 {
		t.Fatalf("pending = %d, want 1", len(pending))
	}
	text := string(pending[0].Render)
	for _, want := range []string{"alpine:3.21", "creates need sign-off", "unix:uid=1000;gid=1000", "TOKEN_LIKE=<hidden>", "ownership"} {
		if !strings.Contains(text, want) {
			t.Errorf("rendering is missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "hunter2") {
		t.Fatalf("the rendering leaks an env value:\n%s", text)
	}
	if pending[0].Profile != "a" {
		t.Fatalf("ask profile = %q, want a", pending[0].Profile)
	}
}

func TestApprovalHoldConcurrentRetriesConsumeOnce(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond})
	first := h.do(holdCreateRequest(holdAlpineBody))
	h.decide(first.approvalID(), true)

	const callers = 8
	var wg sync.WaitGroup
	var ok atomic.Int64
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if res := h.do(holdCreateRequest(holdAlpineBody)); res.status() == http.StatusOK {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 || len(h.forwardedRequests()) != 1 {
		t.Fatalf("%d of %d concurrent retries were forwarded (%d upstream), want exactly 1", ok.Load(), callers, len(h.forwardedRequests()))
	}
}

// The wait is not bound by the body-read deadline: a hold that outlasts
// bodyReadTimeout still forwards once approved.
func TestApprovalHoldWaitLongerThanBodyReadTimeout(t *testing.T) {
	old := bodyReadTimeout
	bodyReadTimeout = 20 * time.Millisecond
	t.Cleanup(func() { bodyReadTimeout = old })

	h := newHoldHarness(t, holdHarnessConfig{wait: 5 * time.Second})
	req := holdCreateRequest(holdAlpineBody)
	req = req.WithContext(logging.WithMeta(req.Context(), &logging.RequestMeta{}))
	rec := httptest.NewRecorder()
	writer := &deadlineCapturingWriter{ResponseWriter: rec}
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.handler.ServeHTTP(writer, req)
	}()

	ask := h.waitPending()
	deadlines := writer.deadlines
	if len(deadlines) < 2 || deadlines[0].IsZero() || !deadlines[len(deadlines)-1].IsZero() {
		t.Errorf("pending ask has read deadlines %v, want a deadline followed by a clear", deadlines)
	}
	time.Sleep(100 * time.Millisecond)
	h.decide(ask.ID, true)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("approved request did not finish")
	}
	if rec.Code != http.StatusOK || len(h.forwardedRequests()) != 1 {
		t.Fatalf("status %d body %s forwarded %d, want one forwarded request", rec.Code, rec.Body.String(), len(h.forwardedRequests()))
	}
}

func TestShortDuration(t *testing.T) {
	for in, want := range map[time.Duration]string{
		30 * time.Second:            "30s",
		10 * time.Minute:            "10m",
		time.Hour:                   "1h",
		90 * time.Second:            "1m30s",
		55 * time.Second:            "55s",
		20 * time.Millisecond:       "20ms",
		time.Hour + 5*time.Minute:   "1h5m",
		2*time.Minute + time.Second: "2m1s",
	} {
		if got := shortDuration(in); got != want {
			t.Errorf("shortDuration(%v) = %q, want %q", in, got, want)
		}
	}
}

func holdExecRequest(name string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/containers/"+name+"/exec", strings.NewReader(`{"Cmd":["sh","-c","id"],"AttachStdout":true}`))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "@"
	return r
}

type execPinHarness struct {
	*holdHarness
	current  atomic.Value
	inspects atomic.Int64
}

func newExecPinHarness(t *testing.T, cfg holdHarnessConfig) *execPinHarness {
	t.Helper()
	e := &execPinHarness{}
	e.current.Store(strings.Repeat("a", 64))
	cfg.policyConfig = PolicyConfig{Exec: ExecOptions{
		AllowRootUser:   true,
		AllowedCommands: [][]string{{"sh", "-c", "id"}},
		InspectTarget: func(context.Context, string) (ExecTargetInspectResult, bool, error) {
			e.inspects.Add(1)
			return ExecTargetInspectResult{ContainerID: e.current.Load().(string)}, true, nil
		},
	}}
	e.holdHarness = newHoldHarness(t, cfg)
	return e
}

// An approval of an exec create is bound to the immutable container ID the
// inspector pinned, not to the name the client sent. A name that is re-pointed
// at another container between the ask and the retry fails the consume.
func TestApprovalHoldExecBindsThePinnedContainerID(t *testing.T) {
	idA, idB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	h := newExecPinHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond})

	first := h.do(holdExecRequest("web"))
	if first.reason() != reasonCodeApprovalPending {
		t.Fatalf("first = %d %s, want a pending ask", first.status(), first.rec.Body.String())
	}
	asked, err := h.reg.Get(first.approvalID())
	if err != nil {
		t.Fatal(err)
	}
	text := string(asked.Render)
	if !strings.Contains(text, `exec container (pinned id): "`+idA+`"`) || !strings.Contains(text, "/containers/"+idA+"/exec") {
		t.Fatalf("the rendering does not show the pinned container:\n%s", text)
	}
	h.decide(asked.ID, true)

	// The name now resolves to a different container.
	h.current.Store(idB)
	res := h.do(holdExecRequest("web"))
	if res.status() != http.StatusForbidden || res.reason() != reasonCodeApprovalStale {
		t.Fatalf("retargeted retry = %d %s, want 403 approval_stale", res.status(), res.rec.Body.String())
	}
	if len(h.forwardedRequests()) != 0 {
		t.Fatal("an approval for one container was used on another")
	}

	// The grant was revoked. A fresh ask for the new container is its own ask,
	// and its approval forwards the pinned path.
	again := h.do(holdExecRequest("web"))
	if again.reason() != reasonCodeApprovalPending || again.approvalID() == first.approvalID() {
		t.Fatalf("after revoke = %d %s, want a fresh ask", again.status(), again.rec.Body.String())
	}
	h.decide(again.approvalID(), true)
	if res := h.do(holdExecRequest("web")); res.status() != http.StatusOK {
		t.Fatalf("approved retry = %d %s", res.status(), res.rec.Body.String())
	}
	got := h.forwardedRequests()
	if len(got) != 1 || got[0].Path != "/containers/"+idB+"/exec" {
		t.Fatalf("forwarded = %+v, want the pinned path of the second container", got)
	}
}

func TestApprovalHoldExecPinsFullContainerNameAndPreservesRoute(t *testing.T) {
	const version = "/v1.45"
	for _, tc := range []struct {
		label, prefix, name, rule string
	}{
		{"Docker slash-bearing name", "/containers/", "team/web", "/containers/**/exec"},
		{"Podman native route", "/libpod/containers/", "web", "/libpod/containers/*/exec"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			h := newExecPinHarness(t, holdHarnessConfig{rules: []*CompiledRule{
				mustCompileRule(t, Rule{Methods: []string{"POST"}, Pattern: tc.rule, Action: ActionDeny, Hold: true}),
			}})
			request := func() *http.Request {
				r := holdExecRequest(tc.name)
				r.URL.Path = version + tc.prefix + tc.name + "/exec"
				r.RequestURI = r.URL.RequestURI()
				return r
			}
			first := h.do(request())
			if first.reason() != reasonCodeApprovalPending {
				t.Fatalf("ask = %d, %s; want approval pending", first.status(), first.reason())
			}
			want := version + tc.prefix + strings.Repeat("a", 64) + "/exec"
			asked, err := h.reg.Get(first.approvalID())
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(asked.Render), NormalizePath(want)) {
				t.Fatalf("render did not show pinned path %q: %s", NormalizePath(want), asked.Render)
			}
			h.decide(asked.ID, true)
			if retry := h.do(request()); retry.status() != http.StatusOK {
				t.Fatalf("approved retry = %d, %s; want 200", retry.status(), retry.reason())
			}
			got := h.forwardedRequests()
			if len(got) != 1 || got[0].Path != want {
				t.Fatalf("forwarded = %+v, want exactly one at %q", got, want)
			}
		})
	}
}

func TestApprovalHoldHoldScopeMustReadCleanly(t *testing.T) {
	rules := []*CompiledRule{
		mustCompileRule(t, Rule{Methods: []string{"POST"}, Pattern: "/containers/create", Action: ActionDeny, Hold: true, Index: 0,
			Query: map[string][]string{"name": {"web"}}, Body: map[string][]string{"Image": {"alpine*"}}}),
		mustCompileRule(t, Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Index: 1}),
	}
	req := func(query, body string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/containers/create?"+query, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "@"
		return r
	}
	tests := []struct {
		name  string
		query string
		body  string
		want  string
	}{
		{"clean", "name=web", `{"Image":"alpine:3"}`, reasonCodeApprovalPending},
		{"repeated query parameter", "name=web&name=db", `{"Image":"alpine:3"}`, reasonCodeApprovalNotHoldable},
		{"query key in another case", "name=web&Name=db", `{"Image":"alpine:3"}`, reasonCodeApprovalNotHoldable},
		{"body is not an object", "name=web", `["alpine"]`, reasonCodeApprovalNotHoldable},
		// A body the rule's constraint does not match never matched the hold rule.
		{"body does not match the rule", "name=web", `{"Image":"busybox"}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond, rules: rules})
			res := h.do(req(tt.query, tt.body))
			if res.reason() != tt.want || res.status() != http.StatusForbidden {
				t.Fatalf("status %d body %s, want 403 and reason %q", res.status(), res.rec.Body.String(), tt.want)
			}
			if h.nextCalls.Load() != 0 {
				t.Fatal("a request without approval reached downstream")
			}
			if tt.want != reasonCodeApprovalPending && len(h.reg.List()) != 0 {
				t.Fatal("an out-of-scope request created an ask")
			}
		})
	}
}

// The matcher reads the body for match.body before any inspector runs, so a
// stalled body is bounded by the same deadline.
func TestApprovalHoldBodyMatcherReadHasADeadline(t *testing.T) {
	const testDeadline = 150 * time.Millisecond
	prev := bodyReadTimeout
	bodyReadTimeout = testDeadline
	t.Cleanup(func() { bodyReadTimeout = prev })

	rules := []*CompiledRule{
		mustCompileRule(t, Rule{Methods: []string{"POST"}, Pattern: "/containers/create", Action: ActionDeny, Hold: true, Index: 0,
			Body: map[string][]string{"Image": {"*"}}}),
		mustCompileRule(t, Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Index: 1}),
	}
	h := newHoldHarness(t, holdHarnessConfig{wait: time.Second, rules: rules})
	server := httptest.NewServer(h.handler)
	t.Cleanup(server.Close)

	conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	req := "POST /containers/create HTTP/1.1\r\nHost: sockguard.test\r\nContent-Type: application/json\r\n" +
		fmt.Sprintf("Content-Length: %d\r\n", 1<<20) + "Connection: close\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(5 * testDeadline)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no response to a stalled body: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), reasonCodeApprovalNotHoldable) {
		t.Fatalf("status %d body %s, want 403 %s", resp.StatusCode, body, reasonCodeApprovalNotHoldable)
	}
	if len(h.reg.List()) != 0 {
		t.Fatal("a stalled body created an ask")
	}
}

// A repeat of a pending ask joins it without inspecting the daemon again, and
// is counted as deduplicated.
func TestApprovalHoldDuplicateOfPendingSkipsInspection(t *testing.T) {
	var mu sync.Mutex
	dedup := 0
	h := newExecPinHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond, observer: func(ev approvals.Event) {
		if ev.Type == approvals.EventDeduplicated {
			mu.Lock()
			dedup++
			mu.Unlock()
		}
	}})
	if res := h.do(holdExecRequest("web")); res.reason() != reasonCodeApprovalPending {
		t.Fatalf("first = %d %s", res.status(), res.rec.Body.String())
	}
	before := h.inspects.Load()
	if before == 0 {
		t.Fatal("the first request never inspected the target")
	}
	for i := 0; i < 3; i++ {
		if res := h.do(holdExecRequest("web")); res.reason() != reasonCodeApprovalPending {
			t.Fatalf("duplicate = %d %s", res.status(), res.rec.Body.String())
		}
	}
	if got := h.inspects.Load(); got != before {
		t.Fatalf("duplicates ran %d more inspections", got-before)
	}
	mu.Lock()
	defer mu.Unlock()
	if dedup != 3 {
		t.Fatalf("deduplicated events = %d, want 3", dedup)
	}
}

func TestApprovalHoldUnprofiledRequestsUseTheAnonymousIdentity(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: 0})
	if res := h.do(holdCreateRequest(holdAlpineBody)); res.reason() != reasonCodeApprovalPending {
		t.Fatalf("unprofiled = %d %s", res.status(), res.rec.Body.String())
	}
	if got := h.reg.List(); len(got) != 1 || got[0].Profile != "_anonymous" {
		t.Fatalf("entries = %+v, want one under _anonymous", got)
	}
	h.profile.Store("a")
	if res := h.do(holdCreateRequest(`{"Image":"busybox"}`)); res.reason() != reasonCodeApprovalPending {
		t.Fatalf("profiled = %d %s", res.status(), res.rec.Body.String())
	}
	profiles := map[string]int{}
	for _, e := range h.reg.List() {
		profiles[e.Profile]++
	}
	if profiles["_anonymous"] != 1 || profiles["a"] != 1 {
		t.Fatalf("profiles = %v", profiles)
	}
}

func TestApprovalHoldTrailersAndLongTargetsAreNotHoldable(t *testing.T) {
	tests := map[string]func() *http.Request{
		"declared trailer": func() *http.Request {
			r := holdCreateRequest(holdAlpineBody)
			r.Trailer = http.Header{"X-Sig": nil}
			return r
		},
		"trailer header": func() *http.Request {
			r := holdCreateRequest(holdAlpineBody)
			r.Header.Set("Trailer", "X-Sig")
			return r
		},
		"connection names a header": func() *http.Request {
			r := holdCreateRequest(holdAlpineBody)
			r.Header.Set("X-Registry-Auth", "secret")
			r.Header.Set("Connection", "X-Registry-Auth\u00a0")
			return r
		},
		"long query": func() *http.Request {
			r := holdCreateRequest(holdAlpineBody)
			r.URL.RawQuery = "name=" + strings.Repeat("a", approvals.MaxRenderBytes+1)
			return r
		},
	}
	for name, mk := range tests {
		t.Run(name, func(t *testing.T) {
			h := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond})
			res := h.do(mk())
			if res.status() != http.StatusForbidden || res.reason() != reasonCodeApprovalNotHoldable {
				t.Fatalf("status %d body %s, want approval_not_holdable", res.status(), res.rec.Body.String())
			}
			if len(h.reg.List()) != 0 || len(h.forwardedRequests()) != 0 {
				t.Fatal("a non-holdable request was held or forwarded")
			}
		})
	}
}

// An approval pays for one request: the forwarded request carries no
// idempotency key and cannot be rebuilt by the transport.
func TestApprovalHoldForwardedRequestCannotBeReplayed(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond})
	mk := func() *http.Request {
		r := holdCreateRequest(holdAlpineBody)
		r.Header.Set("Idempotency-Key", "k1")
		r.Header.Set("X-Idempotency-Key", "k2")
		return r
	}
	first := h.do(mk())
	h.decide(first.approvalID(), true)
	if res := h.do(mk()); res.status() != http.StatusOK {
		t.Fatalf("approved retry = %d %s", res.status(), res.rec.Body.String())
	}
	got := h.forwardedRequests()
	if len(got) != 1 {
		t.Fatalf("forwarded %d requests", len(got))
	}
	for name := range got[0].Header {
		if strings.EqualFold(name, "Idempotency-Key") || strings.EqualFold(name, "X-Idempotency-Key") {
			t.Fatalf("forwarded request retains %s", name)
		}
	}
	if got[0].HasGetBody {
		t.Fatal("forwarded request retains its body replay function")
	}
}

// An approval that lands just after the wait ended is not forwarded by the
// request that waited. The client is told it was approved and the retry uses
// it.
func TestApprovalHoldLateApprovalIsLeftForTheRetry(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: time.Minute})
	done := make(chan holdResult, 1)
	go func() { done <- h.do(holdCreateRequest(holdAlpineBody)) }()
	e := h.waitPending()
	h.waitForWaiter()
	// The registry's clock runs past the wait before the operator decides. The
	// real wait is far longer, so the waiter stays parked until then.
	h.clock.Advance(2 * time.Minute)
	h.decide(e.ID, true)

	var res holdResult
	select {
	case res = <-done:
	case <-time.After(holdSafetyNet):
		t.Fatal("the request never finished")
	}
	if res.reason() != reasonCodeApprovalPending || !strings.Contains(res.rec.Body.String(), "approved just after the wait ended") {
		t.Fatalf("late approval = %d %s, want approval_pending naming the approval", res.status(), res.rec.Body.String())
	}
	if len(h.forwardedRequests()) != 0 {
		t.Fatal("a late approval was forwarded by the request that had given up")
	}
	h.opts.Wait = 0
	if retry := h.do(holdCreateRequest(holdAlpineBody)); retry.status() != http.StatusOK {
		t.Fatalf("retry = %d %s, want the approval consumed", retry.status(), retry.rec.Body.String())
	}
}

// An ask keeps the request envelope the audit record names, and nothing from
// the body.
func TestApprovalHoldAskKeepsAuditEnvelope(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: 0})
	h.opts.PolicyVersion = 9
	h.principal.Store("uid:1000")
	req := holdCreateRequest(`{"Image":"alpine:3.21","Env":["SECRET_X=hunter2"]}`)
	req.Header.Set("X-Request-Id", "req-abc")
	res := h.do(req)
	if res.reason() != ReasonCodeApprovalPending {
		t.Fatalf("reason = %q, want pending", res.reason())
	}
	e, err := h.reg.Get(res.approvalID())
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	info := e.Info
	if info.Method != http.MethodPost || info.Path != "/containers/create" || info.RequestID != "req-abc" ||
		info.Principal != "uid:1000" || info.Rule < 1 || info.PolicyVersion != 9 {
		t.Fatalf("info = %+v", info)
	}
	if strings.Contains(strings.Join(info.Flags, ","), "hunter2") {
		t.Fatalf("info carries a body value: %+v", info)
	}
}
