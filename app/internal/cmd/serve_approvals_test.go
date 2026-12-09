package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

func approvalsTestConfig(t *testing.T) config.Config {
	t.Helper()
	cfg := config.Defaults()
	cfg.Upstream.Socket = shortSocketPath(t, "approvals-upstream")
	startUnixDockerStub(t, cfg.Upstream.Socket)
	cfg.Log.AccessLog = false
	cfg.Metrics.Enabled = true
	cfg.Approvals.Enabled = true
	cfg.Approvals.Wait = "5s"
	return cfg
}

func approvalsTestRules(t *testing.T) []*filter.CompiledRule {
	t.Helper()
	var rules []*filter.CompiledRule
	for i, spec := range []filter.Rule{
		{Methods: []string{"POST"}, Pattern: "/containers/create", Action: filter.ActionDeny, Hold: true, Reason: "needs sign-off"},
		{Methods: []string{"GET"}, Pattern: "/**", Action: filter.ActionAllow},
		{Methods: []string{"*"}, Pattern: "/**", Action: filter.ActionDeny},
	} {
		spec.Index = i
		rule, err := filter.CompileRule(spec)
		if err != nil {
			t.Fatalf("compile rule %d: %v", i, err)
		}
		rules = append(rules, rule)
	}
	return rules
}

func TestServeRuntimeBuildsApprovalRegistryOnlyWhenEnabled(t *testing.T) {
	cfg := approvalsTestConfig(t)
	cfg.Approvals.Enabled = false
	off, err := newServeRuntime(&cfg, newDiscardLogger(), newServeTestDeps())
	if err != nil {
		t.Fatalf("newServeRuntime: %v", err)
	}
	if off.approvals != nil {
		t.Fatal("approvals off still built a registry")
	}
	if opts := approvalFilterOptions(&cfg, off, "docker", 0, 0); opts != nil {
		t.Fatalf("approvals off produced filter options: %+v", opts)
	}
	off.closeApprovals() // nil-safe

	cfg.Approvals.Enabled = true
	on, err := newServeRuntime(&cfg, newDiscardLogger(), newServeTestDeps())
	if err != nil {
		t.Fatalf("newServeRuntime: %v", err)
	}
	t.Cleanup(on.closeApprovals)
	if on.approvals == nil {
		t.Fatal("approvals on built no registry")
	}
	opts := approvalFilterOptions(&cfg, on, "docker", 0, 0)
	if opts == nil || opts.Registry != on.approvals || opts.Epoch != on.approvals.Epoch() {
		t.Fatalf("filter options = %+v, want the runtime registry at its active epoch", opts)
	}
	if opts.Wait != 5*time.Second || opts.MaxBodyBytes != cfg.Approvals.MaxBodyBytes {
		t.Fatalf("wait %v, max body %d: not taken from approvals.*", opts.Wait, opts.MaxBodyBytes)
	}
}

func TestApprovalGatesNameWhatStillRuns(t *testing.T) {
	cfg := config.Defaults()
	if got := strings.Join(approvalGates(&cfg), ","); got != "request body policy,resource limits" {
		t.Fatalf("gates = %q", got)
	}
	cfg.Clients.Profiles = []config.ClientProfileConfig{{
		Name:     "web",
		Response: config.ClientProfileResponseConfig{VisibleResourceLabels: []string{"app=web"}},
	}}
	if got := strings.Join(approvalGates(&cfg), ","); got != "request body policy,visibility,resource limits" {
		t.Fatalf("profile visibility gates = %q", got)
	}
	cfg.Clients.Profiles = nil
	cfg.Ownership.Owner = "team-a"
	cfg.Response.VisibleResourceLabels = []string{"app=web"}
	if got := strings.Join(approvalGates(&cfg), ","); got != "request body policy,ownership,visibility,resource limits" {
		t.Fatalf("gates = %q", got)
	}
}

// A hold rule on the real chain answers approval_pending, and the metrics
// scrape shows the ask.
func TestServeChainHoldRuleAsksAndRecordsMetrics(t *testing.T) {
	cfg := approvalsTestConfig(t)
	cfg.Approvals.Wait = "0s"
	deps := newServeTestDeps()
	runtime, err := newServeRuntime(&cfg, newDiscardLogger(), deps)
	if err != nil {
		t.Fatalf("newServeRuntime: %v", err)
	}
	t.Cleanup(runtime.closeApprovals)
	handler, teardown, _ := buildServeHandlerChainWithRuntime(serveHandlerBuild{
		Cfg: &cfg, Logger: newDiscardLogger(), Rules: approvalsTestRules(t), Deps: deps, Runtime: runtime,
	})
	t.Cleanup(teardown)

	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"Image":"alpine"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var body struct {
		Reason   string `json:"reason"`
		Approval struct {
			ID string `json:"id"`
		} `json:"approval"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	if rec.Code != http.StatusForbidden || body.Reason != filter.ReasonCodeApprovalPending || body.Approval.ID == "" {
		t.Fatalf("status %d body %s, want 403 approval_pending with an id", rec.Code, rec.Body.String())
	}
	if got := len(runtime.approvals.List(approvals.StatePending)); got != 1 {
		t.Fatalf("pending asks = %d, want 1", got)
	}

	scrape := httptest.NewRecorder()
	runtime.metrics.Handler().ServeHTTP(scrape, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, want := range []string{
		`sockguard_approval_requests_total{outcome="requested",profile="_anonymous"} 1`,
		`sockguard_approvals_pending{profile="_anonymous"} 1`,
	} {
		if !strings.Contains(scrape.Body.String(), want) {
			t.Errorf("metrics missing %q", want)
		}
	}
}

// A reload moves the registry to a new epoch: the old chain's waiter is woken
// canceled, and the new chain asks afresh.
func TestApprovalReloadEpochCancelsHoldsOfTheOldChain(t *testing.T) {
	cfg := approvalsTestConfig(t)
	deps := newServeTestDeps()
	runtime, err := newServeRuntime(&cfg, newDiscardLogger(), deps)
	if err != nil {
		t.Fatalf("newServeRuntime: %v", err)
	}
	t.Cleanup(runtime.closeApprovals)
	rules := approvalsTestRules(t)
	oldHandler, oldTeardown, _ := buildServeHandlerChainWithRuntime(serveHandlerBuild{
		Cfg: &cfg, Logger: newDiscardLogger(), Rules: rules, Deps: deps, Runtime: runtime,
	})
	t.Cleanup(oldTeardown)

	newReq := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"Image":"alpine"}`))
		r.Header.Set("Content-Type", "application/json")
		return r
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		oldHandler.ServeHTTP(rec, newReq())
		done <- rec
	}()
	deadline := time.Now().Add(5 * time.Second)
	for len(runtime.approvals.List(approvals.StatePending)) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the request never became a pending ask")
		}
		time.Sleep(2 * time.Millisecond)
	}

	epoch := approvalReloadEpoch(runtime)
	newCfg := cfg
	newCfg.Approvals.Wait = "0s"
	newHandler, newTeardown, _ := buildServeHandlerChainWithRuntime(serveHandlerBuild{
		Cfg: &newCfg, Logger: newDiscardLogger(), Rules: rules, Deps: deps, Runtime: runtime, ApprovalEpoch: epoch,
	})
	t.Cleanup(newTeardown)
	activateApprovalEpoch(runtime, epoch, newDiscardLogger())

	select {
	case rec := <-done:
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), filter.ReasonCodeApprovalCancelled) {
			t.Fatalf("old chain waiter = %d %s, want 403 "+filter.ReasonCodeApprovalCancelled, rec.Code, rec.Body.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a reload did not wake the old chain's waiter")
	}
	if got := runtime.approvals.Epoch(); got != epoch {
		t.Fatalf("active epoch = %d, want %d", got, epoch)
	}

	// The old chain can no longer ask; the new one can.
	rec := httptest.NewRecorder()
	oldHandler.ServeHTTP(rec, newReq())
	if !strings.Contains(rec.Body.String(), filter.ReasonCodeApprovalCancelled) {
		t.Fatalf("old chain after reload = %d %s, want "+filter.ReasonCodeApprovalCancelled, rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	newHandler.ServeHTTP(rec, newReq())
	if !strings.Contains(rec.Body.String(), filter.ReasonCodeApprovalPending) {
		t.Fatalf("new chain after reload = %d %s, want a fresh approval_pending", rec.Code, rec.Body.String())
	}
}

func TestApprovalShutdownWakesHeldRequests(t *testing.T) {
	cfg := approvalsTestConfig(t)
	cfg.Approvals.Wait = "55s"
	deps := newServeTestDeps()
	runtime, err := newServeRuntime(&cfg, newDiscardLogger(), deps)
	if err != nil {
		t.Fatalf("newServeRuntime: %v", err)
	}
	handler, teardown, _ := buildServeHandlerChainWithRuntime(serveHandlerBuild{
		Cfg: &cfg, Logger: newDiscardLogger(), Rules: approvalsTestRules(t), Deps: deps, Runtime: runtime,
	})
	t.Cleanup(teardown)

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"Image":"alpine"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		done <- rec
	}()
	deadline := time.Now().Add(5 * time.Second)
	for len(runtime.approvals.List(approvals.StatePending)) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the request never became a pending ask")
		}
		time.Sleep(2 * time.Millisecond)
	}
	runtime.closeApprovals()
	runtime.closeApprovals() // idempotent
	select {
	case rec := <-done:
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), filter.ReasonCodeApprovalCancelled) {
			t.Fatalf("shutdown = %d %s, want 403 "+filter.ReasonCodeApprovalCancelled, rec.Code, rec.Body.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown left a request blocked in its wait")
	}
}

// A reload revokes the old chain's approvals before the new chain is
// published, so no approval of the old policy can be consumed once clients
// reach the new one.
func TestSwapAfterApprovalEpochRevokesBeforePublishing(t *testing.T) {
	cfg := approvalsTestConfig(t)
	runtime, err := newServeRuntime(&cfg, newDiscardLogger(), newServeTestDeps())
	if err != nil {
		t.Fatalf("newServeRuntime: %v", err)
	}
	t.Cleanup(runtime.closeApprovals)

	b := approvals.Binding{Epoch: runtime.approvals.Epoch(), Profile: "p", Principal: "u", Method: "POST", Path: "/x"}
	fp := runtime.approvals.Fingerprint(b)
	e, _, err := runtime.approvals.Insert(approvals.NewAsk{Fingerprint: fp, Profile: "p", Render: []byte("r")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.approvals.Decide(e.ID, approvals.Decision{Approve: true, Seen: e.RenderSHA256, Approver: "t"}); err != nil {
		t.Fatal(err)
	}

	epoch := approvalReloadEpoch(runtime)
	published := false
	swapAfterApprovalEpoch(runtime, epoch, newDiscardLogger(), func() {
		published = true
		if got := runtime.approvals.Epoch(); got != epoch {
			t.Errorf("active epoch at publish = %d, want %d", got, epoch)
		}
		if _, err := runtime.approvals.Consume(fp, approvals.Digest{}); err == nil {
			t.Error("an approval of the old epoch was still consumable when the new chain was published")
		}
	})
	if !published {
		t.Fatal("the new chain was never published")
	}
}

// A new ask posts one signed notification, counted in the metrics, and a
// deduplicated retry posts nothing.
func TestApprovalWebhookNotifiesNewAsks(t *testing.T) {
	type post struct {
		sig  string
		body string
	}
	posts := make(chan post, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		posts <- post{r.Header.Get(approvals.WebhookSignatureHeader), string(b)}
	}))
	defer srv.Close()

	secret := strings.Repeat("s", 40)
	secretFile := filepath.Join(t.TempDir(), "hook.secret")
	if err := os.WriteFile(secretFile, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := approvalsTestConfig(t)
	cfg.Approvals.Webhook = config.ApprovalsWebhookConfig{URL: srv.URL, SecretFile: secretFile}
	runtime, err := newServeRuntime(&cfg, newDiscardLogger(), newServeTestDeps())
	if err != nil {
		t.Fatalf("newServeRuntime: %v", err)
	}
	t.Cleanup(runtime.closeApprovals)
	if runtime.approvalHook == nil {
		t.Fatal("approvalHook is nil with approvals.webhook set")
	}

	b := approvals.Binding{Epoch: runtime.approvals.Epoch(), Profile: "p", Principal: "u", Method: "POST", Path: "/x"}
	fp := runtime.approvals.Fingerprint(b)
	ask := approvals.NewAsk{Fingerprint: fp, Profile: "p", Render: []byte("r"), Info: approvals.Info{Method: "POST", Path: "/x"}}
	if _, disp, err := runtime.approvals.Insert(ask); err != nil || disp != approvals.Created {
		t.Fatalf("Insert = %v, %v", disp, err)
	}
	select {
	case got := <-posts:
		if want := approvals.SignWebhookBody([]byte(secret), []byte(got.body)); got.sig != want {
			t.Fatalf("signature = %q, want %q", got.sig, want)
		}
		if !strings.Contains(got.body, `"path":"/x"`) {
			t.Fatalf("body = %s", got.body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no webhook post for a new ask")
	}
	// The counter moves through the real newApprovalRegistry wiring. The post
	// is counted after the receiver answers, so poll briefly.
	const sentLine = `sockguard_approval_webhook_total{result="sent"} 1`
	var scrape string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		rec := httptest.NewRecorder()
		runtime.metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		scrape = rec.Body.String()
		if strings.Contains(scrape, sentLine) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(scrape, sentLine) {
		t.Fatalf("metrics scrape lacks %q:\n%s", sentLine, scrape)
	}
	if _, disp, _ := runtime.approvals.Insert(ask); disp != approvals.Deduplicated {
		t.Fatalf("second Insert disposition = %v, want Deduplicated", disp)
	}
	select {
	case got := <-posts:
		t.Fatalf("a deduplicated ask posted %s", got.body)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestApprovalWebhookRefusedAtStartup(t *testing.T) {
	cfg := approvalsTestConfig(t)
	cfg.Approvals.Webhook = config.ApprovalsWebhookConfig{URL: "http://hooks.example.com/x", SecretFile: filepath.Join(t.TempDir(), "absent")}
	if _, err := newServeRuntime(&cfg, newDiscardLogger(), newServeTestDeps()); err == nil || !strings.Contains(err.Error(), "webhook") {
		t.Fatalf("newServeRuntime error = %v, want a webhook refusal", err)
	}
}
