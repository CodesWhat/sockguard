package filter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// holdOperatorWait is the real wait the operator-driven tests give a request.
// It is far longer than any scheduling delay, and the operator goroutine below
// is bounded well inside it, so the wait never runs out under a decision.
const holdOperatorWait = 2 * time.Minute

// holdSafetyNet bounds the helpers that wait for the registry to reach a state
// (an ask pending, a waiter parked). The registry has no notification for
// either, so they poll its own state, never a wall-clock decision. The bound
// is only there so a broken test ends, and is far past any slow runner.
const holdSafetyNet = time.Minute

type operatorResult struct {
	id  string
	err error
}

// operatorDecides answers the first ask to become pending from its own
// goroutine. That goroutine never calls t.Fatal: a failure comes back on the
// channel, and awaitOperator reports it from the test goroutine.
func (h *holdHarness) operatorDecides(approve bool) <-chan operatorResult {
	out := make(chan operatorResult, 1)
	go func() {
		deadline := time.Now().Add(holdSafetyNet)
		for time.Now().Before(deadline) {
			if list := h.reg.List(approvals.StatePending); len(list) > 0 {
				e := list[0]
				_, err := h.reg.Decide(e.ID, approvals.Decision{Approve: approve, Seen: e.RenderSHA256, Approver: "test"})
				out <- operatorResult{id: e.ID, err: err}
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
		out <- operatorResult{err: errors.New("no ask became pending")}
	}()
	return out
}

// awaitOperator returns the id the operator decided, failing the test when the
// operator hit an error or never reported.
func (h *holdHarness) awaitOperator(ch <-chan operatorResult) string {
	h.t.Helper()
	select {
	case r := <-ch:
		if r.err != nil {
			h.t.Fatalf("operator: %v", r.err)
		}
		return r.id
	case <-time.After(holdOperatorWait):
		h.t.Fatal("operator never reported")
		return ""
	}
}

// waitForWaiter blocks until the request's approval wait is registered.
func (h *holdHarness) waitForWaiter() {
	h.t.Helper()
	deadline := time.Now().Add(holdSafetyNet)
	for h.reg.Stats().Waiters != 1 {
		if time.Now().After(deadline) {
			h.t.Fatal("approval wait did not register")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// holdMessage returns the client-facing message of a hold response.
func holdMessage(res holdResult) string {
	var body struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(res.rec.Body.Bytes(), &body)
	return body.Message
}

// An approval is bound to the listener the request arrived on, and the ask the
// operator sees and the audit record both name it.
func TestApprovalHoldBindsTheListener(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond, perProfile: 16})
	onListener := func(name string) holdResult {
		return h.doWithMeta(holdCreateRequest(holdAlpineBody), &logging.RequestMeta{ListenerName: name})
	}

	first := onListener("alpha")
	id := first.approvalID()
	if id == "" {
		t.Fatalf("no ask on the first request: %s", first.rec.Body.String())
	}
	ask, err := h.reg.Get(id)
	if err != nil {
		t.Fatalf("Get(%s) error = %v", id, err)
	}
	if ask.Info.Listener != "alpha" {
		t.Fatalf("ask listener = %q, want alpha", ask.Info.Listener)
	}
	if !strings.Contains(string(ask.Render), "alpha") {
		t.Fatalf("rendering does not name the listener:\n%s", ask.Render)
	}
	h.decide(id, true)

	other := onListener("beta")
	if other.status() != http.StatusForbidden || other.reason() != reasonCodeApprovalPending || other.approvalID() == id {
		t.Fatalf("other listener = %d %s, want a new pending ask", other.status(), other.rec.Body.String())
	}
	if got := len(h.forwardedRequests()); got != 0 {
		t.Fatalf("an approval for one listener forwarded a request from another (%d)", got)
	}
	if res := onListener("alpha"); res.status() != http.StatusOK {
		t.Fatalf("same listener retry = %d %s, want it forwarded", res.status(), res.rec.Body.String())
	}
}

// The operator sees the 1-based number of the rule that held the request.
func TestApprovalHoldRenderingNamesTheRuleNumber(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond})
	h.do(holdCreateRequest(holdAlpineBody))
	pending := h.reg.List(approvals.StatePending)
	if len(pending) != 1 {
		t.Fatalf("pending = %d, want 1", len(pending))
	}
	if want := `rule: 1 reason: "creates need sign-off"`; !strings.Contains(string(pending[0].Render), want) {
		t.Fatalf("rendering is missing %q:\n%s", want, pending[0].Render)
	}
	if pending[0].Info.Rule != 1 {
		t.Fatalf("info rule = %d, want 1", pending[0].Info.Rule)
	}
}

func TestApprovalHoldPendingMessageTails(t *testing.T) {
	tests := []struct {
		name     string
		wait     time.Duration
		grantTTL time.Duration
		want     string
		notWant  string
	}{
		{name: "no wait, no grant ttl", wait: 0, grantTTL: 0, want: "Not approved yet. Re-run the same command once approved.", notWant: "0s"},
		{name: "no wait, grant ttl", wait: 0, grantTTL: 10 * time.Minute, want: "Not approved yet. Re-run the same command within 10m once approved."},
		{name: "wait, no grant ttl", wait: 20 * time.Millisecond, grantTTL: 0, want: "Not approved within 20ms. Re-run the same command once approved.", notWant: "within 0s"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHoldHarness(t, holdHarnessConfig{wait: tt.wait})
			h.opts.GrantTTL = tt.grantTTL
			res := h.do(holdCreateRequest(holdAlpineBody))
			msg := holdMessage(res)
			if res.reason() != reasonCodeApprovalPending || !strings.Contains(msg, tt.want) {
				t.Fatalf("response %s, want approval_pending with %q", res.rec.Body.String(), tt.want)
			}
			if tt.notWant != "" && strings.Contains(msg, tt.notWant) {
				t.Fatalf("message %q contains %q", msg, tt.notWant)
			}
		})
	}
}

func TestApprovalHoldPendingResponseCarriesTheAskExpiry(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond})
	res := h.do(holdCreateRequest(holdAlpineBody))
	var body struct {
		Approval struct {
			ID      string `json:"id"`
			State   string `json:"state"`
			Expires string `json:"expires"`
		} `json:"approval"`
	}
	if err := json.Unmarshal(res.rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode %q: %v", res.rec.Body.String(), err)
	}
	ask, err := h.reg.Get(body.Approval.ID)
	if err != nil {
		t.Fatalf("Get(%s) error = %v", body.Approval.ID, err)
	}
	if want := ask.Expires.UTC().Format(time.RFC3339); body.Approval.Expires != want {
		t.Fatalf("approval expires = %q, want %q", body.Approval.Expires, want)
	}
	if body.Approval.State != string(approvals.StatePending) {
		t.Fatalf("approval state = %q, want pending", body.Approval.State)
	}
}

func TestApprovalHoldDenialNamesTheHold(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: holdOperatorWait})
	op := h.operatorDecides(false)
	res := h.do(holdCreateRequest(holdAlpineBody))
	id := h.awaitOperator(op)
	if want := "an operator denied this request (hold " + id + ")."; !strings.Contains(holdMessage(res), want) {
		t.Fatalf("denial message = %q, want it to contain %q", holdMessage(res), want)
	}
	again := h.do(holdCreateRequest(holdAlpineBody))
	if want := "an operator denied this request (hold " + id + ")."; !strings.Contains(holdMessage(again), want) {
		t.Fatalf("remembered denial message = %q, want it to contain %q", holdMessage(again), want)
	}
}

// An approval that lands just after the wait ended tells the client how long
// the retry has, or nothing when the grant has no ttl to name.
func TestApprovalHoldLateApprovalMessageTails(t *testing.T) {
	tests := []struct {
		name     string
		grantTTL time.Duration
		want     string
		notWant  string
	}{
		{name: "grant ttl", grantTTL: 10 * time.Minute, want: "It was approved just after the wait ended. Re-run the same command within 10m."},
		{name: "no grant ttl", grantTTL: 0, want: "It was approved just after the wait ended. Re-run the same command.", notWant: "within"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The wait runs on the real clock and the registry's deadline
			// check on the fake one, so a wait far longer than the test
			// keeps the waiter parked until the fake clock has moved past it.
			h := newHoldHarness(t, holdHarnessConfig{wait: time.Minute})
			h.opts.GrantTTL = tt.grantTTL
			done := make(chan holdResult, 1)
			go func() { done <- h.do(holdCreateRequest(holdAlpineBody)) }()
			e := h.waitPending()
			h.waitForWaiter()
			h.clock.Advance(2 * time.Minute)
			h.decide(e.ID, true)
			var res holdResult
			select {
			case res = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("the request never finished")
			}
			msg := holdMessage(res)
			if res.reason() != reasonCodeApprovalPending || !strings.Contains(msg, tt.want) {
				t.Fatalf("response %s, want approval_pending with %q", res.rec.Body.String(), tt.want)
			}
			if tt.notWant != "" && strings.Contains(msg, tt.notWant) {
				t.Fatalf("message %q contains %q", msg, tt.notWant)
			}
		})
	}
}

// With no wait the request answers pending at once, even when the operator
// approves the ask in the instant between its insert and its answer. The
// approval is the retry's to use.
func TestApprovalHoldNoWaitDoesNotForwardAnApprovalThatLandsAtOnce(t *testing.T) {
	var h *holdHarness
	h = newHoldHarness(t, holdHarnessConfig{wait: 0, observer: func(ev approvals.Event) {
		if ev.Type == approvals.EventRequested {
			h.decide(ev.Entry.ID, true)
		}
	}})
	res := h.do(holdCreateRequest(holdAlpineBody))
	msg := holdMessage(res)
	if res.status() != http.StatusForbidden || res.reason() != reasonCodeApprovalPending || !strings.Contains(msg, "Not approved yet.") {
		t.Fatalf("response %s, want a plain approval_pending", res.rec.Body.String())
	}
	if strings.Contains(msg, "approved just after") {
		t.Fatalf("message %q treats a zero wait as one that ran out", msg)
	}
	if len(h.forwardedRequests()) != 0 {
		t.Fatal("the request that asked forwarded itself")
	}
	if retry := h.do(holdCreateRequest(holdAlpineBody)); retry.status() != http.StatusOK {
		t.Fatalf("retry = %d %s, want the approval consumed", retry.status(), retry.rec.Body.String())
	}
}

// A request target one byte over the bound is refused for its target; one at
// the bound is not.
func TestApprovalHoldTargetLengthBoundary(t *testing.T) {
	probe := holdCreateRequest(holdAlpineBody)
	fixed := len(probe.URL.EscapedPath()) + len("name=")
	tests := []struct {
		name       string
		queryBytes int
		wantTarget bool
	}{
		{name: "at the bound", queryBytes: maxHoldTargetBytes - fixed, wantTarget: false},
		{name: "one over", queryBytes: maxHoldTargetBytes - fixed + 1, wantTarget: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond})
			req := holdCreateRequest(holdAlpineBody)
			req.URL.RawQuery = "name=" + strings.Repeat("a", tt.queryBytes)
			if got := len(req.URL.EscapedPath()) + len(req.URL.RawQuery); (got > maxHoldTargetBytes) != tt.wantTarget {
				t.Fatalf("target is %d bytes against a bound of %d", got, maxHoldTargetBytes)
			}
			res := h.do(req)
			if res.status() != http.StatusForbidden {
				t.Fatalf("status = %d, want 403: %s", res.status(), res.rec.Body.String())
			}
			if got := strings.Contains(holdMessage(res), notHoldableTarget); got != tt.wantTarget {
				t.Fatalf("message %q names the target length = %v, want %v", holdMessage(res), got, tt.wantTarget)
			}
		})
	}
}

func TestBoundedIDKeepsPrintableASCIIOnly(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "empty", in: "", want: ""},
		{name: "plain", in: "req-abc", want: "req-abc"},
		{name: "lowest printable byte", in: "!", want: "!"},
		{name: "highest printable byte", in: "~", want: "~"},
		{name: "both ends", in: "!a~", want: "!a~"},
		{name: "space", in: "a b", want: ""},
		{name: "delete", in: "a\x7fb", want: ""},
		{name: "control", in: "a\x00b", want: ""},
		{name: "non-ascii", in: "a\u00e9b", want: ""},
		{name: "at the length bound", in: strings.Repeat("a", 64), want: strings.Repeat("a", 64)},
		{name: "past the length bound", in: strings.Repeat("a", 65), want: strings.Repeat("a", 64)},
		{name: "bad byte past the length bound", in: strings.Repeat("a", 64) + " ", want: strings.Repeat("a", 64)},
	}
	for _, tt := range tests {
		if got := boundedID(tt.in); got != tt.want {
			t.Errorf("%s: boundedID(%q) = %q, want %q", tt.name, tt.in, got, tt.want)
		}
	}
}

func TestFlagCodes(t *testing.T) {
	if got := flagCodes(nil); got != nil {
		t.Fatalf("flagCodes(nil) = %#v, want nil", got)
	}
	if got := flagCodes([]approvals.Flag{}); got != nil {
		t.Fatalf("flagCodes(empty) = %#v, want nil", got)
	}
	got := flagCodes([]approvals.Flag{{Code: "a", Detail: "secret one"}, {Code: "b", Detail: "secret two"}})
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("flagCodes = %#v, want [a b]", got)
	}
}

// deadlineErrWriter refuses every read deadline with an error other than
// http.ErrNotSupported.
type deadlineErrWriter struct{ http.ResponseWriter }

func (deadlineErrWriter) SetReadDeadline(time.Time) error { return errors.New("deadline refused") }

func (w deadlineErrWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// unsupportedDeadlineWriter reports read deadlines as unsupported, which the
// hold flow treats as nothing to log.
type unsupportedDeadlineWriter struct{ http.ResponseWriter }

func (unsupportedDeadlineWriter) SetReadDeadline(time.Time) error { return http.ErrNotSupported }

func (w unsupportedDeadlineWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// brokenPipeWriter fails every body write, and accepts read deadlines.
type brokenPipeWriter struct{ http.ResponseWriter }

func (brokenPipeWriter) Write([]byte) (int, error)       { return 0, errors.New("broken pipe") }
func (brokenPipeWriter) SetReadDeadline(time.Time) error { return nil }
func (w brokenPipeWriter) Unwrap() http.ResponseWriter   { return w.ResponseWriter }

// The hold flow logs a failure to apply or clear the read deadline, or to
// write its response, and only then.
func TestApprovalHoldLogsOnlyRealFailures(t *testing.T) {
	const (
		deadlineNotApplied = "slowloris read deadline not applied"
		deadlineNotCleared = "failed to clear slowloris read deadline"
		encodeFailed       = "failed to encode"
	)
	privileged := `{"Image":"alpine","HostConfig":{"Privileged":true}}`
	tests := []struct {
		name   string
		body   string
		writer func(http.ResponseWriter) http.ResponseWriter
		want   []string
	}{
		{
			name:   "pending response on a writer that takes deadlines",
			body:   holdAlpineBody,
			writer: func(w http.ResponseWriter) http.ResponseWriter { return &deadlineCapturingWriter{ResponseWriter: w} },
		},
		{
			name:   "inspector refusal on a writer that takes deadlines",
			body:   privileged,
			writer: func(w http.ResponseWriter) http.ResponseWriter { return &deadlineCapturingWriter{ResponseWriter: w} },
		},
		{
			name:   "deadlines unsupported",
			body:   holdAlpineBody,
			writer: func(w http.ResponseWriter) http.ResponseWriter { return unsupportedDeadlineWriter{w} },
		},
		{
			name:   "deadlines refused",
			body:   holdAlpineBody,
			writer: func(w http.ResponseWriter) http.ResponseWriter { return deadlineErrWriter{w} },
			want:   []string{deadlineNotApplied, deadlineNotCleared},
		},
		{
			name:   "pending response cannot be written",
			body:   holdAlpineBody,
			writer: func(w http.ResponseWriter) http.ResponseWriter { return brokenPipeWriter{w} },
			want:   []string{"failed to encode approval response"},
		},
		{
			name:   "inspector refusal cannot be written",
			body:   privileged,
			writer: func(w http.ResponseWriter) http.ResponseWriter { return brokenPipeWriter{w} },
			want:   []string{"failed to encode denial response"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			h := newHoldHarness(t, holdHarnessConfig{wait: 10 * time.Millisecond, logger: logger})
			req := holdCreateRequest(tt.body)
			req = req.WithContext(logging.WithMeta(req.Context(), &logging.RequestMeta{}))
			h.handler.ServeHTTP(tt.writer(httptest.NewRecorder()), req)

			out := logs.String()
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("log is missing %q:\n%s", want, out)
				}
			}
			if len(tt.want) == 0 {
				for _, unwanted := range []string{deadlineNotApplied, deadlineNotCleared, encodeFailed} {
					if strings.Contains(out, unwanted) {
						t.Errorf("log carries %q though nothing failed:\n%s", unwanted, out)
					}
				}
			}
		})
	}
}

// bindRootHold is a container-create policy whose bind check needs the daemon
// root, which lookup answers.
func bindRootHold(lookup DaemonRootDirFunc) PolicyConfig {
	return PolicyConfig{ContainerCreate: ContainerCreateOptions{
		AllowedBindMounts:      []string{"/srv/app"},
		AllowedBindPropagation: []string{"rprivate"},
		DaemonRootDir:          lookup,
	}}
}

// A pre-flight refusal keeps the status the inspector chose instead of the
// generic 403.
func TestApprovalHoldPreflightRefusalKeepsTheInspectorStatus(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{
		wait:         10 * time.Millisecond,
		policyConfig: bindRootHold((&rootLookup{err: errors.New("connection refused")}).fn),
	})
	res := h.do(holdCreateRequest(bindsBody("/srv/app:/app")))
	if res.status() != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502; body %s", res.status(), res.rec.Body.String())
	}
	if res.meta.ReasonCode != reasonCodeRequestBodyInspectionFailed {
		t.Fatalf("reason code = %q, want %q", res.meta.ReasonCode, reasonCodeRequestBodyInspectionFailed)
	}
	if got := len(h.reg.List()); got != 0 {
		t.Fatalf("a refused pre-flight created %d entries", got)
	}
}

// The whole flow runs for a request with no access-log record on its context:
// the ask, the approval inside the wait, the second pass and the forward.
func TestApprovalHoldRunsWithoutRequestMeta(t *testing.T) {
	h := newHoldHarness(t, holdHarnessConfig{wait: holdOperatorWait})
	op := h.operatorDecides(true)
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, holdCreateRequest(holdAlpineBody))
	h.awaitOperator(op)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want the approved request forwarded; body %s", rec.Code, rec.Body.String())
	}
	if got := len(h.forwardedRequests()); got != 1 {
		t.Fatalf("forwarded %d requests, want 1", got)
	}

	denied := httptest.NewRecorder()
	h.opts.Wait = 10 * time.Millisecond
	h.handler.ServeHTTP(denied, holdCreateRequest(`{"Image":"busybox"}`))
	if denied.Code != http.StatusForbidden || !strings.Contains(denied.Body.String(), reasonCodeApprovalPending) {
		t.Fatalf("second request = %d %s, want a pending ask", denied.Code, denied.Body.String())
	}
}

// The second pass reads the body again for a rule that matches on it.
func TestApprovalHoldRedecideKeepsTheBodyForABodyMatchingRule(t *testing.T) {
	// The rule ahead of the hold rule denies a body the request does not carry.
	// A second pass that evaluated an empty body would stop at it.
	rules := []*CompiledRule{
		mustCompileRule(t, Rule{Methods: []string{"POST"}, Pattern: "/containers/create", Action: ActionDeny, Index: 0,
			Body: map[string][]string{"Image": {"busybox"}}}),
		mustCompileRule(t, Rule{Methods: []string{"POST"}, Pattern: "/containers/create", Action: ActionDeny, Hold: true, Index: 1,
			Body: map[string][]string{"Image": {"alpine*"}}}),
		mustCompileRule(t, Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Index: 2}),
	}
	h := newHoldHarness(t, holdHarnessConfig{wait: holdOperatorWait, rules: rules})
	op := h.operatorDecides(true)
	res := h.do(holdCreateRequest(holdAlpineBody))
	h.awaitOperator(op)
	if res.status() != http.StatusOK {
		t.Fatalf("status = %d, want the approved request forwarded; body %s", res.status(), res.rec.Body.String())
	}
	fwd := h.forwardedRequests()
	if len(fwd) != 1 || fwd[0].Body != holdAlpineBody {
		t.Fatalf("forwarded = %+v, want one request carrying the original body", fwd)
	}
}

// A request that appears as a pending ask between the first lookup and the
// consume joins that ask instead of going round again.
func TestApprovalHoldJoinsAnAskThatAppearsDuringPreflight(t *testing.T) {
	var h *holdHarness
	var nested atomic.Bool
	var nestedReason, nestedID atomic.Value
	h = newHoldHarness(t, holdHarnessConfig{
		wait: 10 * time.Millisecond,
		policyConfig: PolicyConfig{Exec: ExecOptions{
			AllowRootUser:   true,
			AllowedCommands: [][]string{{"sh", "-c", "id"}},
			InspectTarget: func(context.Context, string) (ExecTargetInspectResult, bool, error) {
				if nested.CompareAndSwap(false, true) {
					first := h.do(holdExecRequest("web"))
					nestedReason.Store(first.reason())
					nestedID.Store(first.approvalID())
				}
				return ExecTargetInspectResult{ContainerID: strings.Repeat("a", 64)}, true, nil
			},
		}},
	})
	res := h.do(holdExecRequest("web"))
	if got, _ := nestedReason.Load().(string); got != reasonCodeApprovalPending {
		t.Fatalf("the request that raced ahead = %q, want approval_pending", got)
	}
	if res.status() != http.StatusForbidden || res.reason() != reasonCodeApprovalPending {
		t.Fatalf("status %d body %s, want 403 approval_pending joined to the other ask", res.status(), res.rec.Body.String())
	}
	if got := len(h.reg.List(approvals.StatePending)); got != 1 {
		t.Fatalf("pending asks = %d, want the two requests to share one", got)
	}
	if res.approvalID() == "" {
		t.Fatalf("response names no hold: %s", res.rec.Body.String())
	}
	if first, _ := nestedID.Load().(string); first == "" || res.approvalID() != first {
		t.Fatalf("outer request names hold %q, want it to join the ask %q the raced request made", res.approvalID(), first)
	}
}

// The consume failures reachable at the end of a redecide are each a refusal,
// and none of them forwards the request. The exec target inspector runs once for
// the ask and once for the redecide, so the second call is where the registry
// or the daemon moves under the approved request.
func TestApprovalHoldRedecideRefusesWhenTheConsumeFails(t *testing.T) {
	tests := []struct {
		name       string
		onRedecide func(h *holdHarness) string
		wantReason string
		wantText   string
		// wantForwarded counts the requests that legitimately reached the
		// upstream: only the one that used the approval, never the redecide.
		wantForwarded int
	}{
		{
			name: "container behind the name changed",
			onRedecide: func(*holdHarness) string {
				return strings.Repeat("b", 64)
			},
			wantReason: reasonCodeApprovalStale,
			wantText:   "the request changed after it was held. Ask again.",
		},
		{
			name: "grant ran out",
			onRedecide: func(h *holdHarness) string {
				h.clock.Advance(11 * time.Minute)
				return strings.Repeat("a", 64)
			},
			wantReason: reasonCodeApprovalExpired,
			wantText:   "the approval for this request expired before it was used (hold ",
		},
		{
			name: "policy reload canceled the approval",
			onRedecide: func(h *holdHarness) string {
				if err := h.reg.ActivateEpoch(h.reg.ReserveEpoch()); err != nil {
					t.Errorf("ActivateEpoch: %v", err)
				}
				return strings.Repeat("a", 64)
			},
			wantReason: reasonCodeApprovalCancelled,
			wantText:   "the hold was canceled by a policy reload or a shutdown. Run the command again.",
		},
		{
			// The approval was used by another request, and the replacement ask
			// for the same fingerprint was then denied, so the redecide finds a
			// denied entry under its fingerprint.
			name: "approval used elsewhere then the replacement ask denied",
			onRedecide: func(h *holdHarness) string {
				h.opts.Wait = 0
				if retry := h.do(holdExecRequest("web")); retry.status() != http.StatusOK {
					t.Errorf("the request that used the approval = %d %s", retry.status(), retry.rec.Body.String())
				}
				ask := h.do(holdExecRequest("web"))
				if ask.reason() != reasonCodeApprovalPending {
					t.Errorf("replacement ask = %d %s, want approval_pending", ask.status(), ask.rec.Body.String())
				}
				h.decide(ask.approvalID(), false)
				return strings.Repeat("a", 64)
			},
			wantReason:    reasonCodeApprovalDenied,
			wantText:      "an operator denied this request (hold ",
			wantForwarded: 1,
		},
		{
			name: "registry closed",
			onRedecide: func(h *holdHarness) string {
				h.reg.Close()
				return strings.Repeat("a", 64)
			},
			wantReason: reasonCodeApprovalCancelled,
			wantText:   "the hold was canceled by a policy reload or a shutdown. Run the command again.",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var h *holdHarness
			var calls atomic.Int64
			h = newHoldHarness(t, holdHarnessConfig{
				wait: holdOperatorWait,
				policyConfig: PolicyConfig{Exec: ExecOptions{
					AllowRootUser:   true,
					AllowedCommands: [][]string{{"sh", "-c", "id"}},
					InspectTarget: func(context.Context, string) (ExecTargetInspectResult, bool, error) {
						if calls.Add(1) == 2 {
							return ExecTargetInspectResult{ContainerID: tt.onRedecide(h)}, true, nil
						}
						return ExecTargetInspectResult{ContainerID: strings.Repeat("a", 64)}, true, nil
					},
				}},
			})
			op := h.operatorDecides(true)
			res := h.do(holdExecRequest("web"))
			h.awaitOperator(op)
			if res.status() != http.StatusForbidden || res.reason() != tt.wantReason {
				t.Fatalf("status %d body %s, want 403 %s", res.status(), res.rec.Body.String(), tt.wantReason)
			}
			if got := holdMessage(res); !strings.Contains(got, tt.wantText) {
				t.Fatalf("message = %q, want it to contain %q", got, tt.wantText)
			}
			if res.meta.ReasonCode != tt.wantReason || res.meta.Decision != string(ActionDeny) {
				t.Fatalf("meta = %+v, want a deny with reason %s", res.meta, tt.wantReason)
			}
			if got := calls.Load(); got < 2 {
				t.Fatalf("inspector ran %d times, want the ask and the redecide", got)
			}
			if got := len(h.forwardedRequests()); got != tt.wantForwarded {
				t.Fatalf("upstream saw %d requests, want %d", got, tt.wantForwarded)
			}
		})
	}
}
