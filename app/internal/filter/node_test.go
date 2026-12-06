package filter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// nodeAt is a fake daemon holding one node at version 42 with these labels.
func nodeAt(labels map[string]string) NodeInspectFunc {
	return func(context.Context, string) (NodeInspectResult, bool, error) {
		return NodeInspectResult{Version: 42, Labels: labels}, true, nil
	}
}

func TestNodeInspectDeniesRoleChangesByDefault(t *testing.T) {
	policy := newNodePolicy(NodeOptions{})
	req := httptest.NewRequest(http.MethodPost, "/nodes/node-1/update?version=42", strings.NewReader(`{"Role":"manager"}`))

	denyReason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if denyReason != "node update denied: role changes are not allowed" {
		t.Fatalf("denyReason = %q, want role denial", denyReason)
	}
}

func TestNodeInspectDeniesAvailabilityChangesByDefault(t *testing.T) {
	policy := newNodePolicy(NodeOptions{})
	req := httptest.NewRequest(http.MethodPost, "/nodes/node-1/update?version=42", strings.NewReader(`{"Availability":"drain"}`))

	denyReason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if denyReason != "node update denied: availability changes are not allowed" {
		t.Fatalf("denyReason = %q, want availability denial", denyReason)
	}
}

func TestNodeInspectDeniesNameChangesByDefault(t *testing.T) {
	policy := newNodePolicy(NodeOptions{})
	req := httptest.NewRequest(http.MethodPost, "/nodes/node-1/update?version=42", strings.NewReader(`{"Name":"node-renamed"}`))

	denyReason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if denyReason != "node update denied: name changes are not allowed" {
		t.Fatalf("denyReason = %q, want name denial", denyReason)
	}
}

func TestNodeInspectDeniesArbitraryLabelMutationByDefault(t *testing.T) {
	policy := newNodePolicy(NodeOptions{InspectNode: nodeAt(nil)})
	req := httptest.NewRequest(http.MethodPost, "/nodes/node-1/update?version=42", strings.NewReader(`{"Labels":{"env":"prod"}}`))

	denyReason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if denyReason != "node update denied: label mutation is not allowed" {
		t.Fatalf("denyReason = %q, want label mutation denial", denyReason)
	}
}

func TestNodeInspectAllowsSpecFieldChangesWhenConfigured(t *testing.T) {
	tests := []struct {
		name string
		opts NodeOptions
		body string
	}{
		{
			name: "role",
			opts: NodeOptions{AllowRoleChange: true, InspectNode: nodeAt(nil)},
			body: `{"Role":"manager"}`,
		},
		{
			name: "availability",
			opts: NodeOptions{AllowAvailabilityChange: true, InspectNode: nodeAt(nil)},
			body: `{"Availability":"drain"}`,
		},
		{
			name: "name",
			opts: NodeOptions{AllowNameChange: true, InspectNode: nodeAt(nil)},
			body: `{"Name":"node-renamed"}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := newNodePolicy(tt.opts)
			req := httptest.NewRequest(http.MethodPost, "/nodes/node-1/update?version=42", strings.NewReader(tt.body))

			denyReason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if denyReason != "" {
				t.Fatalf("denyReason = %q, want allow", denyReason)
			}
		})
	}
}

func TestNodeInspectAllowsConfiguredLabelKeyAndPreservesBody(t *testing.T) {
	policy := newNodePolicy(NodeOptions{
		AllowedLabelKeys: []string{"com.example.safe"},
		InspectNode:      nodeAt(nil),
	})
	payload := []byte(`{"Labels":{"com.example.safe":"value"}}`)
	req := httptest.NewRequest(http.MethodPost, "/v1.54/nodes/node-1/update?version=42", bytes.NewReader(payload))

	denyReason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if denyReason != "" {
		t.Fatalf("denyReason = %q, want allow", denyReason)
	}

	body, readErr := io.ReadAll(req.Body)
	if readErr != nil {
		t.Fatalf("ReadAll() error = %v", readErr)
	}
	if !bytes.Equal(body, payload) {
		t.Fatalf("body = %q, want %q", string(body), string(payload))
	}
}

func TestNodeInspectAllowsDefaultOwnerLabelPattern(t *testing.T) {
	policy := newNodePolicy(NodeOptions{InspectNode: nodeAt(nil)})
	req := httptest.NewRequest(http.MethodPost, "/nodes/node-1/update?version=42", strings.NewReader(`{"Labels":{"com.sockguard.owner":"job-123"}}`))

	denyReason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if denyReason != "" {
		t.Fatalf("denyReason = %q, want allow", denyReason)
	}
}

func TestNodeInspectDeniesExtraLabelsWithConfiguredLabelKey(t *testing.T) {
	policy := newNodePolicy(NodeOptions{
		AllowedLabelKeys: []string{"com.sockguard.owner"},
		InspectNode:      nodeAt(nil),
	})
	req := httptest.NewRequest(http.MethodPost, "/nodes/node-1/update?version=42", strings.NewReader(`{
		"Labels": {
			"com.sockguard.owner": "job-123",
			"env": "prod"
		}
	}`))

	denyReason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if denyReason != "node update denied: label mutation is not allowed" {
		t.Fatalf("denyReason = %q, want label mutation denial", denyReason)
	}
}

func TestNodeInspectAllowsArbitraryLabelsWhenConfigured(t *testing.T) {
	policy := newNodePolicy(NodeOptions{AllowLabelMutation: true})
	req := httptest.NewRequest(http.MethodPost, "/nodes/node-1/update?version=42", strings.NewReader(`{"Labels":{"env":"prod"}}`))

	denyReason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if denyReason != "" {
		t.Fatalf("denyReason = %q, want allow", denyReason)
	}
}

func TestNodeInspectMalformedJSONWithLogger(t *testing.T) {
	logs := &collectingHandler{}
	logger := slog.New(logs)
	policy := newNodePolicy(NodeOptions{})

	req := httptest.NewRequest(http.MethodPost, "/nodes/node-1/update?version=42", strings.NewReader("{bad json"))
	reason, err := policy.inspect(logger, req, NormalizePath(req.URL.Path))
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if !strings.Contains(reason, "request body could not be inspected") {
		t.Fatalf("reason = %q, want deny (fail-closed)", reason)
	}
	if len(logs.snapshot()) != 1 {
		t.Fatalf("log records = %d, want 1", len(logs.snapshot()))
	}
}

func TestNodeInspectNilAndNonPostRequestsReturnEmpty(t *testing.T) {
	policy := newNodePolicy(NodeOptions{})

	tests := []struct {
		name           string
		req            *http.Request
		normalizedPath string
	}{
		{name: "nil request", req: nil, normalizedPath: "/nodes/node-1/update"},
		{name: "non-post", req: httptest.NewRequest(http.MethodGet, "/nodes/node-1/update", strings.NewReader(`{"Name":"node-1"}`)), normalizedPath: "/nodes/node-1/update"},
		{name: "non-node-update", req: httptest.NewRequest(http.MethodPost, "/nodes/node-1", strings.NewReader(`{"Name":"node-1"}`)), normalizedPath: "/nodes/node-1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reason, err := policy.inspect(nil, tt.req, tt.normalizedPath)
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != "" {
				t.Fatalf("reason = %q, want empty", reason)
			}
		})
	}
}

func TestNodeInspectReadBodyError(t *testing.T) {
	policy := newNodePolicy(NodeOptions{})
	req := httptest.NewRequest(http.MethodPost, "/nodes/node-1/update", nil)
	req.Body = &readErrorReadCloser{readErr: io.ErrUnexpectedEOF}

	reason, err := policy.inspect(nil, req, "/nodes/node-1/update")
	if reason != "" {
		t.Fatalf("inspect() reason = %q, want empty", reason)
	}
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("inspect() error = %v, want wrapped unexpected EOF", err)
	}
}

func TestNodeInspectOversizedBody(t *testing.T) {
	policy := newNodePolicy(NodeOptions{})
	payload := strings.Repeat("x", maxNodeBodyBytes+1)
	req := httptest.NewRequest(http.MethodPost, "/nodes/node-1/update", strings.NewReader(payload))

	// An oversized body is a 413 rejection, not a 403 string denial — matching
	// the other body-limited inspectors.
	reason, err := policy.inspect(nil, req, "/nodes/node-1/update")
	if reason != "" {
		t.Fatalf("reason = %q, want empty (rejection carried by error)", reason)
	}
	rejection, ok := requestRejectionFromError(err)
	if !ok {
		t.Fatalf("inspect() error = %v, want request rejection", err)
	}
	if rejection.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("rejection status = %d, want %d", rejection.status, http.StatusRequestEntityTooLarge)
	}
	if !strings.HasPrefix(rejection.reason, "node update denied: request body exceeds") {
		t.Fatalf("rejection reason = %q, want oversized body denial", rejection.reason)
	}
}

func TestNodeInspectEmptyBodyReturnsEmpty(t *testing.T) {
	policy := newNodePolicy(NodeOptions{})
	req := httptest.NewRequest(http.MethodPost, "/nodes/node-1/update", strings.NewReader(""))

	reason, err := policy.inspect(nil, req, "/nodes/node-1/update")
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestNodeInspectFieldDecodeErrorsFailClosed(t *testing.T) {
	// A field-level type mismatch must deny (fail-closed), consistent with the
	// swarm inspectors, rather than forward an uninspectable body to Docker.
	tests := []struct {
		name string
		body string
	}{
		{name: "role", body: `{"Role":42}`},
		{name: "availability", body: `{"Availability":42}`},
		{name: "name", body: `{"Name":42}`},
		{name: "labels", body: `{"Labels":[]}`},
		{name: "non-object body", body: `[1,2,3]`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := &collectingHandler{}
			logger := slog.New(logs)
			policy := newNodePolicy(NodeOptions{})
			req := httptest.NewRequest(http.MethodPost, "/nodes/node-1/update", strings.NewReader(tt.body))

			reason, err := policy.inspect(logger, req, "/nodes/node-1/update")
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if !strings.Contains(reason, "request body could not be inspected") {
				t.Fatalf("reason = %q, want deny", reason)
			}
			if records := logs.snapshot(); len(records) != 1 {
				t.Fatalf("log records = %d, want 1", len(records))
			}
		})
	}
}

func TestNodeFieldHelpersCoverNullAndInvalidValues(t *testing.T) {
	if value, present, err := nodeStringField(json.RawMessage("null")); err != nil || present || value != "" {
		t.Fatalf("nodeStringField(null) = %q, %v, %v; want empty, false, nil", value, present, err)
	}
	if value, present, err := nodeStringField(json.RawMessage("42")); err == nil || !present || value != "" {
		t.Fatalf("nodeStringField(number) = %q, %v, %v; want empty, true, error", value, present, err)
	}

	if labels, present, err := nodeLabelsField(nil); err != nil || present || labels != nil {
		t.Fatalf("nodeLabelsField(nil) = %#v, %v, %v; want nil, false, nil", labels, present, err)
	}
	if labels, present, err := nodeLabelsField(json.RawMessage("null")); err != nil || !present || labels != nil {
		t.Fatalf("nodeLabelsField(null) = %#v, %v, %v; want nil, true, nil", labels, present, err)
	}
	if labels, present, err := nodeLabelsField(json.RawMessage("[]")); err == nil || !present || labels != nil {
		t.Fatalf("nodeLabelsField(array) = %#v, %v, %v; want nil, true, error", labels, present, err)
	}
}

func TestMiddlewareDeniesNodeUpdateNameChangeWhenRuleAllows(t *testing.T) {
	rule, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/nodes/*/update", Action: ActionAllow, Index: 0})
	if err != nil {
		t.Fatalf("CompileRule failed: %v", err)
	}

	handler := verboseMiddleware([]*CompiledRule{rule}, testLogger())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected node update to be denied before reaching inner handler")
	}))

	req := httptest.NewRequest(http.MethodPost, "/nodes/node-1/update?version=42", strings.NewReader(`{"Name":"node-renamed"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Reason != "node update denied: name changes are not allowed" {
		t.Fatalf("reason = %q, want name denial", body.Reason)
	}
}

// A node update replaces the whole label map, so the submitted map is judged
// against the labels the node holds at the caller's version: a label outside
// the allowlist can't be added, changed or dropped by omission.
func TestNodeInspectLabelReplacement(t *testing.T) {
	const denied = "node update denied: label mutation is not allowed"
	held := map[string]string{"com.example.safe": "1", "tier": "prod", "zone": "a"}
	for _, tt := range []struct {
		name    string
		current map[string]string
		body    string
		allowed []string
		want    string
	}{
		{name: "labels omitted drop every protected label", current: held, body: `{"Role":"worker"}`, want: denied},
		{name: "labels null drop every protected label", current: held, body: `{"Labels":null}`, want: denied},
		{name: "empty map drops every protected label", current: held, body: `{"Labels":{}}`, want: denied},
		{name: "partial map drops a protected label", current: held, body: `{"Labels":{"tier":"prod","com.example.safe":"2"}}`, allowed: []string{"com.example.safe"}, want: denied},
		{name: "protected label changed", current: held, body: `{"Labels":{"tier":"dev","zone":"a","com.example.safe":"1"}}`, allowed: []string{"com.example.safe"}, want: denied},
		{name: "protected label added", current: held, body: `{"Labels":{"tier":"prod","zone":"a","new":"x","com.example.safe":"1"}}`, allowed: []string{"com.example.safe"}, want: denied},
		{name: "protected labels kept, allowed key changed", current: held, body: `{"Labels":{"tier":"prod","zone":"a","com.example.safe":"2"}}`, allowed: []string{"com.example.safe"}},
		{name: "protected labels kept, allowed key added", current: map[string]string{"tier": "prod"}, body: `{"Labels":{"tier":"prod","com.example.safe":"2"}}`, allowed: []string{"com.example.safe"}},
		{name: "protected labels kept, allowed key removed by omission", current: held, body: `{"Labels":{"tier":"prod","zone":"a"}}`, allowed: []string{"com.example.safe"}},
		{name: "unchanged map with no other change", current: held, body: `{"Labels":{"com.example.safe":"1","tier":"prod","zone":"a"}}`, allowed: []string{"com.example.safe"}},
		{name: "nothing held, nothing sent", current: nil, body: `{"Role":"worker"}`},
		{name: "only an allowed key held, labels omitted", current: map[string]string{"com.example.safe": "1"}, body: `{"Role":"worker"}`, allowed: []string{"com.example.safe"}},
		{name: "owner label cleared", current: map[string]string{defaultOwnerLabelKey: "job-1"}, body: `{"Labels":{"com.sockguard.owner":""}}`, want: denied},
		{name: "owner label replaced", current: map[string]string{defaultOwnerLabelKey: "job-1", "tier": "prod"}, body: `{"Labels":{"com.sockguard.owner":"job-2","tier":"prod"}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			policy := newNodePolicy(NodeOptions{AllowRoleChange: true, AllowedLabelKeys: tt.allowed, InspectNode: nodeAt(tt.current)})
			req := httptest.NewRequest(http.MethodPost, "/nodes/node-1/update?version=42", strings.NewReader(tt.body))
			reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.want {
				t.Fatalf("reason = %q, want %q", reason, tt.want)
			}
		})
	}
}

func TestNodeInspectLabelReplacementFailsClosed(t *testing.T) {
	for _, tt := range []struct {
		name       string
		target     string
		inspect    NodeInspectFunc
		wantStatus int
	}{
		{name: "no inspector", target: "/nodes/node-1/update?version=42", wantStatus: http.StatusBadGateway},
		{name: "lookup failure", target: "/nodes/node-1/update?version=42", inspect: func(context.Context, string) (NodeInspectResult, bool, error) {
			return NodeInspectResult{}, false, errors.New("daemon down")
		}, wantStatus: http.StatusBadGateway},
		{name: "node gone", target: "/nodes/node-1/update?version=42", inspect: func(context.Context, string) (NodeInspectResult, bool, error) {
			return NodeInspectResult{}, false, nil
		}, wantStatus: http.StatusNotFound},
		{name: "stale version", target: "/nodes/node-1/update?version=41", inspect: nodeAt(nil), wantStatus: http.StatusConflict},
		{name: "missing version", target: "/nodes/node-1/update", inspect: nodeAt(nil), wantStatus: http.StatusBadRequest},
		{name: "repeated version", target: "/nodes/node-1/update?version=42&version=42", inspect: nodeAt(nil), wantStatus: http.StatusBadRequest},
	} {
		t.Run(tt.name, func(t *testing.T) {
			policy := newNodePolicy(NodeOptions{InspectNode: tt.inspect})
			req := httptest.NewRequest(http.MethodPost, tt.target, strings.NewReader(`{"Labels":{"com.sockguard.owner":"job-1"}}`))
			reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path))
			if reason != "" {
				t.Fatalf("reason = %q, want rejection carried by error", reason)
			}
			rejection, ok := requestRejectionFromError(err)
			if !ok || rejection.status != tt.wantStatus || !rejection.hard {
				t.Fatalf("error = %v, want hard rejection with status %d", err, tt.wantStatus)
			}
		})
	}
}

func TestNodeInspectLabelMutationAllowedNeedsNoLookup(t *testing.T) {
	policy := newNodePolicy(NodeOptions{AllowLabelMutation: true, AllowRoleChange: true, InspectNode: func(context.Context, string) (NodeInspectResult, bool, error) {
		t.Fatal("inspector called although label mutation is allowed")
		return NodeInspectResult{}, false, nil
	}})
	req := httptest.NewRequest(http.MethodPost, "/nodes/node-1/update?version=42", strings.NewReader(`{"Role":"worker"}`))
	if reason, err := policy.inspect(nil, req, NormalizePath(req.URL.Path)); reason != "" || err != nil {
		t.Fatalf("inspect() = %q, %v, want allow", reason, err)
	}
}

func TestNodeUpdateIdentifier(t *testing.T) {
	for path, want := range map[string]string{"/nodes/abc/update": "abc", "/nodes//update": "", "/nodes/abc": "", "/swarm/update": ""} {
		if got, ok := nodeUpdateIdentifier(path); got != want || ok != (want != "") {
			t.Errorf("nodeUpdateIdentifier(%q) = %q, %v", path, got, ok)
		}
	}
}

func TestNewDockerNodeInspector(t *testing.T) {
	for _, tt := range []struct {
		name       string
		status     int
		body       string
		wantFound  bool
		wantErr    bool
		wantLabels map[string]string
	}{
		{name: "found", status: 200, body: `{"Version":{"Index":42},"Spec":{"Labels":{"a":"b"}}}`, wantFound: true, wantLabels: map[string]string{"a": "b"}},
		{name: "no labels", status: 200, body: `{"Version":{"Index":42},"Spec":{}}`, wantFound: true},
		{name: "not found", status: 404, body: `{}`},
		{name: "daemon error", status: 500, body: `{}`, wantErr: true},
		{name: "missing version", status: 200, body: `{"Spec":{}}`, wantErr: true},
		{name: "malformed", status: 200, body: `{`, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inspect := NewDockerNodeInspectorWithRoundTripper(roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodGet || r.URL.Path != "/nodes/node-1" {
					t.Errorf("inspect request = %s %s", r.Method, r.URL.Path)
				}
				return dockerInspectResponse(tt.status, tt.body), nil
			}))
			got, found, err := inspect(context.Background(), "node-1")
			if (err != nil) != tt.wantErr || found != tt.wantFound {
				t.Fatalf("found = %v, err = %v", found, err)
			}
			if found && (got.Version != 42 || len(got.Labels) != len(tt.wantLabels) || got.Labels["a"] != tt.wantLabels["a"]) {
				t.Fatalf("result = %+v", got)
			}
		})
	}
	failing := NewDockerNodeInspectorWithRoundTripper(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("down")
	}))
	if _, _, err := failing(context.Background(), "node-1"); err == nil {
		t.Fatal("transport failure returned no error")
	}
}
