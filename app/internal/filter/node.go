package filter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

const (
	maxNodeBodyBytes       = 256 << 10 // 256 KiB
	defaultOwnerLabelKey   = "com.sockguard.owner"
	nodeUpdateDenyPrefix   = "node update denied"
	nodeDecodeDebugMessage = "node update request body could not be decoded for Sockguard policy inspection; deferring to Docker validation"
)

// NodeOptions configures request-body inspection for node updates.
type NodeOptions struct {
	AllowNameChange         bool
	AllowRoleChange         bool
	AllowAvailabilityChange bool
	AllowLabelMutation      bool
	AllowedLabelKeys        []string
	// InspectNode reads the node's current version and labels. A node update
	// replaces the whole label map, so with allow_label_mutation off the
	// submitted map can only be judged against the labels it replaces. A nil
	// value fails closed for any update that reaches the label check.
	InspectNode NodeInspectFunc
}

// NodeInspectResult is the part of GET /nodes/{id} a label check needs.
type NodeInspectResult struct {
	Version uint64
	Labels  map[string]string
}

// NodeInspectFunc looks a node up by ID or name. found=false with err=nil
// means the node does not exist (404).
type NodeInspectFunc func(ctx context.Context, id string) (NodeInspectResult, bool, error)

type nodePolicy struct {
	allowNameChange         bool
	allowRoleChange         bool
	allowAvailabilityChange bool
	allowLabelMutation      bool
	allowedLabelKeys        []string
	inspectNode             NodeInspectFunc
}

type nodeUpdateRequest struct {
	Name         json.RawMessage `json:"Name"`
	Labels       json.RawMessage `json:"Labels"`
	Role         json.RawMessage `json:"Role"`
	Availability json.RawMessage `json:"Availability"`
}

func newNodePolicy(opts NodeOptions) nodePolicy {
	return nodePolicy{
		allowNameChange:         opts.AllowNameChange,
		allowRoleChange:         opts.AllowRoleChange,
		allowAvailabilityChange: opts.AllowAvailabilityChange,
		allowLabelMutation:      opts.AllowLabelMutation,
		allowedLabelKeys:        normalizeNodeAllowedLabelKeys(opts.AllowedLabelKeys),
		inspectNode:             opts.InspectNode,
	}
}

func (p nodePolicy) inspect(logger *slog.Logger, r *http.Request, normalizedPath string) (string, error) {
	if r == nil || r.Method != http.MethodPost || !isNodeUpdatePath(normalizedPath) || r.Body == nil {
		return "", nil
	}

	body, err := readBoundedBody(r, maxNodeBodyBytes)
	if err != nil {
		if isBodyTooLargeError(err) {
			return "", newRequestRejectionError(http.StatusRequestEntityTooLarge, fmt.Sprintf("%s: request body exceeds %d byte limit", nodeUpdateDenyPrefix, maxNodeBodyBytes))
		}
		return "", fmt.Errorf("read body: %w", err)
	}

	if len(body) == 0 {
		return "", nil
	}

	var req nodeUpdateRequest
	if err := decodePolicySubsetJSON(body, &req); err != nil {
		logNodeDecodeDefer(logger, r, err)
		return nodeUpdateDenyPrefix + ": request body could not be inspected", nil
	}

	// A field-level type mismatch (e.g. Role/Name as a number, Labels as an
	// array) surfaces here because nodeUpdateRequest captures fields as
	// json.RawMessage. Fail closed — deny rather than forward an uninspectable
	// body — matching every swarm inspector.
	denyReason, labels, err := p.denyReason(req)
	if err != nil {
		logNodeDecodeDefer(logger, r, err)
		return nodeUpdateDenyPrefix + ": request body could not be inspected", nil
	}
	if denyReason != "" || p.allowLabelMutation {
		return denyReason, nil
	}
	return p.denyLabelReplacementReason(logger, r, normalizedPath, labels)
}

// denyLabelReplacementReason judges the submitted label map against the
// labels the node holds at the version the caller sent. dockerd copies
// NodeSpec.Labels into a fresh spec, so an omitted or partial map deletes
// every label it leaves out, and a key checked only when it is submitted is
// never checked when it is dropped. Keys outside the allowlist have to come
// through unchanged: kept with their current value, and not added.
func (p nodePolicy) denyLabelReplacementReason(logger *slog.Logger, r *http.Request, normalizedPath string, next map[string]string) (string, error) {
	// None of these refusals may pass through in warn or audit rollout: the
	// request would be forwarded without its labels ever being compared.
	unverified := asHardRequestRejection(newRequestRejectionErrorWithCode(http.StatusBadGateway, reasonCodeRequestBodyInspectionFailed,
		nodeUpdateDenyPrefix+": current node labels could not be verified"))
	id, ok := nodeUpdateIdentifier(normalizedPath)
	if !ok || p.inspectNode == nil {
		return "", unverified
	}
	version, ok := serviceVersionQuery(r)
	if !ok {
		return "", asHardRequestRejection(newRequestRejectionError(http.StatusBadRequest, nodeUpdateDenyPrefix+": a single numeric version query parameter is required"))
	}
	current, found, err := p.inspectNode(r.Context(), id)
	if err != nil {
		logRequestError(logger, r, slog.LevelError, "failed to inspect node for label policy", err)
		return "", unverified
	}
	if !found {
		return "", asHardRequestRejection(newRequestRejectionError(http.StatusNotFound, nodeUpdateDenyPrefix+": node was not found"))
	}
	if current.Version != version {
		return "", asHardRequestRejection(newRequestRejectionError(http.StatusConflict, nodeUpdateDenyPrefix+": the node changed since it was inspected; retry with the current version"))
	}

	const denied = nodeUpdateDenyPrefix + ": label mutation is not allowed"
	for key, value := range next {
		if slices.Contains(p.allowedLabelKeys, key) {
			if key == defaultOwnerLabelKey && value == "" {
				return denied, nil
			}
			continue
		}
		if held, present := current.Labels[key]; !present || held != value {
			return denied, nil
		}
	}
	for key := range current.Labels {
		if slices.Contains(p.allowedLabelKeys, key) {
			continue
		}
		if _, kept := next[key]; !kept {
			return denied, nil
		}
	}
	return "", nil
}

// nodeUpdateIdentifier returns the {id} of /nodes/{id}/update.
func nodeUpdateIdentifier(normalizedPath string) (string, bool) {
	rest, ok := strings.CutPrefix(normalizedPath, "/nodes/")
	if !ok {
		return "", false
	}
	id, ok := strings.CutSuffix(rest, "/update")
	if !ok || id == "" {
		return "", false
	}
	return id, true
}

func (p nodePolicy) denyReason(req nodeUpdateRequest) (string, map[string]string, error) {
	role, rolePresent, err := nodeStringField(req.Role)
	if err != nil {
		return "", nil, err
	}
	if rolePresent && role != "" && !p.allowRoleChange {
		return "node update denied: role changes are not allowed", nil, nil
	}

	availability, availabilityPresent, err := nodeStringField(req.Availability)
	if err != nil {
		return "", nil, err
	}
	if availabilityPresent && availability != "" && !p.allowAvailabilityChange {
		return "node update denied: availability changes are not allowed", nil, nil
	}

	name, namePresent, err := nodeStringField(req.Name)
	if err != nil {
		return "", nil, err
	}
	if namePresent && name != "" && !p.allowNameChange {
		return "node update denied: name changes are not allowed", nil, nil
	}

	labels, _, err := nodeLabelsField(req.Labels)
	if err != nil {
		return "", nil, err
	}

	return "", labels, nil
}

func normalizeNodeAllowedLabelKeys(values []string) []string {
	normalized := []string{defaultOwnerLabelKey}
	for _, value := range values {
		key := strings.TrimSpace(value)
		if key == "" || slices.Contains(normalized, key) {
			continue
		}
		normalized = append(normalized, key)
	}
	return normalized
}

func nodeStringField(raw json.RawMessage) (string, bool, error) {
	if len(raw) == 0 {
		return "", false, nil
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", false, nil
	}

	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", true, err
	}
	return strings.TrimSpace(value), true, nil
}

func nodeLabelsField(raw json.RawMessage) (map[string]string, bool, error) {
	if len(raw) == 0 {
		return nil, false, nil
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, true, nil
	}

	var labels map[string]string
	if err := json.Unmarshal(raw, &labels); err != nil {
		return nil, true, err
	}
	return labels, true, nil
}

func logNodeDecodeDefer(logger *slog.Logger, r *http.Request, err error) {
	logRequestError(logger, r, slog.LevelDebug, nodeDecodeDebugMessage, err)
}

func isNodeUpdatePath(normalizedPath string) bool {
	return apipath.IsNodeUpdatePath(normalizedPath)
}

// NewDockerNodeInspectorWithRoundTripper returns a node inspector that issues
// GET /nodes/{id} through the shared upstream RoundTripper.
func NewDockerNodeInspectorWithRoundTripper(rt http.RoundTripper) NodeInspectFunc {
	client := &http.Client{Transport: rt}
	return func(ctx context.Context, id string) (NodeInspectResult, bool, error) {
		requestPath, ok := dockerresource.InspectPath(dockerresource.KindNode, id)
		if !ok {
			return NodeInspectResult{}, false, fmt.Errorf("no inspect path for node %q", id)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+requestPath, nil) // #nosec G704 -- InspectPath accepts only a validated engine resource identifier.
		if err != nil {
			return NodeInspectResult{}, false, err
		}
		resp, err := client.Do(req) // #nosec G704 -- the injected transport targets the local container-engine socket, not the URL host.
		if err != nil {
			return NodeInspectResult{}, false, err
		}
		defer resp.Body.Close() //nolint:errcheck // The bounded response is complete or rejected.

		if resp.StatusCode == http.StatusNotFound {
			return NodeInspectResult{}, false, nil
		}
		if resp.StatusCode != http.StatusOK {
			return NodeInspectResult{}, false, fmt.Errorf("inspect node %q returned status %d", id, resp.StatusCode)
		}
		body, err := readBoundedResponseBody(resp)
		if err != nil {
			return NodeInspectResult{}, false, err
		}
		var decoded struct {
			Version struct {
				Index *uint64 `json:"Index"`
			} `json:"Version"`
			Spec struct {
				Labels map[string]string `json:"Labels"`
			} `json:"Spec"`
		}
		if err := json.Unmarshal(body, &decoded); err != nil {
			return NodeInspectResult{}, false, err
		}
		if decoded.Version.Index == nil {
			return NodeInspectResult{}, false, fmt.Errorf("node inspect has no version index")
		}
		return NodeInspectResult{Version: *decoded.Version.Index, Labels: decoded.Spec.Labels}, true, nil
	}
}
