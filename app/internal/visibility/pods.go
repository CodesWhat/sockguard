package visibility

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"github.com/codeswhat/sockguard/v3/app/internal/lookupbudget"
)

// pods.go narrows the container references inside Podman's native pod reads.
//
// A pod's own labels decide whether the pod is visible, but its inspect and
// list bodies also name containers: the infrastructure container (InfraContainerID
// on inspect, InfraId on list) and a Containers array of the members. A
// container this policy hides is still named there, by ID and, on inspect, by
// name, so a visible pod would otherwise hand out exactly what the container
// routes refuse. The references are cut down to the containers the policy lets
// the caller see, with the same lookup the network routes use. A container the
// daemon cannot find is dropped as well, and a failed lookup fails the response.

const libpodPodListPath = libpodPrefix + "pods/json"

// libpodPodInspectIdentifier matches GET /libpod/pods/{id}/json only. The
// /exists and /top siblings carry no container references of their own.
func libpodPodInspectIdentifier(normPath string) (string, bool) {
	return suffixedIdentifier(normPath, libpodPrefix+"pods/", "json")
}

// narrowPodContainers rewrites one decoded pod object in place.
func narrowPodContainers(ctx context.Context, deps visibilityDeps, policy *compiledPolicy, pod map[string]json.RawMessage, memo *networkMemo) error {
	for _, key := range [...]string{"InfraContainerID", "InfraId"} {
		raw, ok := pod[key]
		if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			continue
		}
		var id string
		if err := json.Unmarshal(raw, &id); err != nil {
			return fmt.Errorf("decode pod %s: %w", key, err)
		}
		if id == "" {
			continue
		}
		visible, err := containerVisibleOnNetwork(ctx, deps, policy, id, memo)
		if err != nil {
			return err
		}
		if !visible {
			pod[key] = json.RawMessage(`""`)
		}
	}

	raw, ok := pod["Containers"]
	if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	var members []json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return fmt.Errorf("decode pod Containers: %w", err)
	}
	kept := make([]json.RawMessage, 0, len(members))
	for _, member := range members {
		var ref struct {
			ID string `json:"Id"`
		}
		if err := json.Unmarshal(member, &ref); err != nil {
			return fmt.Errorf("decode pod container: %w", err)
		}
		if ref.ID == "" {
			continue
		}
		visible, err := containerVisibleOnNetwork(ctx, deps, policy, ref.ID, memo)
		if err != nil {
			return err
		}
		if visible {
			kept = append(kept, member)
		}
	}
	narrowed, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	pod["Containers"] = narrowed
	return nil
}

// flushPodInspect filters GET /libpod/pods/{id}/json. The body is a single
// object; Podman has never answered this route with an array.
func (p *patternFilterWriter) flushPodInspect(ctx context.Context, deps visibilityDeps, policy *compiledPolicy) error {
	if committed, err := p.commitIfUnfilterable(); committed {
		return err
	}
	body, err := p.decodedBody()
	if err != nil {
		return err
	}
	var pod map[string]json.RawMessage
	if err := json.Unmarshal(body, &pod); err != nil {
		return fmt.Errorf("decode pod inspect response: %w", err)
	}
	if err := narrowPodContainers(ctx, deps, policy, pod, newNetworkMemo()); err != nil {
		return err
	}
	out, err := json.Marshal(pod)
	if err != nil {
		return err
	}
	return p.commitFilteredBody(out)
}

// flushPodList filters GET /libpod/pods/json, which is a bare array of pods.
func (p *patternFilterWriter) flushPodList(ctx context.Context, deps visibilityDeps, policy *compiledPolicy) error {
	if committed, err := p.commitIfUnfilterable(); committed {
		return err
	}
	body, err := p.decodedBody()
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("decode %s list response: %w", libpodPodListPath, err)
	}
	if tok != json.Delim('[') {
		return fmt.Errorf("decode %s list response: expected a JSON array, got %T", libpodPodListPath, tok)
	}
	memo := newNetworkMemo()
	pods := make([]json.RawMessage, 0)
	for dec.More() {
		var pod map[string]json.RawMessage
		if err := dec.Decode(&pod); err != nil {
			return fmt.Errorf("decode pod list item: %w", err)
		}
		if err := narrowPodContainers(ctx, deps, policy, pod, memo); err != nil {
			return err
		}
		encoded, err := json.Marshal(pod)
		if err != nil {
			return err
		}
		pods = append(pods, encoded)
	}
	closing, err := dec.Token()
	if err != nil {
		return fmt.Errorf("decode %s list response: array never closed: %w", libpodPodListPath, err)
	}
	if closing != json.Delim(']') {
		return fmt.Errorf("decode %s list response: expected the array to close, got %v", libpodPodListPath, closing)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("decode %s list response: trailing bytes after the JSON array", libpodPodListPath)
	}
	out, err := json.Marshal(pods)
	if err != nil {
		return err
	}
	return p.commitFilteredBody(out)
}

// handlePodRead reports whether it answered a pod list or inspect read, which
// it does by filtering the response.
func handlePodRead(logger *slog.Logger, next http.Handler, deps visibilityDeps, w http.ResponseWriter, r *http.Request, normPath string, policy *compiledPolicy) bool {
	_, inspect := libpodPodInspectIdentifier(normPath)
	if !inspect && normPath != libpodPodListPath {
		return false
	}
	if r.Method == http.MethodHead {
		forwardHeadWithoutUpstreamRepresentation(logger, next, w, r)
		return true
	}
	r = lookupbudget.Attach(r)
	if inspect {
		filterResponseThroughWriter(logger, next, w, r, "visibility pod inspect filter failed", func(fw *patternFilterWriter) error {
			return fw.flushPodInspect(r.Context(), deps, policy)
		})
		return true
	}
	filterResponseThroughWriter(logger, next, w, r, "visibility pod list filter failed", func(fw *patternFilterWriter) error {
		return fw.flushPodList(r.Context(), deps, policy)
	})
	return true
}
