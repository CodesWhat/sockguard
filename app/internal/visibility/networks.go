package visibility

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/lookupbudget"
)

// networks.go applies response.visible_networks to the networks themselves.
//
// The axis was first a container filter: a container is visible only while it
// is attached to a listed network. A listed network is the other half of that
// boundary. GET /networks and GET /networks/{id} would otherwise enumerate every
// network on the host, and each one carries a Containers map that names every
// attached container, visible or not, with its endpoint addresses. So both
// routes are narrowed on the response, by exact network name, and the
// Containers map is cut down to the containers this policy lets the caller see.
//
// The membership narrowing is not tied to that axis. A network response names
// the workloads attached to it (the Containers map, a verbose Swarm inspect's
// Services map with each service's tasks, Podman's native containers map), and
// any policy that hides a container, service or task hides it from those
// entries too. So every list and inspect of a network, under any active policy,
// has its membership cut down to what the policy lets the caller see; only the
// network-name restriction depends on visible_networks.
//
// Only the Docker-compat spellings are narrowed by network name. Podman's
// native /libpod/networks/json and /libpod/networks/{id}/json keep the label
// selectors for that, and get their containers map narrowed like the rest.

const networkListPath = "/networks"

// isNetworkInspectPath reports whether normPath is GET /networks/{id}. A
// network name may itself carry slashes, so everything after the prefix counts.
func isNetworkInspectPath(normPath string) bool {
	rest, ok := strings.CutPrefix(normPath, networkListPath+"/")
	return ok && rest != ""
}

// networkNameVisible reports whether a network is listed by exact,
// case-sensitive name. Without visible_networks every name is.
func (p *compiledPolicy) networkNameVisible(name string) bool {
	return len(p.networks) == 0 || slices.Contains(p.networks, name)
}

// networkMemo remembers each member lookup for the life of one response, so a
// container or service named on several networks costs one upstream inspect.
type networkMemo struct {
	containers map[string]bool
	services   map[string]bool
}

func newNetworkMemo() *networkMemo {
	return &networkMemo{containers: make(map[string]bool), services: make(map[string]bool)}
}

// membershipDeps returns deps for judging one member named in a network or pod
// response. Owner isolation narrows the same response one layer closer to the
// daemon, so it has already inspected each member it kept and left the labels
// on the request; a policy that reads labels alone takes them from there
// instead of inspecting again. Every inspect that does reach the daemon spends
// one of the request's membership lookups first, and refuses with
// lookupbudget.ErrExceeded when none is left.
//
// The labels and, for a container, the name, image and network metadata owner
// isolation read from that same inspect are reused whichever axes the policy
// has. A member with no complete record still dials and is charged.
func membershipDeps(ctx context.Context, deps visibilityDeps) visibilityDeps {
	charged := deps
	if deps.inspectResource != nil {
		charged.inspectResource = func(ctx context.Context, kind dockerresource.Kind, identifier string) (map[string]string, bool, error) {
			if labels, found, ok := logging.Meta(ctx).InspectedLabels(string(kind), identifier); ok {
				return labels, found, nil
			}
			if err := lookupbudget.Charge(ctx); err != nil {
				return nil, false, err
			}
			return deps.inspectResource(ctx, kind, identifier)
		}
	}
	if deps.inspectResourceMeta != nil {
		charged.inspectResourceMeta = func(ctx context.Context, kind dockerresource.Kind, identifier string) (*resourceMeta, bool, error) {
			if details, found, ok := recordedMemberDetails(ctx, kind, identifier); ok {
				if !found {
					return nil, false, nil
				}
				return details.meta, true, nil
			}
			if err := lookupbudget.Charge(ctx); err != nil {
				return nil, false, err
			}
			return deps.inspectResourceMeta(ctx, kind, identifier)
		}
	}
	if deps.inspectResourceDetails != nil {
		charged.inspectResourceDetails = func(ctx context.Context, kind dockerresource.Kind, identifier string) (*resourceDetails, bool, error) {
			if details, found, ok := recordedMemberDetails(ctx, kind, identifier); ok {
				return details, found, nil
			}
			if err := lookupbudget.Charge(ctx); err != nil {
				return nil, false, err
			}
			return deps.inspectResourceDetails(ctx, kind, identifier)
		}
	}
	return charged
}

// recordedMemberDetails rebuilds what one inspect of a member would return from
// what owner isolation left on the request when it narrowed this response.
// ok is false when the request carries no complete record, and the caller dials.
func recordedMemberDetails(ctx context.Context, kind dockerresource.Kind, identifier string) (details *resourceDetails, found, ok bool) {
	meta := logging.Meta(ctx)
	labels, found, ok := meta.InspectedLabels(string(kind), identifier)
	if !ok {
		return nil, false, false
	}
	if !found {
		return nil, false, true
	}
	attrs, ok := meta.InspectedAttributes(string(kind), identifier)
	if !ok {
		return nil, false, false
	}
	return &resourceDetails{labels: labels, meta: &resourceMeta{names: attrs.Names, image: attrs.Image, networks: attrs.Networks}}, true, true
}

// containerVisibleOnNetwork reports whether the policy lets the caller see one
// container named in a network's Containers map. A container that cannot be
// found is hidden rather than shown: the map is a disclosure, so what the
// policy cannot vouch for stays out. A failed lookup fails the whole response.
// A lookup that has to dial the daemon spends one of the request's membership
// lookups (see lookupbudget); a memo hit does not.
func containerVisibleOnNetwork(ctx context.Context, deps visibilityDeps, policy *compiledPolicy, id string, memo *networkMemo) (bool, error) {
	if visible, ok := memo.containers[id]; ok {
		return visible, nil
	}
	visible, found, err := lookupResourceVisibilityWithPolicy(ctx, membershipDeps(ctx, deps), dockerresource.KindContainer, id, policy)
	if err != nil {
		return false, err
	}
	visible = visible && found
	memo.containers[id] = visible
	return visible, nil
}

// serviceVisibleOnNetwork is containerVisibleOnNetwork for an entry of a
// verbose Swarm network's Services map, which is keyed by service name. The
// service is judged exactly as a direct GET /services/{name} would judge it.
func serviceVisibleOnNetwork(ctx context.Context, deps visibilityDeps, policy *compiledPolicy, name string, memo *networkMemo) (bool, error) {
	if visible, ok := memo.services[name]; ok {
		return visible, nil
	}
	visible, found, err := lookupResourceVisibilityWithPolicy(ctx, membershipDeps(ctx, deps), dockerresource.KindService, name, policy)
	if err != nil {
		return false, err
	}
	visible = visible && found
	memo.services[name] = visible
	return visible, nil
}

// narrowNetworkMembers cuts every nested workload representation of one
// network object down to what the policy lets the caller see: the Docker
// Containers map, Podman's native containers map, and the Services map of a
// verbose Swarm inspect, whose entries carry the service's tasks. A missing or
// null field is left alone.
func narrowNetworkMembers(ctx context.Context, deps visibilityDeps, policy *compiledPolicy, item map[string]json.RawMessage, memo *networkMemo) error {
	for _, key := range [...]string{"Containers", "containers"} {
		if err := narrowNetworkMap(item, key, func(id string) (bool, error) {
			return containerVisibleOnNetwork(ctx, deps, policy, id, memo)
		}); err != nil {
			return err
		}
	}
	if err := narrowNetworkMap(item, "Services", func(name string) (bool, error) {
		return serviceVisibleOnNetwork(ctx, deps, policy, name, memo)
	}); err != nil {
		return err
	}
	// Peers names the overlay's peer nodes by host name and IP. Nothing ties a
	// peer to a workload the policy lets the caller see, so the policy cannot
	// vouch for any of them and the list is emptied.
	if raw, ok := item["Peers"]; ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		item["Peers"] = json.RawMessage("[]")
	}
	return nil
}

// narrowNetworkMap replaces item[key], a JSON object, with the entries whose
// key visible accepts.
func narrowNetworkMap(item map[string]json.RawMessage, key string, visible func(string) (bool, error)) error {
	raw, ok := item[key]
	if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil {
		return fmt.Errorf("decode network %s: %w", key, err)
	}
	kept := make(map[string]json.RawMessage, len(entries))
	for name, entry := range entries {
		ok, err := visible(name)
		if err != nil {
			return err
		}
		if ok {
			kept[name] = entry
		}
	}
	narrowed, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	item[key] = narrowed
	return nil
}

// networkItemName reads the network's name off a decoded list item or inspect
// body. A body without a string Name is one this filter cannot place, so it is
// an error and the response fails closed.
func networkItemName(item map[string]json.RawMessage) (string, error) {
	raw, ok := item["Name"]
	if !ok {
		return "", errors.New("network has no Name")
	}
	var name string
	if err := json.Unmarshal(raw, &name); err != nil {
		return "", fmt.Errorf("decode network Name: %w", err)
	}
	return name, nil
}

// flushNetworkList filters GET /networks. Items for networks the policy does
// not list are dropped, and the membership of each kept one is narrowed.
// Like flushFiltered it refuses a body that is not exactly one JSON array.
func (p *patternFilterWriter) flushNetworkList(ctx context.Context, deps visibilityDeps, policy *compiledPolicy) error {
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
		return fmt.Errorf("decode %s list response: %w", networkListPath, err)
	}
	if tok != json.Delim('[') {
		return fmt.Errorf("decode %s list response: expected a JSON array, got %T", networkListPath, tok)
	}

	memo := newNetworkMemo()
	kept := make([]json.RawMessage, 0)
	for dec.More() {
		var item map[string]json.RawMessage
		if err := dec.Decode(&item); err != nil {
			return fmt.Errorf("decode network list item: %w", err)
		}
		name, err := networkItemName(item)
		if err != nil {
			return err
		}
		if !policy.networkNameVisible(name) {
			continue
		}
		if err := narrowNetworkMembers(ctx, deps, policy, item, memo); err != nil {
			return err
		}
		encoded, err := json.Marshal(item)
		if err != nil {
			return err
		}
		kept = append(kept, encoded)
	}
	closing, err := dec.Token()
	if err != nil {
		return fmt.Errorf("decode %s list response: array never closed: %w", networkListPath, err)
	}
	if closing != json.Delim(']') {
		return fmt.Errorf("decode %s list response: expected the array to close, got %v", networkListPath, closing)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("decode %s list response: trailing bytes after the JSON array", networkListPath)
	}

	out, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	return p.commitFilteredBody(out)
}

// flushNetworkInspect filters GET /networks/{id}. A network the policy does not
// list answers 404 exactly like any other hidden resource (or, under a warn or
// audit rollout, is recorded as would_deny and forwarded unchanged), and a
// listed network's membership is narrowed to what the policy lets through.
func (p *patternFilterWriter) flushNetworkInspect(ctx context.Context, deps visibilityDeps, policy *compiledPolicy, w http.ResponseWriter, r *http.Request) error {
	if committed, err := p.commitIfUnfilterable(); committed {
		return err
	}
	body, err := p.decodedBody()
	if err != nil {
		return err
	}
	var item map[string]json.RawMessage
	if err := json.Unmarshal(body, &item); err != nil {
		return fmt.Errorf("decode network inspect response: %w", err)
	}
	name, err := networkItemName(item)
	if err != nil {
		return err
	}
	if !policy.networkNameVisible(name) {
		const reason = "visibility policy hid resource"
		if logging.MetaForRequest(w, r).AllowsPassThrough() {
			logging.SetWouldDenyWithCode(w, r, reasonCodeVisibilityPolicyHidResource, reason, nil)
			return p.commitFilteredBody(body)
		}
		logging.SetDeniedWithCode(w, r, reasonCodeVisibilityPolicyHidResource, reason, nil)
		clearUpstreamRepresentationHeaders(p.underlying.Header())
		p.headerWritten = true
		return httpjson.Write(p.underlying, http.StatusNotFound, httpjson.ErrorResponse{Message: "resource not found", ReasonCode: logging.ReasonCodeForRequest(w, r)})
	}
	if err := narrowNetworkMembers(ctx, deps, policy, item, newNetworkMemo()); err != nil {
		return err
	}
	out, err := json.Marshal(item)
	if err != nil {
		return err
	}
	return p.commitFilteredBody(out)
}

// flushLibpodNetworkInspect filters Podman's native network inspect, which
// answers with one network object or an array of them. Podman's routes are not
// narrowed by name (see the file comment), but each object's containers map is
// cut down to the containers the policy lets the caller see.
func (p *patternFilterWriter) flushLibpodNetworkInspect(ctx context.Context, deps visibilityDeps, policy *compiledPolicy) error {
	if committed, err := p.commitIfUnfilterable(); committed {
		return err
	}
	body, err := p.decodedBody()
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return p.commitFilteredBody(body)
	}
	memo := newNetworkMemo()
	var out []byte
	if bytes.HasPrefix(bytes.TrimSpace(body), []byte("[")) {
		var items []map[string]json.RawMessage
		if err := json.Unmarshal(body, &items); err != nil {
			return fmt.Errorf("decode libpod network inspect response: %w", err)
		}
		for _, item := range items {
			if err := narrowNetworkMembers(ctx, deps, policy, item, memo); err != nil {
				return err
			}
		}
		out, err = json.Marshal(items)
	} else {
		var item map[string]json.RawMessage
		if err := json.Unmarshal(body, &item); err != nil {
			return fmt.Errorf("decode libpod network inspect response: %w", err)
		}
		if err := narrowNetworkMembers(ctx, deps, policy, item, memo); err != nil {
			return err
		}
		out, err = json.Marshal(item)
	}
	if err != nil {
		return err
	}
	return p.commitFilteredBody(out)
}
