package ownership

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/bodycodec"
	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/lookupbudget"
	"github.com/codeswhat/sockguard/v3/app/internal/responsefilter"
)

// network_attachments.go narrows the container attachments a network read
// reports.
//
// A network can be owned while containers that belong to other owners are
// attached to it: a shared bridge, an overlay, a network an owner created and
// someone else joined. GET /networks/{id} and the list route report every
// attachment in a Containers map keyed by container ID, with the container's
// name and its endpoint addresses, whoever owns the container. The route's
// ownership check only decided whether the network itself may be read, so the
// map was a way to enumerate another owner's containers by ID, name and IP.
//
// The map is cut down to the containers that carry this proxy's owner label.
// A container the daemon cannot find, or one that has no label at all, is
// dropped as well: the map is a disclosure, so what the policy cannot vouch
// for stays out. A failed lookup fails the whole response closed.
//
// Each lookup that has to dial the daemon spends one of the request's
// membership lookups (see lookupbudget), shared with the visibility layer. A
// memo hit, or labels an earlier layer already left on the request, is free.
// Visibility narrows this response after this layer does, so the labels read
// here, and for a container its name, image and network metadata, are left on
// the request for it to reuse; each member is inspected once.
// When the budget is spent the response is refused with a 502 before the
// lookup that would exceed it, and before any of the body is written.
//
// A verbose Swarm network inspect carries the same disclosure under two more
// keys. Services is keyed by service name and each entry holds the service's
// VIP, ports and tasks (task names, endpoint IDs and endpoint IPs); it is cut
// down to the services that carry this proxy's owner label, judged exactly as a
// direct service inspect would judge them. Peers lists the overlay's peer nodes
// by host name and IP. Nothing ties a peer to one owner's workload, so the
// owner cannot vouch for any of them and the list is emptied.
//
// Podman's native routes are covered too, where the same map can appear under
// a lowercase key and, on older builds, as an array of entries that carry the
// container ID rather than a map keyed by it.

const (
	reasonCodeOwnerNetworkAttachmentFilterFail = "owner_network_attachments_filter_failed"
	reasonCodeOwnerMembershipBudget            = "owner_membership_lookup_budget_exceeded"
)

// ownerMembershipBudgetRefusalMessage is the client-facing reason for refusing
// a network response that names more members than the per-request lookup
// budget covers.
const ownerMembershipBudgetRefusalMessage = "response names more members than the membership lookup budget allows"

// isNetworkAttachmentRead reports whether a request is a GET whose response body carries
// network container attachments.
func isNetworkAttachmentRead(method, normPath string) bool {
	if method != http.MethodGet {
		return false
	}
	if normPath == "/networks" || normPath == libpodPrefix+"networks/json" {
		return true
	}
	if rest, ok := strings.CutPrefix(normPath, "/networks/"); ok {
		return rest != ""
	}
	if rest, ok := strings.CutPrefix(normPath, libpodPrefix+"networks/"); ok {
		identifier, tail, hasTail := strings.Cut(rest, "/")
		return identifier != "" && (!hasTail || tail == "json")
	}
	return false
}

// serveNetworkReadOwned forwards a network read and narrows the attachments in
// its response to this owner's containers.
func serveNetworkReadOwned(logger *slog.Logger, next http.Handler, w http.ResponseWriter, r *http.Request, opts Options, inspectResource func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error)) {
	r = lookupbudget.Attach(r)
	interceptingW := newOwnerFilterWriter(w)
	next.ServeHTTP(interceptingW, r)

	fail := func(reasonCode, message string) {
		logging.SetDeniedWithCode(w, r, reasonCode, message, nil)
		responsefilter.ClearUpstreamRepresentationHeaders(w.Header())
		_ = httpjson.Write(w, http.StatusBadGateway, httpjson.ErrorResponse{Message: message, ReasonCode: logging.ReasonCodeForRequest(w, r)})
	}
	if interceptingW.overflow {
		logger.ErrorContext(r.Context(), "owner response filter: upstream response exceeds size limit",
			"limit_bytes", filter.ResponseBodyLimit(), "method", logging.SafeString(r.Method), "path", logging.SafeString(r.URL.Path))
		fail(reasonCodeOwnerResponseTooLarge, filter.ResponseTooLargeMessage())
		return
	}

	err := interceptingW.flushNetworkAttachments(r.Context(), opts, inspectResource)
	if err == nil || interceptingW.headerWritten {
		return
	}
	logger.ErrorContext(r.Context(), "owner network attachment filter failed", "error", logging.SafeString(err.Error()))
	switch {
	case errors.Is(err, errNotModifiedUnfilterable):
		fail(reasonCodeOwnerNotModified, ownerNotModifiedRefusalMessage)
	case errors.Is(err, bodycodec.ErrTooLarge):
		fail(reasonCodeOwnerResponseTooLarge, filter.ResponseTooLargeMessage())
	case errors.Is(err, lookupbudget.ErrExceeded):
		fail(reasonCodeOwnerMembershipBudget, ownerMembershipBudgetRefusalMessage)
	default:
		fail(reasonCodeOwnerNetworkAttachmentFilterFail, "owner response filter failed")
	}
}

func (o *ownerFilterWriter) flushNetworkAttachments(ctx context.Context, opts Options, inspectResource func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error)) error {
	if o.statusCode == http.StatusNotModified {
		return errNotModifiedUnfilterable
	}
	if o.statusCode == http.StatusNoContent {
		o.underlying.WriteHeader(o.statusCode)
		o.headerWritten = true
		return nil
	}
	if o.statusCode < http.StatusOK || o.statusCode >= http.StatusMultipleChoices {
		o.underlying.WriteHeader(o.statusCode)
		o.headerWritten = true
		_, err := o.underlying.Write(o.body.Bytes())
		return err
	}
	body, err := bodycodec.Bytes(o.underlying.Header(), o.body.Bytes(), filter.ResponseBodyLimit())
	if err != nil {
		return err
	}

	// lookup is one membership inspect. Labels an earlier layer already left on
	// the request are reused without dialing, so they cost nothing; any other
	// lookup spends one of the request's membership lookups first. A lookup that
	// succeeds leaves its labels on the request for the visibility layer, which
	// narrows the same response after this one, and for a container its name,
	// image and network metadata too; a failed one leaves nothing.
	memberCtx := withMemberAttributes(ctx)
	lookup := func(kind dockerresource.Kind, identifier string) (map[string]string, bool, error) {
		meta := logging.Meta(ctx)
		if _, _, recorded := meta.InspectedLabels(string(kind), identifier); !recorded {
			if err := lookupbudget.Charge(ctx); err != nil {
				return nil, false, err
			}
		}
		labels, found, err := inspectResource(memberCtx, kind, identifier)
		if err != nil {
			return nil, false, err
		}
		meta.RecordInspectedLabels(string(kind), identifier, labels, found)
		return labels, found, nil
	}
	memo := make(map[string]bool)
	owned := func(id string) (bool, error) {
		if v, ok := memo[id]; ok {
			return v, nil
		}
		labels, found, err := lookup(dockerresource.KindContainer, id)
		if err != nil {
			return false, err
		}
		v := found && len(labels) > 0 && labels[opts.LabelKey] == opts.Owner
		memo[id] = v
		return v, nil
	}
	serviceMemo := make(map[string]bool)
	ownedService := func(name string) (bool, error) {
		if v, ok := serviceMemo[name]; ok {
			return v, nil
		}
		labels, found, err := lookup(dockerresource.KindService, name)
		if err != nil {
			return false, err
		}
		v := found && len(labels) > 0 && labels[opts.LabelKey] == opts.Owner
		serviceMemo[name] = v
		return v, nil
	}
	filtered, err := narrowNetworkAttachments(body, owned, ownedService)
	if err != nil {
		return err
	}

	responsefilter.ClearUpstreamRepresentationHeaders(o.underlying.Header())
	o.underlying.Header().Set("Content-Length", strconv.Itoa(len(filtered)))
	o.underlying.WriteHeader(o.statusCode)
	o.headerWritten = true
	_, err = o.underlying.Write(filtered)
	return err
}

// narrowNetworkAttachments rewrites a network inspect body (one object) or a
// network list body (an array of objects) so its attachment maps hold only the
// containers and services owned and ownedService report as the caller's.
func narrowNetworkAttachments(body []byte, owned, ownedService func(string) (bool, error)) ([]byte, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, errors.New("decode network response: empty body")
	}
	if trimmed[0] == '[' {
		var items []map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil, fmt.Errorf("decode network list response: %w", err)
		}
		for _, item := range items {
			if err := narrowNetworkItemAttachments(item, owned, ownedService); err != nil {
				return nil, err
			}
		}
		return json.Marshal(items)
	}
	var item map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &item); err != nil {
		return nil, fmt.Errorf("decode network response: %w", err)
	}
	if err := narrowNetworkItemAttachments(item, owned, ownedService); err != nil {
		return nil, err
	}
	return json.Marshal(item)
}

func narrowNetworkItemAttachments(item map[string]json.RawMessage, owned, ownedService func(string) (bool, error)) error {
	for _, key := range [...]string{"Containers", "containers"} {
		raw, ok := item[key]
		if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			continue
		}
		narrowed, err := narrowAttachmentValue(raw, owned)
		if err != nil {
			return fmt.Errorf("network %s: %w", key, err)
		}
		item[key] = narrowed
	}
	if raw, ok := item["Services"]; ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		narrowed, err := narrowAttachmentValue(raw, ownedService)
		if err != nil {
			return fmt.Errorf("network Services: %w", err)
		}
		item["Services"] = narrowed
	}
	if raw, ok := item["Peers"]; ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		item["Peers"] = json.RawMessage("[]")
	}
	return nil
}

// narrowAttachmentValue handles both attachment shapes: an object keyed by
// container ID, and an array of entries that name the ID themselves.
func narrowAttachmentValue(raw json.RawMessage, owned func(id string) (bool, error)) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var entries []json.RawMessage
		if err := json.Unmarshal(trimmed, &entries); err != nil {
			return nil, err
		}
		kept := make([]json.RawMessage, 0, len(entries))
		for _, entry := range entries {
			var ref struct {
				ID1 string `json:"Id"`
				ID2 string `json:"ID"`
				ID3 string `json:"id"`
			}
			if err := json.Unmarshal(entry, &ref); err != nil {
				return nil, err
			}
			id := ref.ID1
			if id == "" {
				id = ref.ID2
			}
			if id == "" {
				id = ref.ID3
			}
			if id == "" {
				continue
			}
			ok, err := owned(id)
			if err != nil {
				return nil, err
			}
			if ok {
				kept = append(kept, entry)
			}
		}
		return json.Marshal(kept)
	}
	var attached map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &attached); err != nil {
		return nil, err
	}
	kept := make(map[string]json.RawMessage, len(attached))
	for id, entry := range attached {
		ok, err := owned(id)
		if err != nil {
			return nil, err
		}
		if ok {
			kept[id] = entry
		}
	}
	return json.Marshal(kept)
}
