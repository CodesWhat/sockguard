package logging

import (
	"maps"
	"slices"
)

// InspectedLabelsRecord is one successful single-resource inspect result a
// request-scoped layer left on RequestMeta for the layers after it.
type InspectedLabelsRecord struct {
	Labels map[string]string
	Found  bool
}

func inspectedLabelsKey(kind, identifier string) string {
	return kind + "\x00" + identifier
}

// RecordInspectedLabels memoizes a successful inspect of kind/identifier for
// the rest of this request, so a later layer that needs the same labels (owner
// isolation after visibility) does not dial the daemon a second time. Only
// successful lookups belong here: callers never record an error. The labels
// are copied. Safe on a nil receiver.
//
// This is per-request reuse only, the same inspect-then-proxy window the
// request already has. Nothing here survives the request.
func (m *RequestMeta) RecordInspectedLabels(kind, identifier string, labels map[string]string, found bool) {
	if m == nil {
		return
	}
	if m.inspectedLabels == nil {
		m.inspectedLabels = make(map[string]InspectedLabelsRecord)
	}
	m.inspectedLabels[inspectedLabelsKey(kind, identifier)] = InspectedLabelsRecord{
		Labels: maps.Clone(labels),
		Found:  found,
	}
}

// InspectedLabels returns a result recorded by RecordInspectedLabels as
// (labels, found, ok); ok is false when nothing was recorded for the key. The
// returned map is a copy. Safe on a nil receiver.
func (m *RequestMeta) InspectedLabels(kind, identifier string) (map[string]string, bool, bool) {
	if m == nil {
		return nil, false, false
	}
	rec, ok := m.inspectedLabels[inspectedLabelsKey(kind, identifier)]
	if !ok {
		return nil, false, false
	}
	return maps.Clone(rec.Labels), rec.Found, true
}

// InspectedAttributes is the pattern metadata (names, image reference and
// attached network names) one successful container inspect carried.
type InspectedAttributes struct {
	Names    []string
	Image    string
	Networks []string
}

// RecordInspectedAttributes leaves the name, image and network metadata of the
// container kind/identifier on the request, next to the labels
// RecordInspectedLabels holds, so a layer that narrows the same response after
// the recording layer does not inspect the member a second time. The slices are
// copied. Safe on a nil receiver.
//
// Only a layer that records these from the same inspect body as the labels it
// records for the key may call this, and only while narrowing a response. A
// writer that records before the response exists would let a later layer judge
// a stale snapshot.
func (m *RequestMeta) RecordInspectedAttributes(kind, identifier string, attrs InspectedAttributes) {
	if m == nil {
		return
	}
	if m.inspectedAttributes == nil {
		m.inspectedAttributes = make(map[string]InspectedAttributes)
	}
	m.inspectedAttributes[inspectedLabelsKey(kind, identifier)] = InspectedAttributes{
		Names:    slices.Clone(attrs.Names),
		Image:    attrs.Image,
		Networks: slices.Clone(attrs.Networks),
	}
}

// InspectedAttributes returns what RecordInspectedAttributes stored; ok is
// false when nothing was recorded for the key. The slices are copies. Safe on a
// nil receiver.
func (m *RequestMeta) InspectedAttributes(kind, identifier string) (InspectedAttributes, bool) {
	if m == nil {
		return InspectedAttributes{}, false
	}
	rec, ok := m.inspectedAttributes[inspectedLabelsKey(kind, identifier)]
	if !ok {
		return InspectedAttributes{}, false
	}
	return InspectedAttributes{
		Names:    slices.Clone(rec.Names),
		Image:    rec.Image,
		Networks: slices.Clone(rec.Networks),
	}, true
}

// inspectedIdentityRecord is the resolved identity a request-scoped layer read
// from one successful single-resource inspect.
type inspectedIdentityRecord struct {
	id         string
	found      bool
	conflicted bool
}

// RecordInspectedIdentity remembers which immutable ID the daemon resolved
// kind/identifier to, or that it resolved nothing, so the layer that forwards
// the request can bind it to the resource its policy actually read instead of
// letting the daemon resolve the mutable name a second time.
//
// A second record for the same key that disagrees with the first means the
// name was re-pointed while the request was in flight. The key is then marked
// conflicted and InspectedIdentity reports it with an empty ID, which callers
// treat as "identity cannot be established" and refuse. Safe on a nil receiver.
func (m *RequestMeta) RecordInspectedIdentity(kind, identifier, id string, found bool) {
	if m == nil {
		return
	}
	if m.inspectedIdentities == nil {
		m.inspectedIdentities = make(map[string]inspectedIdentityRecord)
	}
	key := inspectedLabelsKey(kind, identifier)
	if prior, ok := m.inspectedIdentities[key]; ok {
		if prior.conflicted || prior.found != found || prior.id != id {
			m.inspectedIdentities[key] = inspectedIdentityRecord{found: true, conflicted: true}
		}
		return
	}
	m.inspectedIdentities[key] = inspectedIdentityRecord{id: id, found: found}
}

// InspectedIdentity returns what RecordInspectedIdentity stored as
// (id, found, ok); ok is false when no inspect of the key was recorded. A
// found resource with an empty id is an inspect whose identity is unusable:
// the daemon sent none, or two inspects of the key disagreed. Safe on a nil
// receiver.
func (m *RequestMeta) InspectedIdentity(kind, identifier string) (string, bool, bool) {
	if m == nil {
		return "", false, false
	}
	rec, ok := m.inspectedIdentities[inspectedLabelsKey(kind, identifier)]
	if !ok {
		return "", false, false
	}
	return rec.id, rec.found, true
}
