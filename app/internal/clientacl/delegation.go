package clientacl

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// reasonCodeClientLabelACLDelegationDenied is the stable code for a workload
// create or update whose submitted ACL labels reach past the caller's own.
const reasonCodeClientLabelACLDelegationDenied = "client_label_acl_delegation_denied"

const (
	delegationDeniedMessage    = "client label policy denied request: workload ACL labels exceed the caller's own"
	delegationUninspectableMsg = "client label policy denied request: workload ACL labels could not be inspected"
	delegationKubeDeniedMsg    = "client label policy denied request: kube YAML workload ACL labels cannot be inspected and the caller's grants are not unrestricted"
	delegationRestoreDeniedMsg = "client label policy denied request: checkpoint workload ACL labels cannot be inspected and the caller's grants are not unrestricted"
	delegationNetNSDeniedMsg   = "client label policy denied request: workload would join another network namespace and the caller's grants are not unrestricted"
	delegationServiceDeniedMsg = "client label policy denied request: Swarm service task image ACL labels cannot be inspected and the caller's grants are not unrestricted"
)

// imageLabelInspector returns the labels baked into the image ref names, read
// from the upstream daemon. Any error, including an image the daemon does not
// know, is a refusal for the caller.
type imageLabelInspector func(ctx context.Context, ref string) (map[string]string, error)

var errNoImageInspector = errors.New("no image inspector configured")

const delegatedLabelSuffix = "delegated"

type delegatedACL struct {
	Creator string            `json:"creator"`
	Grants  map[string]string `json:"grants"`
}

// delegationDenial validates child grants and records the creator and grant
// ceiling on an admitted create. When the child has no grants, its creator's
// effective grants become its default.
func delegationDenial(w http.ResponseWriter, r *http.Request, client resolvedClient, labelPrefix string, inspect imageLabelInspector) (message string, inspectErr error) {
	spec, applies, err := filter.SubmittedWorkloadSpec(w, r)
	if !applies {
		return "", nil
	}
	if err != nil {
		return delegationUninspectableMsg, err
	}
	callerLabels, err := effectiveACLLabels(client.Labels, labelPrefix)
	if err != nil {
		return delegationUninspectableMsg, err
	}
	caller := newCallerGrants(callerLabels, labelPrefix)
	if spec.Opaque != filter.InspectableWorkload {
		if caller.unrestricted() {
			return "", nil
		}
		if spec.Opaque == filter.CheckpointWorkload {
			return delegationRestoreDeniedMsg, nil
		}
		return delegationKubeDeniedMsg, nil
	}
	if spec.JoinsNetNS && !caller.unrestricted() {
		return delegationNetNSDeniedMsg, nil
	}
	if spec.Service && !caller.unrestricted() {
		return delegationServiceDeniedMsg, nil
	}

	sets := spec.Labels
	if spec.Image != "" {
		if inspect == nil {
			return delegationUninspectableMsg, errNoImageInspector
		}
		imageLabels, err := inspect(r.Context(), spec.Image)
		if err != nil {
			return delegationUninspectableMsg, err
		}
		sets = []map[string]string{mergeImageLabels(imageLabels, sets)}
	}

	var grants map[string]string
	for _, set := range sets {
		var covered bool
		grants, covered = caller.delegatedLabels(set, labelPrefix)
		if !covered {
			return delegationDeniedMessage, nil
		}
	}
	if spec.Service || len(sets) == 0 || logging.MetaForRequest(w, r).AllowsPassThrough() {
		return "", nil
	}

	if client.ID == "" {
		return delegationUninspectableMsg, errors.New("missing creator container identity")
	}
	if len(grants) == 0 {
		var covered bool
		grants, covered = caller.delegatedLabels(callerLabels, labelPrefix)
		if !covered || len(grants) == 0 {
			return delegationUninspectableMsg, errors.New("missing effective creator grants")
		}
	}
	payload, err := json.Marshal(delegatedACL{Creator: client.ID, Grants: grants})
	if err == nil {
		err = filter.StampWorkloadCreateLabel(w, r, labelPrefix+delegatedLabelSuffix, string(payload))
	}
	if err != nil {
		return delegationUninspectableMsg, err
	}
	return "", nil
}

// effectiveACLLabels applies the recorded ceiling before compiling grants or
// delegating to another child. The raw labels can narrow the snapshot, and a
// grant outside it fails closed. This also covers labels supplied by an image
// whose tag moved after Sockguard read it.
func effectiveACLLabels(labels map[string]string, labelPrefix string) (map[string]string, error) {
	raw, managed := labels[labelPrefix+delegatedLabelSuffix]
	if !managed {
		return labels, nil
	}
	var saved delegatedACL
	if err := json.Unmarshal([]byte(raw), &saved); err != nil || saved.Creator == "" || len(saved.Grants) == 0 {
		return nil, errors.New("invalid delegated client ACL metadata")
	}
	for key, value := range saved.Grants {
		if _, _, err := parseLabelGrant(key, value, labelPrefix); err != nil || !strings.HasPrefix(key, labelPrefix) {
			return nil, errors.New("invalid grant in delegated client ACL metadata")
		}
	}
	grants, covered := newCallerGrants(saved.Grants, labelPrefix).delegatedLabels(labels, labelPrefix)
	if !covered {
		return nil, errors.New("client ACL labels exceed the recorded delegation")
	}
	if len(grants) == 0 {
		return saved.Grants, nil
	}
	return grants, nil
}

// delegatedLabels selects grants the caller can hand to a child. A supplied
// metadata label carries no grant and is replaced on a managed create.
func (g *callerGrants) delegatedLabels(labels map[string]string, labelPrefix string) (map[string]string, bool) {
	grants := make(map[string]string)
	managedLabel := labelPrefix + delegatedLabelSuffix
	for key, value := range labels {
		if !strings.HasPrefix(key, labelPrefix) || managedLabel == key {
			continue
		}
		method, patterns, err := parseLabelGrant(key, value, labelPrefix)
		if err != nil {
			return nil, false
		}
		for _, pattern := range patterns {
			if !g.covers(method, pattern) {
				return nil, false
			}
		}
		grants[key] = value
	}
	return grants, true
}

// mergeImageLabels returns the labels the daemon would store for a container
// built from an image carrying imageLabels and a body carrying sets: image
// labels first, body labels over them on the same key. Only the first set is a
// container's own labels; the container-create decoders return exactly one.
func mergeImageLabels(imageLabels map[string]string, sets []map[string]string) map[string]string {
	merged := make(map[string]string, len(imageLabels))
	for k, v := range imageLabels {
		merged[k] = v
	}
	for _, set := range sets {
		for k, v := range set {
			merged[k] = v
		}
	}
	return merged
}

// callerGrants is the caller's effective ACL as method -> patterns. A label
// that does not parse contributes nothing: the caller was already admitted
// through the compiled form of the same labels, so this only drops grants the
// compiler would have refused.
type callerGrants struct {
	patterns map[string][]string
	regexps  map[string]*regexp.Regexp
}

func newCallerGrants(labels map[string]string, labelPrefix string) *callerGrants {
	g := &callerGrants{patterns: make(map[string][]string), regexps: make(map[string]*regexp.Regexp)}
	for key, value := range labels {
		if !strings.HasPrefix(key, labelPrefix) {
			continue
		}
		method, patterns, err := parseLabelGrant(key, value, labelPrefix)
		if err != nil {
			continue
		}
		g.patterns[method] = append(g.patterns[method], patterns...)
	}
	return g
}

// grantMethods are every method a grant label can name.
var grantMethods = []string{
	http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete,
	http.MethodPatch, http.MethodOptions, http.MethodConnect, http.MethodTrace,
}

// unrestricted reports whether the caller holds the catch-all path for every
// method, so no grant a child could carry is wider than the caller's.
func (g *callerGrants) unrestricted() bool {
	for _, method := range grantMethods {
		if !g.covers(method, "/**") {
			return false
		}
	}
	return true
}

// covers reports whether some caller pattern for method provably matches every
// path child matches. The test is deliberately conservative: it may refuse a
// child that is in fact narrower, never accept one that is wider.
func (g *callerGrants) covers(method, child string) bool {
	for _, parent := range g.patterns[method] {
		if g.patternCovers(parent, child) {
			return true
		}
	}
	return false
}

func (g *callerGrants) patternCovers(parent, child string) bool {
	if parent == child {
		return true
	}
	if prefix, ok := strings.CutSuffix(parent, "/**"); ok && !strings.Contains(prefix, "*") {
		// "P/**" matches P itself and every path under "P/". A child that
		// starts with "P/" stays inside that, unless it opens with another
		// "/**" token: that token is optional and can collapse, so what it
		// matches depends on the text after it ("P/**x" matches "Px").
		if strings.HasPrefix(child, prefix+"/") && !strings.HasPrefix(child, prefix+"/**") {
			return true
		}
	}
	if strings.Contains(child, "*") {
		return false
	}
	// A wildcard-free child matches exactly one path, so it is covered when
	// the parent matches that path.
	re, ok := g.regexps[parent]
	if !ok {
		var err error
		re, err = regexp.Compile("^" + filter.GlobToRegexString(parent) + "$")
		if err != nil {
			re = nil
		}
		g.regexps[parent] = re
	}
	return re != nil && re.MatchString(child)
}
