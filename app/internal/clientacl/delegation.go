package clientacl

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

// reasonCodeClientLabelACLDelegationDenied is the stable code for a workload
// create or update whose submitted ACL labels reach past the caller's own.
const reasonCodeClientLabelACLDelegationDenied = "client_label_acl_delegation_denied"

const (
	delegationDeniedMessage    = "client label policy denied request: workload ACL labels exceed the caller's own"
	delegationUninspectableMsg = "client label policy denied request: workload ACL labels could not be inspected"
)

// delegationDenial inspects a container or service create or update from a
// caller that is itself under label ACLs and returns a non-empty message when
// the request would hand its workload more than the caller holds.
//
// The label ACL a container gets is read back from the labels the daemon
// stored on it, and the creator wrote those. Without this check a restricted
// client creates a child labeled for everything, and the child is then
// judged only by its profile. Every ACL grant the body carries therefore has
// to be covered by a grant the caller has: same method, and a path the
// caller's pattern provably spans. A request that carries no ACL label is not
// touched here, and neither is one from a caller with no ACL labels, which
// keeps operator and unrestricted profiles on today's behavior.
//
// When the body cannot be read or decoded the daemon's view of it is unknown,
// so the request is refused rather than waved through.
func delegationDenial(w http.ResponseWriter, r *http.Request, callerLabels map[string]string, labelPrefix string) (message string, inspectErr error) {
	sets, applies, err := filter.SubmittedWorkloadLabels(w, r)
	if !applies {
		return "", nil
	}
	if err != nil {
		return delegationUninspectableMsg, err
	}

	var caller *callerGrants
	for _, set := range sets {
		for key, value := range set {
			if !strings.HasPrefix(key, labelPrefix) {
				continue
			}
			method, patterns, perr := parseLabelGrant(key, value, labelPrefix)
			if perr != nil {
				// A malformed grant would fail closed on its own later, but
				// a creator should not be able to mint one at all.
				return delegationDeniedMessage, nil
			}
			if caller == nil {
				caller = newCallerGrants(callerLabels, labelPrefix)
			}
			for _, pattern := range patterns {
				if !caller.covers(method, pattern) {
					return delegationDeniedMessage, nil
				}
			}
		}
	}
	return "", nil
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
