package clientacl

import (
	"context"
	"errors"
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
	delegationKubeDeniedMsg    = "client label policy denied request: kube YAML workload ACL labels cannot be inspected and the caller's grants are not unrestricted"
	delegationServiceDeniedMsg = "client label policy denied request: Swarm service task image ACL labels cannot be inspected and the caller's grants are not unrestricted"
)

// imageLabelInspector returns the labels baked into the image ref names, read
// from the upstream daemon. Any error, including an image the daemon does not
// know, is a refusal for the caller.
type imageLabelInspector func(ctx context.Context, ref string) (map[string]string, error)

var errNoImageInspector = errors.New("no image inspector configured")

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
// The body is not the whole story for a container. The daemon stores the
// image's own labels on the child's Config.Labels and lets the body's win only
// on a key both set, so an image with `com.sockguard.allow.*` baked in (built
// or committed by a caller that can reach those endpoints) would otherwise
// hand the child grants the body never mentions. For Docker and libpod
// container creates, and a pod's infra image, the named image is inspected
// upstream, its labels are laid under the body's, and the merged set goes
// through the check. An inspect failure, or an image that is missing or
// unreadable, denies. The tag can still be moved between this inspect and the
// create, a window the caller would need to win a race for.
//
// libpod play/kube takes YAML naming any number of pods and images, so its
// child labels cannot be read soundly. It is refused unless the caller's own
// grants are unrestricted, in which case nothing it hands out can be wider.
// Swarm services are not image-inspected: the image is pulled and resolved on
// the nodes, not necessarily the daemon this proxy fronts, and the task
// containers inherit its labels. A service create or update is refused for a
// caller whose grants are not unrestricted, whatever labels the body carries.
//
// When the body cannot be read or decoded the daemon's view of it is unknown,
// so the request is refused rather than waved through.
func delegationDenial(w http.ResponseWriter, r *http.Request, callerLabels map[string]string, labelPrefix string, inspect imageLabelInspector) (message string, inspectErr error) {
	spec, applies, err := filter.SubmittedWorkloadSpec(w, r)
	if !applies {
		return "", nil
	}
	if err != nil {
		return delegationUninspectableMsg, err
	}
	if spec.Opaque {
		if newCallerGrants(callerLabels, labelPrefix).unrestricted() {
			return "", nil
		}
		return delegationKubeDeniedMsg, nil
	}

	if spec.Service && !newCallerGrants(callerLabels, labelPrefix).unrestricted() {
		return delegationServiceDeniedMsg, nil
	}

	sets := spec.Labels
	if spec.Image != "" {
		if inspect == nil {
			return delegationUninspectableMsg, errNoImageInspector
		}
		imageLabels, ierr := inspect(r.Context(), spec.Image)
		if ierr != nil {
			return delegationUninspectableMsg, ierr
		}
		sets = []map[string]string{mergeImageLabels(imageLabels, sets)}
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
