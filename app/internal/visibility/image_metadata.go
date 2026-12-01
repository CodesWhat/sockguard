package visibility

import (
	"github.com/codeswhat/sockguard/v3/app/internal/responsefilter"
)

// image_metadata.go scopes the container figures an image response carries.
//
// An image summary reports how many containers use it, and the containerd
// image store lists those containers' IDs under each manifest. Both are
// computed over the whole daemon, so a visible image would keep describing
// containers this policy hides. Any active policy can hide containers (a
// label selector, a name, image or network axis), so every image list and
// image inspect read is projected: the count becomes the API's own "not
// available" value and the manifest ID lists are emptied. See
// responsefilter.ScopeImageSummary.

// flushImageInspect rewrites the buffered GET /images/{name}/json body.
func (p *patternFilterWriter) flushImageInspect() error {
	return p.flushProjected(responsefilter.ScopeImageInspect)
}

// flushProjected decodes the buffered body, applies project and commits the
// result. Like the other flush steps it refuses a 304 and passes statuses with
// no body to rewrite.
func (p *patternFilterWriter) flushProjected(project func([]byte) ([]byte, error)) error {
	if committed, err := p.commitIfUnfilterable(); committed {
		return err
	}
	body, err := p.decodedBody()
	if err != nil {
		return err
	}
	projected, err := project(body)
	if err != nil {
		return err
	}
	return p.commitFilteredBody(projected)
}
