package ownership

import (
	"bytes"
	"context"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

type memberAttributesKey struct{}

// withMemberAttributes marks a context whose inspects are the member lookups of
// a network read, the only place the visibility layer reuses their metadata.
func withMemberAttributes(ctx context.Context) context.Context {
	return context.WithValue(ctx, memberAttributesKey{}, true)
}

func memberAttributes(ctx context.Context) bool {
	on, _ := ctx.Value(memberAttributesKey{}).(bool)
	return on
}

// recordMemberAttributes leaves a member container's name, image and network
// metadata on the request for the visibility layer. Best effort: a body the
// shared decoder cannot read records nothing and never changes the owner
// verdict.
func recordMemberAttributes(ctx context.Context, kind dockerresource.Kind, identifier string, body []byte) {
	if kind != dockerresource.KindContainer || !memberAttributes(ctx) {
		return
	}
	inspect, err := dockerresource.DecodeContainerInspect(bytes.NewReader(body))
	if err != nil {
		return
	}
	logging.Meta(ctx).RecordInspectedAttributes(string(kind), identifier, logging.InspectedAttributes{
		Names:    inspect.Names,
		Image:    inspect.Image,
		Networks: inspect.Networks,
	})
}
