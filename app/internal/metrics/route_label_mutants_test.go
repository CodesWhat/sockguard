package metrics

import (
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

func TestRouteTemplateLabelShapes(t *testing.T) {
	cases := []struct {
		name  string
		entry route.Entry
		want  string
	}{
		{"parameter first", route.Entry{Pattern: "{a}/x"}, "{id}/x"},
		{"parameter only", route.Entry{Pattern: "{a}"}, "{id}"},
		{"one parameter", route.Entry{Pattern: "/containers/{name}/json"}, "/containers/{id}/json"},
		{"greedy drops constraint", route.Entry{Pattern: "/libpod/images/{name:.*}/json"}, "/libpod/images/{id}/json"},
		{"second parameter", route.Entry{Pattern: "/libpod/containers/{name}/archive/{path}"}, "/libpod/containers/{id}/archive/{destination}"},
		{"plugin slot", route.Entry{Kind: route.KindPlugin, Pattern: "/plugins/{name}/enable"}, "/plugins/{name}/enable"},
		{"no parameter", route.Entry{Pattern: "/_ping"}, "/_ping"},
		{"unclosed brace stays literal", route.Entry{Pattern: "/a/{b"}, "/a/{b"},
		{"empty", route.Entry{}, ""},
	}
	for _, c := range cases {
		if got := routeTemplateLabel(c.entry); got != c.want {
			t.Errorf("%s: routeTemplateLabel(%q) = %q, want %q", c.name, c.entry.Pattern, got, c.want)
		}
	}
}

func TestRouteLabelForIDBounds(t *testing.T) {
	last := route.ID(len(routeLabels) - 1)
	if got := routeLabelFor(route.Match{ID: last}, true); got != routeLabels[last] {
		t.Errorf("last row label = %q, want %q", got, routeLabels[last])
	}
	// An ID one past the last row names no row. It must read "unknown", not
	// index past the end of the label slice.
	past := route.ID(len(routeLabels))
	if got := routeLabelFor(route.Match{ID: past}, true); got != unknownRouteLabel {
		t.Errorf("out-of-range ID label = %q, want %q", got, unknownRouteLabel)
	}
	if got := routeLabelFor(route.Match{ID: last}, false); got != unknownRouteLabel {
		t.Errorf("unfound label = %q, want %q", got, unknownRouteLabel)
	}
}
