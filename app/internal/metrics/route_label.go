package metrics

import (
	"net/http"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// unknownRouteLabel is the one label for every request the route table has no
// row for: an unrecognized path, a method the path has no row for, a request
// with no path at all. It is the only label that does not come from a table
// row, and nothing the client sent is ever copied into it.
const unknownRouteLabel = "unknown"

// routeLabels holds the route label of every table row, indexed by route.ID.
// It is built once at init, so labeling a request is an index into a slice:
// no path parsing, no concatenation, no allocation.
var routeLabels = buildRouteLabels()

func buildRouteLabels() []string {
	entries := route.Entries()
	labels := make([]string, len(entries))
	for i, e := range entries {
		labels[i] = routeTemplateLabel(e)
	}
	return labels
}

// routeTemplateLabel is the label for one table row: its pattern with the
// first parameter written as the family's identifier slot ({id}, or {name} for
// plugins) and any later parameter written as {destination}. Constraint
// suffixes such as ":.*" drop out, so a greedy and a single-segment name read
// the same. The label is built from the static pattern only, so a client
// cannot influence it, and rows that differ only by method share a label (the
// method has its own label on every series).
func routeTemplateLabel(e route.Entry) string {
	slot := "{id}"
	if e.Kind == route.KindPlugin {
		slot = "{name}"
	}
	p := e.Pattern
	var b strings.Builder
	b.Grow(len(p))
	first := true
	for len(p) > 0 {
		open := strings.IndexByte(p, '{')
		if open < 0 {
			break
		}
		closeAt := strings.IndexByte(p[open:], '}')
		if closeAt < 0 {
			break
		}
		b.WriteString(p[:open])
		if first {
			b.WriteString(slot)
			first = false
		} else {
			b.WriteString("{destination}")
		}
		p = p[open+closeAt+1:]
	}
	b.WriteString(p)
	return b.String()
}

// routeLabelFor returns the label of a Lookup result.
func routeLabelFor(m route.Match, found bool) string {
	if !found || int(m.ID) >= len(routeLabels) {
		return unknownRouteLabel
	}
	return routeLabels[m.ID]
}

// RouteCategory returns the low-cardinality route label for a request method
// and raw path: the label of the route table row the request resolves to, or
// "unknown". The path is normalized the way the access log middleware does it
// (version prefix stripped, cleaned) before the lookup.
func RouteCategory(method, rawPath string) string {
	return routeLabelFor(route.Lookup(method, apipath.NormalizePath(rawPath)))
}

// SummaryRouteLabel is the route label of a completed request's summary. It
// reads the row the filter stamped, or looks the already-normalized path up
// without normalizing it again, so it agrees with the Prometheus series for the
// same request. A summary with no normalized path reads "unknown": nothing
// stamped the request, which is what happens when a health, readiness or
// metrics path answers ahead of the filter.
func SummaryRouteLabel(s logging.RequestSummary) string {
	return stampedRouteLabel(s.Method, s.NormalizedPath, s.Route, s.RouteFound)
}

// stampedRouteLabel is the one rule both the span and the Prometheus label
// apply to a request the access log middleware has seen. The label comes from
// the row the filter stamped, else from a lookup of the normalized path, and a
// request with no normalized path is "unknown". The raw request path is never
// read, so the label set stays the table's rows plus "unknown".
func stampedRouteLabel(method, normPath string, m route.Match, found bool) string {
	if found {
		return routeLabelFor(m, true)
	}
	if normPath == "" {
		return unknownRouteLabel
	}
	return routeLabelFor(route.Lookup(method, normPath))
}

// routeLabel labels one request. The access log middleware has already looked
// the normalized path up and stamped the row on meta, so the common case reads
// that stamp. A request whose NormPath was set directly is looked up here. A
// request with no NormPath is "unknown", as in SummaryRouteLabel.
func routeLabel(req *http.Request, meta *logging.RequestMeta) string {
	if meta == nil {
		return unknownRouteLabel
	}
	method := ""
	if req != nil {
		method = req.Method
	}
	return stampedRouteLabel(method, meta.NormPath, meta.Route, meta.RouteFound)
}
