package buildkitproxy

import (
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/control"
)

// ExporterPushRequested is shared with the classic POST /build gate in
// internal/filter, so checkSolveExporters has to refuse exactly what it reports
// as a push when no registry is allowed.
func TestExporterPushRequested(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		exporter string
		attrs    map[string]string
		push, ok bool
	}{
		{exporter: "image", ok: true},
		{exporter: "image", attrs: map[string]string{"push": "true"}, push: true, ok: true},
		{exporter: "image", attrs: map[string]string{"push": "T"}, push: true, ok: true},
		{exporter: "image", attrs: map[string]string{"push": "1"}, push: true, ok: true},
		{exporter: "moby", attrs: map[string]string{"push": "true"}, push: true, ok: true},
		{exporter: "moby", attrs: map[string]string{"push": "false"}, ok: true},
		{exporter: "image", attrs: map[string]string{"push": "0"}, ok: true},
		{exporter: "image", attrs: map[string]string{"push": ""}},
		{exporter: "moby", attrs: map[string]string{"push": "yes"}},
		{exporter: "image", attrs: map[string]string{"push-by-digest": "true"}, ok: true},
		{exporter: "image", attrs: map[string]string{"PUSH": "true"}, ok: true},
		{exporter: "local", attrs: map[string]string{"push": "true"}, ok: true},
	} {
		push, ok := ExporterPushRequested(tc.exporter, tc.attrs)
		if push != tc.push || ok != tc.ok {
			t.Errorf("%s %v = (%v, %v), want (%v, %v)", tc.exporter, tc.attrs, push, ok, tc.push, tc.ok)
		}
		req := &control.SolveRequest{Exporters: []*control.Exporter{{Type: tc.exporter, Attrs: tc.attrs}}}
		d := checkSolveExporters(req, SolvePolicy{AllowedExporters: []string{tc.exporter}})
		if refused := d != nil; refused != (tc.push || !tc.ok) {
			t.Errorf("%s %v: mediated denial = %v", tc.exporter, tc.attrs, d)
		}
	}
}
