package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// routeBenchRequests cover each way the classifiers read a path: a plain
// finite read, a followed log, a stats default, a grace-bound stop, a prune,
// a hijack and a request no route owns.
var routeBenchRequests = []struct {
	name, method, target string
}{
	{"containers_json", http.MethodGet, "/v1.45/containers/json"},
	{"logs_follow", http.MethodGet, "/v1.45/containers/web/logs?follow=1"},
	{"stats", http.MethodGet, "/containers/web/stats"},
	{"stop", http.MethodPost, "/containers/web/stop?t=5"},
	{"prune", http.MethodPost, "/containers/prune"},
	{"exec_start", http.MethodPost, "/exec/abc123/start"},
	{"libpod_logs", http.MethodGet, "/v5.0.0/libpod/containers/web/logs?follow=true"},
	{"no_route", http.MethodGet, "/nonsense/path"},
}

// BenchmarkRouteClassifiers runs each classifier the way the chain does: the
// filter middleware has already put the normalized path, and for the table
// versions the route, on the request metadata. "old" is the path-matching
// classifier the table replaced (route_oracle_test.go), so one run shows both.
func BenchmarkRouteClassifiers(b *testing.B) {
	for _, tc := range routeBenchRequests {
		r := httptest.NewRequest(tc.method, tc.target, nil)
		meta := &logging.RequestMeta{}
		meta.SetNormPath(r.Method, filter.NormalizePath(r.URL.Path))
		r = r.WithContext(logging.WithMeta(r.Context(), meta))
		w := httptest.NewRecorder()
		b.Run(tc.name+"/exemption/old", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				oldUpstreamExemptionForSet(w, r, false, false)
			}
		})
		b.Run(tc.name+"/exemption/table", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				upstreamExemptionForFlavor(w, r, false)
			}
		})
		b.Run(tc.name+"/streaming/old", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				oldIsStreamingRequest(w, r, false, false)
			}
		})
		b.Run(tc.name+"/streaming/table", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				IsStreamingRequestForFlavor(w, r, false)
			}
		})
		b.Run(tc.name+"/hijack/old", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				filter.IsHijackCandidatePath(r.Method, requestHijackPath(w, r))
			}
		})
		b.Run(tc.name+"/hijack/table", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				isHijackRequest(w, r)
			}
		})
	}
}
