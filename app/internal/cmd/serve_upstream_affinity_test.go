package cmd

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/upstream"
)

func TestServeKeepsVisibilityLookupAndForwardingOnSameEndpoint(t *testing.T) {
	const inspectPath = "/containers/example/json"
	const clientPath = "/v1.52" + inspectPath
	var activeChanged atomic.Bool
	var primaryLookups, primaryForwards, standbyLookups, standbyForwards atomic.Int32
	var resolver *upstream.Resolver
	daemon := func(primary bool, lookups, forwards *atomic.Int32) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case inspectPath:
				lookups.Add(1)
				if primary && activeChanged.CompareAndSwap(false, true) {
					if err := resolver.CheckReachable(r.Context()); err != nil {
						t.Errorf("change active selection: %v", err)
					}
				}
			case clientPath:
				forwards.Add(1)
			default:
				t.Errorf("unexpected upstream path %q", r.URL.Path)
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"Name":"/example","Config":{"Labels":{"team":"demo"}}}`)
		}
	}
	primary := httptest.NewServer(daemon(true, &primaryLookups, &primaryForwards))
	t.Cleanup(primary.Close)
	standby := httptest.NewServer(daemon(false, &standbyLookups, &standbyForwards))
	t.Cleanup(standby.Close)
	var err error
	resolver, err = upstream.New([]upstream.Endpoint{
		{Name: "primary", Network: "tcp", Address: primary.Listener.Addr().String()},
		{Name: "standby", Network: "tcp", Address: standby.Listener.Addr().String()},
	}, upstream.Options{
		Interval: -1,
		Probe: func(_ context.Context, ep upstream.Endpoint) error {
			if ep.Name == "primary" && activeChanged.Load() {
				return errors.New("test marks primary inactive")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := resolver.CheckReachable(t.Context()); err != nil {
		t.Fatal(err)
	}

	cfg := config.Defaults()
	cfg.Health.Enabled = false
	cfg.Log.AccessLog = false
	cfg.Response.NamePatterns = []string{"example"}
	cfg.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: http.MethodGet, Path: inspectPath}, Action: "allow"}}
	rules, err := compileRuleConfigsForTest(cfg.Rules)
	if err != nil {
		t.Fatal(err)
	}
	handler, teardown, _ := buildServeHandlerChainWithRuntime(serveHandlerBuild{
		Cfg:     &cfg,
		Logger:  newDiscardLogger(),
		Rules:   rules,
		Runtime: &serveRuntime{resolver: resolver},
	})
	t.Cleanup(teardown)

	send := func() {
		t.Helper()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, clientPath, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body)
		}
	}
	send()
	if primaryLookups.Load() != 1 || primaryForwards.Load() != 1 || standbyLookups.Load() != 0 || standbyForwards.Load() != 0 {
		t.Fatalf("first request: primary lookup/forward=%d/%d, standby=%d/%d", primaryLookups.Load(), primaryForwards.Load(), standbyLookups.Load(), standbyForwards.Load())
	}
	send()
	if primaryLookups.Load() != 1 || primaryForwards.Load() != 1 || standbyLookups.Load() != 1 || standbyForwards.Load() != 1 {
		t.Fatalf("after second request: primary lookup/forward=%d/%d, standby=%d/%d", primaryLookups.Load(), primaryForwards.Load(), standbyLookups.Load(), standbyForwards.Load())
	}
}
