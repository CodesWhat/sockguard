package cmd

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/upstream"
)

func TestServeKeepsPolicyLookupAndForwardingOnSameEndpoint(t *testing.T) {
	t.Run("visibility", func(t *testing.T) {
		const path = "/containers/example/json"
		cfg := config.Defaults()
		cfg.Response.NamePatterns = []string{"example"}
		// The approved read is bound to the inspected ID, so the forwarded path
		// differs from the one the client sent.
		const id = "abababababababababababababababababababababababababababababababab"
		checkServeUpstreamAffinity(t, cfg, http.MethodGet, path, path, "/containers/"+id+"/json", "",
			`{"Id":"`+id+`","Name":"/example","Config":{"Labels":{"team":"demo"}}}`)
	})
	t.Run("Swarm rollback", func(t *testing.T) {
		cfg := config.Defaults()
		const route = "/services/example/update?version=1&rollback=previous"
		checkServeUpstreamAffinity(t, cfg, http.MethodPost, "/services/example",
			route, route, "{}",
			`{"ID":"example","Version":{"Index":1},"PreviousSpec":{"TaskTemplate":{"ContainerSpec":{"Image":"alpine"}}}}`)
	})
}

func checkServeUpstreamAffinity(t *testing.T, cfg config.Config, method, inspectPath, route, forwardRoute, requestBody, inspectResponse string) {
	t.Helper()
	clientPath := "/v1.52" + route
	forwardPath := "/v1.52" + forwardRoute
	var activeChanged atomic.Bool
	var primaryLookups, primaryForwards, standbyLookups, standbyForwards atomic.Int32
	var resolver *upstream.Resolver
	daemon := func(primary bool, lookups, forwards *atomic.Int32) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == inspectPath:
				lookups.Add(1)
				if primary && activeChanged.CompareAndSwap(false, true) {
					if err := resolver.CheckReachable(r.Context()); err != nil {
						t.Errorf("change active selection: %v", err)
					}
				}
			case r.Method == method && r.URL.RequestURI() == forwardPath:
				forwards.Add(1)
			default:
				t.Errorf("unexpected upstream path %q", r.URL.Path)
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, inspectResponse)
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

	cfg.Health.Enabled = false
	cfg.Log.AccessLog = false
	routePath, _, _ := strings.Cut(route, "?")
	cfg.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: method, Path: routePath}, Action: "allow"}}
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
		req := httptest.NewRequestWithContext(t.Context(), method, clientPath, strings.NewReader(requestBody))
		if requestBody != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		handler.ServeHTTP(rec, req)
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
