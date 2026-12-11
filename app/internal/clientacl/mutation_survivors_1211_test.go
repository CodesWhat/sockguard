package clientacl

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// A source that has spent part of its budget must not refill past the burst
// however long it stays quiet.
func TestCredentialFailureLimiterRefillNeverExceedsCapacityFromPartialBudget(t *testing.T) {
	tests := []struct {
		name  string
		spent int
		pause time.Duration
	}{
		{"one spent, a day quiet", 1, 24 * time.Hour},
		{"five spent, an hour quiet", 5, time.Hour},
		{"nine spent, two minutes quiet", 9, 2 * time.Minute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clock := newLimiterClock()
			l := NewCredentialFailureLimiter(clock.Now)
			for range tt.spent {
				l.fail("a", "c")
			}
			clock.advance(tt.pause)
			for i := 1; i <= 10; i++ {
				if v := l.fail("a", "c"); v.throttled {
					t.Fatalf("failure %d after the pause was throttled: %+v", i, v)
				}
			}
			v := l.fail("a", "c")
			if !v.throttled {
				t.Fatal("failure 11 after the pause was not throttled: the bucket refilled past the burst")
			}
			if v.retryAfter != 6*time.Second {
				t.Fatalf("retryAfter = %s, want 6s", v.retryAfter)
			}
		})
	}
}

func TestMiddlewareWithRoundTripperResolvesLabelsThroughTheTransport(t *testing.T) {
	tests := []struct {
		name  string
		stage Stage
	}{
		{"all", StageAll},
		{"labels", StageLabels},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var seen []string
			rt := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				seen = append(seen, r.Method+" "+r.URL.Path)
				return nil, errors.New("daemon unreachable")
			})
			reached := false
			handler := MiddlewareWithRoundTripper(rt, testLogger(), Options{
				ContainerLabels: ContainerLabelOptions{Enabled: true},
				Stage:           tt.stage,
			})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))

			req := httptest.NewRequest(http.MethodGet, "/version", nil)
			req.RemoteAddr = "10.0.0.1:1"
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if len(seen) != 1 || seen[0] != "GET /containers/json" {
				t.Fatalf("transport requests = %q, want exactly [GET /containers/json]", seen)
			}
			if rec.Code != http.StatusBadGateway || reached {
				t.Fatalf("status = %d reached = %v, want 502 and the handler not reached", rec.Code, reached)
			}
		})
	}
}

type markerHandler struct{ name string }

func (markerHandler) ServeHTTP(http.ResponseWriter, *http.Request) {}

// With no CIDRs, no profile selection and no label ACL there is nothing to run,
// so the chain gets the next handler back untouched, not a wrapper around it.
func TestMiddlewareReturnsNextUnwrappedWhenThereIsNoWork(t *testing.T) {
	tests := []struct {
		name string
		opts Options
	}{
		{"all stages, empty options", Options{}},
		{"identity stage, empty options", Options{Stage: StageIdentity}},
		{"labels stage, empty options", Options{Stage: StageLabels}},
		{"identity stage, only labels enabled", Options{Stage: StageIdentity, ContainerLabels: ContainerLabelOptions{Enabled: true}}},
		{"labels stage, only CIDRs", Options{Stage: StageLabels, AllowedCIDRs: []string{"10.0.0.0/8"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			next := &markerHandler{name: "next"}
			got := middlewareWithDeps(testLogger(), tt.opts, nil)(next)
			if got != http.Handler(next) {
				t.Fatalf("middleware wrapped the next handler (%T), want it returned as is", got)
			}
		})
	}
}

func TestDelegationLogsInspectFailureOnlyWhenTheBodyCouldNotBeInspected(t *testing.T) {
	caller := map[string]string{testPrefix + "post": "/containers/create"}
	const logLine = "could not inspect the request body"
	tests := []struct {
		name    string
		body    string
		wantMsg string
		wantLog bool
	}{
		{"malformed body", `{"Labels":`, "client label policy denied request: workload ACL labels could not be inspected", true},
		{"joins another network namespace", `{"Image":"alpine","HostConfig":{"NetworkMode":"container:other"}}`, "client label policy denied request: workload would join another network namespace and the caller's grants are not unrestricted", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			handler := middlewareWithImageInspector(logger, Options{
				ContainerLabels: ContainerLabelOptions{Enabled: true, LabelPrefix: testPrefix},
			}, fakeResolver{
				found:  true,
				client: resolvedClient{ID: "resolved-parent", Labels: caller},
			}.resolveClient, noImageLabels)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("a denied create reached the next handler")
			}))

			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(tt.body))
			req.RemoteAddr = "172.18.0.5:45678"
			req = req.WithContext(logging.WithMeta(req.Context(), &logging.RequestMeta{RolloutMode: "enforce"}))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			var denial struct {
				Message string `json:"message"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &denial); err != nil {
				t.Fatalf("body %q is not JSON: %v", rec.Body.String(), err)
			}
			if rec.Code != http.StatusForbidden || denial.Message != tt.wantMsg {
				t.Fatalf("status = %d message = %q, want 403 with %q", rec.Code, denial.Message, tt.wantMsg)
			}
			if got := strings.Contains(logs.String(), logLine); got != tt.wantLog {
				t.Fatalf("inspect failure logged = %v, want %v; log = %q", got, tt.wantLog, logs.String())
			}
		})
	}
}
