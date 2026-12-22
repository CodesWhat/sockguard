package filter

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
)

func TestContainerUpdateCeilingsSerializeDockerAndLibpodAliases(t *testing.T) {
	for _, test := range []struct {
		name           string
		uncappedWriter bool
	}{
		{name: "both profiles check ceilings"},
		{name: "an uncapped profile still serializes writes", uncappedWriter: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const sharedID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
				const otherID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
				const quotaBefore = 25_000
				const quotaAfter = 50_000
				quota := int64(quotaBefore)
				secondAliasReads, secondPinnedReads := 0, 0
				firstStarted := make(chan struct{})
				releaseFirst := make(chan struct{})
				finishFirst := sync.OnceFunc(func() { close(releaseFirst) })
				defer finishFirst()

				stateFor := func(id string) ContainerUpdateInspectResult {
					if id == "separate" || id == otherID {
						return ContainerUpdateInspectResult{ID: otherID, CpuQuota: quotaBefore, CpuPeriod: 100_000}
					}
					return ContainerUpdateInspectResult{ID: sharedID, CpuQuota: quota, CpuPeriod: 100_000}
				}
				strict := PolicyConfig{ContainerUpdate: ContainerUpdateOptions{
					AllowResourceUpdates: true, MaxNanoCPUs: 500_000_000,
				}}
				firstOpts := ResourceLimitGuardOptions{
					PolicyConfig: strict,
					InspectContainer: func(_ context.Context, id string) (ContainerUpdateInspectResult, bool, error) {
						return stateFor(id), true, nil
					},
				}
				if test.uncappedWriter {
					firstOpts.Profiles = map[string]Policy{
						"uncapped": {PolicyConfig: PolicyConfig{ContainerUpdate: ContainerUpdateOptions{AllowResourceUpdates: true}}},
					}
					firstOpts.ResolveProfile = func(*http.Request) (string, bool) { return "uncapped", true }
				}
				first := ResourceLimitGuardWithOptions(testLogger(), firstOpts)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/v1.45/containers/"+sharedID+"/update" {
						t.Errorf("first update forwarded to %q", r.URL.Path)
					}
					close(firstStarted)
					<-releaseFirst
					quota = quotaAfter
					w.WriteHeader(http.StatusNoContent)
				}))

				second := ResourceLimitGuardWithOptions(testLogger(), ResourceLimitGuardOptions{
					PolicyConfig: strict,
					InspectContainer: func(_ context.Context, id string) (ContainerUpdateInspectResult, bool, error) {
						switch id {
						case "native-alias":
							secondAliasReads++
						case sharedID:
							secondPinnedReads++
						}
						return stateFor(id), true, nil
					},
					InspectLibpodCgroupConf: noPersistedUnified,
				})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/v5.0.0/libpod/containers/"+otherID+"/update" {
						t.Errorf("unexpected downstream update to %q", r.URL.Path)
					}
					w.WriteHeader(http.StatusNoContent)
				}))

				firstResult, firstDone := startGuardedContainerUpdate(t.Context(), first,
					"/v1.45/containers/first-alias/update", `{"CpuQuota":50000}`)
				<-firstStarted
				secondResult, secondDone := startGuardedContainerUpdate(t.Context(), second,
					"/v5.0.0/libpod/containers/native-alias/update", `{"cpu":{"period":50000}}`)
				synctest.Wait()
				if secondAliasReads != 1 || secondPinnedReads != 0 {
					t.Fatalf("waiting update performed %d alias and %d pinned inspections", secondAliasReads, secondPinnedReads)
				}

				otherResult, otherDone := startGuardedContainerUpdate(t.Context(), second,
					"/v5.0.0/libpod/containers/separate/update", `{"cpu":{"period":50000}}`)
				synctest.Wait()
				select {
				case <-otherDone:
					if otherResult.Code != http.StatusNoContent {
						t.Fatalf("independent container update got %d: %s", otherResult.Code, otherResult.Body)
					}
				default:
					t.Fatal("independent container update waited for the first container")
				}

				finishFirst()
				<-firstDone
				<-secondDone
				if firstResult.Code != http.StatusNoContent {
					t.Fatalf("first update got %d: %s", firstResult.Code, firstResult.Body)
				}
				if secondResult.Code != http.StatusForbidden || secondPinnedReads != 1 {
					t.Fatalf("queued update got %d with %d pinned inspections: %s", secondResult.Code, secondPinnedReads, secondResult.Body)
				}
			})
		})
	}
}

func startGuardedContainerUpdate(ctx context.Context, handler http.Handler, path, body string) (*httptest.ResponseRecorder, <-chan struct{}) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, path, strings.NewReader(body))
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.ServeHTTP(rec, req)
	}()
	return rec, done
}

func TestContainerUpdateLockDropsCanceledWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var locks containerUpdateLockSet
		release, ok := locks.acquire(t.Context(), "shared")
		if !ok {
			t.Fatal("initial acquisition failed")
		}
		defer release()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan bool, 1)
		go func() {
			release, acquired := locks.acquire(ctx, "shared")
			if acquired {
				release()
			}
			done <- acquired
		}()
		synctest.Wait()
		cancel()
		if <-done {
			t.Fatal("canceled waiter acquired the lock")
		}
		locks.mu.Lock()
		users := locks.entries["shared"].users
		locks.mu.Unlock()
		if users != 1 {
			t.Fatalf("lock users = %d, want just the holder", users)
		}
	})
}

func TestContainerUpdateCeilingsRequireThePinnedContainerOnReinspect(t *testing.T) {
	for _, test := range []struct {
		name, id string
		found    bool
		err      error
		status   int
	}{
		{name: "identity mismatch", id: "another-container", found: true, status: http.StatusBadGateway},
		{name: "disappeared", status: http.StatusNotFound},
		{name: "unavailable", err: errors.New("inspect unavailable"), status: http.StatusBadGateway},
	} {
		t.Run(test.name, func(t *testing.T) {
			var inspected []string
			opts := ResourceLimitGuardOptions{
				PolicyConfig: PolicyConfig{ContainerUpdate: ContainerUpdateOptions{
					AllowResourceUpdates: true, MaxMemoryBytes: 128 << 20,
				}},
				InspectContainer: func(_ context.Context, id string) (ContainerUpdateInspectResult, bool, error) {
					inspected = append(inspected, id)
					if id == "alias" {
						return ContainerUpdateInspectResult{ID: testContainerID, Memory: 128 << 20}, true, nil
					}
					return ContainerUpdateInspectResult{ID: test.id, Memory: 128 << 20}, test.found, test.err
				},
			}
			out := runResourceGuardRequestRaw(t, opts, http.MethodPost, "/containers/alias/update", "{}", "audit")
			if out.status != test.status || out.forwarded != 0 {
				t.Fatalf("got status %d with %d forwarded requests: %s", out.status, out.forwarded, out.body)
			}
			if len(inspected) != 2 || inspected[0] != "alias" || inspected[1] != testContainerID {
				t.Fatalf("inspected %v, want alias followed by pinned container ID", inspected)
			}
		})
	}
}

func TestContainerUpdateWithoutCeilingsKeepsOneInspection(t *testing.T) {
	inspections := 0
	opts := ResourceLimitGuardOptions{
		PolicyConfig: PolicyConfig{ContainerUpdate: ContainerUpdateOptions{
			AllowResourceUpdates: true, RequireMemoryLimit: true,
		}},
		InspectContainer: func(context.Context, string) (ContainerUpdateInspectResult, bool, error) {
			inspections++
			return ContainerUpdateInspectResult{ID: testContainerID, Memory: 128 << 20}, true, nil
		},
	}
	out := runResourceGuardRequestRaw(t, opts, http.MethodPost, "/containers/test/update", "{}", "")
	if out.status != guardedRequestAllowedStatus || inspections != 1 {
		t.Fatalf("update returned %d after %d inspections: %s", out.status, inspections, out.body)
	}
}
