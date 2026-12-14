package ownership

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

func recheckHandler(store *volumeStore, locks *KeyedLocks, forwarded *atomic.Int32, inspect func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error)) http.Handler {
	executor := NewVolumeCreateExecutor(locks)
	opts := Options{
		Owner:          "job-123",
		LabelKey:       implicitTestLabelKey,
		VolumeExecutor: executor,
		createVolume:   store.create,
		Locks:          locks,
	}
	final := executor.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	return middlewareWithDeps(testLogger(), opts, inspect, fakeInspector{}.inspectExec)(final)
}

// The owner check runs before the name lock, so a write queued behind another
// write to the name is checked again once it holds the lock. A volume that
// changed hands in between is refused.
func TestVolumeWriteIsRecheckedUnderTheNameLock(t *testing.T) {
	t.Parallel()
	owned := map[string]string{implicitTestLabelKey: "job-123"}
	foreign := map[string]string{implicitTestLabelKey: "someone-else"}
	tests := []struct {
		name      string
		method    string
		path      string
		during    map[string]string // the volume's labels once the lock is released; nil means removed
		wantCode  int
		forwarded int32
	}{
		{"delete, volume taken over by another owner", http.MethodDelete, "/volumes/vol", foreign, http.StatusForbidden, 0},
		{"delete, volume removed meanwhile", http.MethodDelete, "/volumes/vol", nil, http.StatusNotFound, 0},
		{"delete, still the caller's", http.MethodDelete, "/volumes/vol", owned, http.StatusNoContent, 1},
		{"versioned delete, taken over", http.MethodDelete, "/v1.45/volumes/vol", foreign, http.StatusForbidden, 0},
		{"libpod delete, taken over", http.MethodDelete, "/libpod/volumes/vol", foreign, http.StatusForbidden, 0},
		{"libpod delete, still the caller's", http.MethodDelete, "/libpod/volumes/vol", owned, http.StatusNoContent, 1},
		{"update, taken over", http.MethodPut, "/volumes/vol", foreign, http.StatusForbidden, 0},
		{"update, still the caller's", http.MethodPut, "/volumes/vol", owned, http.StatusNoContent, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store := newVolumeStore(map[string]map[string]string{"vol": owned})
			locks := NewKeyedLocks(0, 0)
			var forwarded atomic.Int32
			handler := recheckHandler(store, locks, &forwarded, store.inspect)

			// An earlier write to the same name holds the lock.
			release, err := locks.Acquire(t.Context(), []lockKey{{kind: dockerresource.KindVolume, name: "vol"}})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, strings.NewReader("")))
				done <- rec
			}()
			// Wait for the request's first check, which sees the caller's
			// own volume, then change the volume and let the queue move.
			deadline := time.Now().Add(5 * time.Second)
			for {
				store.mu.Lock()
				seen := len(store.inspects)
				store.mu.Unlock()
				if seen > 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("request never inspected the volume")
				}
				time.Sleep(time.Millisecond)
			}
			store.mu.Lock()
			if tt.during == nil {
				delete(store.volumes, "vol")
			} else {
				store.volumes["vol"] = tt.during
			}
			store.mu.Unlock()
			release()

			rec := <-done
			if rec.Code != tt.wantCode || forwarded.Load() != tt.forwarded {
				t.Fatalf("status = %d forwarded = %d, want %d / %d: %s", rec.Code, forwarded.Load(), tt.wantCode, tt.forwarded, rec.Body.String())
			}
		})
	}
}

// The second check has to ask the daemon again, not read back the first
// answer the request memoized.
func TestVolumeWriteRecheckSkipsTheRequestMemo(t *testing.T) {
	t.Parallel()
	var fresh []bool
	inspect := func(ctx context.Context, kind dockerresource.Kind, _ string) (map[string]string, bool, error) {
		fresh = append(fresh, freshInspect(ctx))
		return map[string]string{implicitTestLabelKey: "job-123"}, true, nil
	}
	var forwarded atomic.Int32
	handler := recheckHandler(newVolumeStore(nil), NewKeyedLocks(0, 0), &forwarded, inspect)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/volumes/vol", nil))
	if rec.Code != http.StatusNoContent || len(fresh) != 2 || fresh[0] || !fresh[1] {
		t.Fatalf("status = %d fresh = %v, want 204 and a plain then a fresh inspect", rec.Code, fresh)
	}
}

// A request that is not a volume write is not checked a second time.
func TestVolumeWriteRecheckIsLimitedToVolumeWrites(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ method, path string }{
		{http.MethodGet, "/volumes/vol"},
		{http.MethodPost, "/volumes/prune"},
	} {
		if isOwnerCheckedVolumeWrite(tt.method, tt.path) {
			t.Fatalf("%s %s should not be rechecked", tt.method, tt.path)
		}
	}
}
