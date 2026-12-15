package logging

import (
	"io"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

func TestSetHijackedStatusIgnoresNonPositiveCodes(t *testing.T) {
	tests := []struct {
		name  string
		start int
		code  int
		want  int
	}{
		{"negative is ignored", 0, -1, 0},
		{"zero is ignored", 0, 0, 0},
		{"zero keeps an earlier status", 101, 0, 101},
		{"one is recorded", 0, 1, 1},
		{"switching protocols is recorded", 0, 101, 101},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &RequestMeta{HijackedStatus: tt.start}
			m.SetHijackedStatus(tt.code)
			if m.HijackedStatus != tt.want {
				t.Errorf("HijackedStatus = %d, want %d", m.HijackedStatus, tt.want)
			}
		})
	}
	var nilMeta *RequestMeta
	nilMeta.SetHijackedStatus(101) // must not panic
}

func TestRequestIDDefaultsAreHalfThePool(t *testing.T) {
	if requestIDRefillThreshold != requestIDPoolSize/2 {
		t.Errorf("requestIDRefillThreshold = %d, want %d", requestIDRefillThreshold, requestIDPoolSize/2)
	}
	if got := defaultRequestIDGenerator.refillThreshold; got != requestIDPoolSize/2 {
		t.Errorf("default generator refillThreshold = %d, want %d", got, requestIDPoolSize/2)
	}
}

func TestSetNormPathRestampsOnlyWhenPathChangesOrRouteMissing(t *testing.T) {
	t.Run("a different path is re-resolved", func(t *testing.T) {
		m := &RequestMeta{}
		m.SetNormPath("GET", "/containers/json")
		if !m.RouteFound {
			t.Fatal("route not found for /containers/json")
		}
		first := m.Route
		m.SetNormPath("GET", "/version")
		if m.NormPath != "/version" {
			t.Errorf("NormPath = %q, want /version", m.NormPath)
		}
		if !m.RouteFound || m.Route == first {
			t.Errorf("Route was not re-resolved for the new path")
		}
	})
	t.Run("the same stamped path skips the lookup", func(t *testing.T) {
		m := &RequestMeta{}
		m.SetNormPath("GET", "/containers/json")
		sentinel := route.Match{}
		m.Route = sentinel
		m.SetNormPath("GET", "/containers/json")
		if m.Route != sentinel {
			t.Error("lookup ran again for an already stamped path")
		}
	})
	t.Run("the same path without a route is looked up again", func(t *testing.T) {
		m := &RequestMeta{NormPath: "/containers/json"}
		m.SetNormPath("GET", "/containers/json")
		if !m.RouteFound {
			t.Error("route not resolved when the path was set but never looked up")
		}
	})
}

func TestFileOutputBuffersAtLogBufferSize(t *testing.T) {
	if logBufferSize != 64*1024 {
		t.Errorf("logBufferSize = %d, want 65536", logBufferSize)
	}
	// Log outputs must be relative paths, so work from a scratch directory.
	t.Chdir(t.TempDir())
	out := "access.log"
	w, closer, err := outputWriter(out)
	if err != nil {
		t.Fatalf("outputWriter: %v", err)
	}
	t.Cleanup(func() { _ = closer.Close() })
	bw, ok := w.(*bufferedFileWriter)
	if !ok {
		t.Fatalf("writer is %T, want *bufferedFileWriter", w)
	}
	if bw.flushSize != logBufferSize {
		t.Errorf("flushSize = %d, want %d", bw.flushSize, logBufferSize)
	}
}

func TestAuditDropWarningRateLimitBoundary(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	tests := []struct {
		name     string
		age      time.Duration
		wantWarn bool
	}{
		{"one nanosecond inside the interval", auditDropWarningInterval - 1, false},
		{"exactly one interval", auditDropWarningInterval, true},
		{"one nanosecond past the interval", auditDropWarningInterval + 1, true},
	}
	for _, tt := range tests {
		t.Run("drop "+tt.name, func(t *testing.T) {
			l := NewAuditLogger(io.Discard)
			t.Cleanup(func() { _ = l.Close() })
			l.clock = func() time.Time { return base }
			last := base.Add(-tt.age).UnixNano()
			l.lastWarn.Store(last)
			l.recordDrop()
			if warned := l.lastWarn.Load() != last; warned != tt.wantWarn {
				t.Errorf("warned = %v, want %v", warned, tt.wantWarn)
			}
		})
		t.Run("loss "+tt.name, func(t *testing.T) {
			l := NewAuditLogger(io.Discard)
			t.Cleanup(func() { _ = l.Close() })
			l.clock = func() time.Time { return base }
			last := base.Add(-tt.age).UnixNano()
			l.lastLostWarn.Store(last)
			l.recordLoss(io.ErrShortWrite)
			if warned := l.lastLostWarn.Load() != last; warned != tt.wantWarn {
				t.Errorf("warned = %v, want %v", warned, tt.wantWarn)
			}
		})
	}
}
