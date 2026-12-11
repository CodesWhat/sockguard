package health

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestMonitorProbeReportsVerdictAndRecordsState(t *testing.T) {
	t.Parallel()
	var dialCalls atomic.Int32
	// failureTTL and ttl of zero mean every Probe dials fresh.
	checker := newUpstreamHealthChecker(0, 50*time.Millisecond, time.Now,
		func(context.Context, string, string) (net.Conn, error) {
			if dialCalls.Add(1) == 1 {
				return nil, errors.New("upstream down")
			}
			return noopConn{}, nil
		})
	checker.failureTTL = 0
	m := newMonitorWithChecker("/tmp/upstream.sock", time.Now(), testLogger(), checker)

	down := m.Probe(context.Background())
	if down.Up || down.Status != "unreachable" || down.Err == nil {
		t.Fatalf("first probe = %#v, want unreachable with error", down)
	}
	if down.Changed {
		t.Error("first probe Changed = true, want false with no prior state")
	}
	if down.CheckedAt.IsZero() {
		t.Error("first probe CheckedAt is zero")
	}

	up := m.Probe(context.Background())
	if !up.Up || up.Status != "connected" || up.Err != nil {
		t.Fatalf("second probe = %#v, want connected", up)
	}
	if !up.Changed {
		t.Error("second probe Changed = false, want true after down to up")
	}

	again := m.Probe(context.Background())
	if again.Changed {
		t.Error("third probe Changed = true, want false when the verdict is unchanged")
	}
}

type recordingDialer struct {
	network, address string
	err              error
}

func (d *recordingDialer) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	d.network, d.address = network, address
	if d.err != nil {
		return nil, d.err
	}
	return noopConn{}, nil
}

func TestNewMonitorWithDialerProbesThroughDialer(t *testing.T) {
	t.Parallel()
	t.Run("reachable", func(t *testing.T) {
		d := &recordingDialer{}
		m := NewMonitorWithDialer("failover-pool", d, time.Now(), nil)
		state := m.Probe(context.Background())
		if !state.Up || state.Status != "connected" {
			t.Fatalf("state = %#v, want connected", state)
		}
		if d.network != "unix" {
			t.Errorf("dialed network = %q, want unix", d.network)
		}
	})
	t.Run("unreachable", func(t *testing.T) {
		d := &recordingDialer{err: errors.New("no upstream")}
		m := NewMonitorWithDialer("failover-pool", d, time.Now(), testLogger())
		state := m.Probe(context.Background())
		if state.Up || state.Status != "unreachable" || state.Err == nil {
			t.Fatalf("state = %#v, want unreachable with error", state)
		}
	})
}
