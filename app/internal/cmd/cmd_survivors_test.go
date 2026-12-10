package cmd

import "testing"

// serve_listeners.go beginHandler, `t.nextID++`: ids count up from 1. A
// decrement would hand out the top of the uint64 range instead.
func TestHijackedConnTrackerHandlerIDsCountUpFromOne(t *testing.T) {
	tracker := &hijackedConnTracker{}
	noop := func() {}
	first := tracker.beginHandler(noop)
	second := tracker.beginHandler(noop)
	if first != 1 || second != 2 {
		t.Fatalf("handler ids = %d, %d; want 1, 2", first, second)
	}
	tracker.endHandler(first)
	tracker.endHandler(second)
}
