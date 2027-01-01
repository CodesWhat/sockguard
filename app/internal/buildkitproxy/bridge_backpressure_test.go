package buildkitproxy

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// TestBridgeBackpressureSlowClientReaderResponseCapStillEnforced checks that
// the HTTP/2 response delivers exactly the cap when the daemon writes an
// oversized response and the client reads slowly.
func TestBridgeBackpressureSlowClientReaderResponseCapStillEnforced(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxMessageBytes = 4096 // small, for a fast test

	const daemonChunks = 20
	const daemonChunkSize = 1024 // daemonChunks*daemonChunkSize = 20 KiB, far past the 4 KiB cap

	fastDaemon := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		chunk := bytes.Repeat([]byte("x"), daemonChunkSize)
		fl, _ := w.(http.Flusher)
		for i := 0; i < daemonChunks; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
		}
	})

	tb := newTestBridge(t, EndpointGRPC, allowAllPolicy, limits, fastDaemon)

	resp, err := tb.driver.RoundTrip(newGRPCRequest(t, "/grpc.health.v1.Health/Check", ""))
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	var total int
	buf := make([]byte, 64)
	for {
		n, readErr := resp.Body.Read(buf)
		total += n
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			t.Fatalf("read response after %d bytes: %v", total, readErr)
		}
		time.Sleep(time.Millisecond)
	}

	if int64(total) != limits.MaxMessageBytes {
		t.Fatalf("slow reader received %d bytes, want %d", total, limits.MaxMessageBytes)
	}

	if got := resp.Trailer.Get("Grpc-Status"); got != strconv.Itoa(grpcCodeResourceExhausted) {
		t.Fatalf("Grpc-Status trailer = %q, want %d (RESOURCE_EXHAUSTED)", got, grpcCodeResourceExhausted)
	}
}

func TestBridgeForwardReadsOnlyResponseCapPlusSentinel(t *testing.T) {
	const capBytes = 4 * 1024
	const bodyBytes = 20 * 1024
	body := &io.LimitedReader{R: bytes.NewReader(make([]byte, bodyBytes)), N: bodyBytes}
	bridge := newUnitTestBridge(t, &fakeClientLeg{resp: &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(body),
	}})
	bridge.limits.MaxMessageBytes = capBytes
	recorder := httptest.NewRecorder()

	bridge.forward(recorder, newGRPCRequest(t, "/grpc.health.v1.Health/Check", ""), "grpc.health.v1.Health", "Check")

	if got := bodyBytes - body.N; got != capBytes+1 {
		t.Errorf("read %d upstream body bytes, want %d including the sentinel", got, capBytes+1)
	}
	if got := recorder.Body.Len(); got != capBytes {
		t.Errorf("forwarded %d bytes, want %d", got, capBytes)
	}
	result := recorder.Result()
	defer func() { _ = result.Body.Close() }()
	if got := result.Trailer.Get("Grpc-Status"); got != strconv.Itoa(grpcCodeResourceExhausted) {
		t.Errorf("Grpc-Status trailer = %q, want %d (RESOURCE_EXHAUSTED)", got, grpcCodeResourceExhausted)
	}
}

// TestBridgeBackpressureSlowDaemonReaderStillDeliversFullBody covers the
// "fast-writing client, slow-reading daemon" direction: the driver sends a
// body comfortably under Limits.MaxMessageBytes as fast as HTTP/2 flow
// control allows, while the daemon handler deliberately reads it in small,
// delayed chunks. The request must still complete correctly — full,
// unmodified byte count received — within a generous but bounded deadline,
// proving the relay path streams under backpressure instead of either
// deadlocking or requiring an unbounded buffer to route around a slow
// consumer.
//
// This intentionally stays UNDER the size cap rather than exercising a
// request-body cap trip against a slow daemon: see
// TestBridgeForwardRequestSizeCapTripsResourceExhaustedWithoutClosingTunnel's
// own doc comment (bridge_test.go) for why driving a genuinely oversized
// request body through a live RoundTrip races the client's in-flight body
// write against the server's response and is avoided elsewhere in this
// package's tests in favor of deterministic, isolated coverage — the same
// reasoning applies here, so the cap-boundary case is covered separately
// (TestBridgeControlMediatedSolveSizeCapBoundary, bridge_dos_test.go)
// without the added variable of a slow reader.
func TestBridgeBackpressureSlowDaemonReaderStillDeliversFullBody(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxMessageBytes = 1 << 20 // 1 MiB cap

	const bodySize = 256 * 1024 // comfortably under the cap
	body := bytes.Repeat([]byte("y"), bodySize)

	var gotTotal int64
	daemonDone := make(chan struct{})
	slowDaemon := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(daemonDone)
		buf := make([]byte, 512)
		for {
			n, err := r.Body.Read(buf)
			atomic.AddInt64(&gotTotal, int64(n))
			if err != nil {
				break
			}
			time.Sleep(200 * time.Microsecond) // deliberately slower than the client can produce data
		}
		w.WriteHeader(http.StatusOK)
	})

	tb := newTestBridge(t, EndpointGRPC, allowAllPolicy, limits, slowDaemon)

	roundTripDone := make(chan error, 1)
	go func() {
		resp, err := tb.driver.RoundTrip(newGRPCRequest(t, "/grpc.health.v1.Health/Check", string(body)))
		if err != nil {
			roundTripDone <- err
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		roundTripDone <- nil
	}()

	select {
	case err := <-roundTripDone:
		if err != nil {
			t.Fatalf("RoundTrip against a slow-reading daemon failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("request against a slow-reading daemon did not complete within 10s — possible deadlock under backpressure")
	}

	select {
	case <-daemonDone:
	case <-time.After(2 * time.Second):
		t.Fatal("daemon handler never finished reading the request body")
	}

	if got := atomic.LoadInt64(&gotTotal); got != int64(bodySize) {
		t.Fatalf("daemon received %d bytes, want the full %d-byte body — backpressure must never drop or truncate data", got, bodySize)
	}
}
