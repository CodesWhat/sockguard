package buildkitrunner

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/gateway"
	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/pb"
	"github.com/codeswhat/sockguard/v3/app/internal/h2conn"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const maxRelayFuzzBytes = 1 << 20

var fuzzRelayMethods = []string{
	"Ping", "Solve", "ResolveImageConfig", "ResolveSourceMeta", "ReadFile", "ReadDir",
	"StatFile", "Evaluate", "Return", "Inputs", "Warn",
	"ExecProcess", "NewContainer", "", "solve", "Solve/", "../Solve",
}

// FuzzGatewayRelay sends hostile frontend requests (method, path, query,
// gRPC-Encoding and body) at the relay in front of a live upstream. The
// frontend is the untrusted side: the relay must answer every request it
// refuses with a non-zero gRPC status and without touching the upstream, and
// every request it forwards must be a POST to an allowlisted gateway method
// carrying exactly the one uncompressed frame the frontend sent, with a Solve
// that parses as a SolveRequest.
func FuzzGatewayRelay(f *testing.F) {
	solve := func(def ...[]byte) []byte {
		payload, err := proto.Marshal(&gateway.SolveRequest{Definition: &pb.Definition{Def: def}})
		if err != nil {
			f.Fatal(err)
		}
		return frameMessage(payload)
	}
	op, err := proto.Marshal(&pb.Op{Op: &pb.Op_Source{Source: &pb.SourceOp{Identifier: "docker-image://docker.io/library/alpine:3.20"}}})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(uint8(1), uint8(0), uint8(0), frameMessage(nil))
	f.Add(uint8(1), uint8(1), uint8(0), solve(op))
	f.Add(uint8(1), uint8(1), uint8(0), solve(op, op, []byte{0xff}))
	f.Add(uint8(1), uint8(1), uint8(0), solve())
	f.Add(uint8(1), uint8(1), uint8(0), frameMessage([]byte{0xff}))
	f.Add(uint8(1), uint8(2), uint8(0), frameMessage([]byte{0x0a, 0x00}))
	f.Add(uint8(1), uint8(0), uint8(1), frameMessage(nil))
	f.Add(uint8(1), uint8(0), uint8(2), frameMessage(nil))
	f.Add(uint8(1), uint8(11), uint8(0), frameMessage(nil))
	f.Add(uint8(1), uint8(12), uint8(0), frameMessage(nil))
	f.Add(uint8(1), uint8(0), uint8(3), frameMessage(nil))
	f.Add(uint8(1), uint8(0), uint8(0), []byte{0, 0, 0, 0})
	f.Add(uint8(1), uint8(0), uint8(0), append(frameMessage(nil), 0))
	f.Add(uint8(1), uint8(0), uint8(0), []byte{1, 0, 0, 0, 0})
	f.Add(uint8(1), uint8(0), uint8(0), []byte{0, 0xff, 0xff, 0xff, 0xff})
	f.Add(uint8(0), uint8(0), uint8(0), []byte(nil))

	var (
		mu             sync.Mutex
		upstream       []byte
		upstreamMethod string
		upstreamTarget string
		reached        int
	)
	responseFrame := []byte{0, 0, 0, 0, 2, 0x0a, 0}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		reached++
		upstream = body
		upstreamMethod = r.Method
		upstreamTarget = r.URL.RequestURI()
		mu.Unlock()
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(responseFrame)
		w.Header().Set("Grpc-Status", "0")
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	f.Cleanup(server.Close)
	config := server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	config.NextProtos = []string{"h2"}
	conn, err := tls.Dial("tcp", server.Listener.Addr().String(), config)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = conn.Close() })
	client, err := h2conn.NewClientConn(conn, nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = client.Close() })

	f.Fuzz(func(t *testing.T, httpMethod, methodIdx, variant uint8, body []byte) {
		if len(body) > maxRelayFuzzBytes {
			t.Skip()
		}
		method := fuzzRelayMethods[int(methodIdx)%len(fuzzRelayMethods)]
		reqMethod := http.MethodPost
		if httpMethod%4 == 0 {
			reqMethod = http.MethodGet
		}
		target := "/" + gatewayService + "/" + method
		query := variant%4 == 2
		if query {
			target += "?x=1"
		}
		encoding := ""
		switch variant % 4 {
		case 1:
			encoding = "identity"
		case 3:
			encoding = "gzip"
		}

		req := httptest.NewRequest(reqMethod, "http://sockguard/", bytes.NewReader(body))
		req.URL.Path = "/" + gatewayService + "/" + method
		req.URL.RawQuery = ""
		if query {
			req.URL.RawQuery = "x=1"
		}
		if encoding != "" {
			req.Header.Set("Grpc-Encoding", encoding)
		}

		mu.Lock()
		before := reached
		mu.Unlock()

		relay := &gatewayRelay{client: client, build: "fuzz-build", report: newOperationReporter(nil)}
		rec := httptest.NewRecorder()
		relay.ServeHTTP(rec, req)

		mu.Lock()
		forwarded := reached - before
		sent, sentMethod, sentTarget := upstream, upstreamMethod, upstreamTarget
		mu.Unlock()
		if forwarded > 1 {
			t.Fatalf("one request reached the upstream %d times", forwarded)
		}

		result := rec.Result()
		defer result.Body.Close()
		status := result.Header.Get("Grpc-Status")
		if status == "" {
			status = result.Trailer.Get("Grpc-Status")
		}
		if status == "" {
			t.Fatalf("relay answered without a Grpc-Status (target=%q body=%q)", target, body)
		}

		var permitted bool
		switch method {
		case "Ping", "Solve", "ResolveImageConfig", "ResolveSourceMeta", "ReadFile", "ReadDir",
			"StatFile", "Evaluate", "Return", "Inputs", "Warn":
			permitted = true
		}
		validFrame := len(body) >= 5 && body[0] == 0 && binary.BigEndian.Uint32(body[1:5]) == uint32(len(body)-5)
		shouldForward := reqMethod == http.MethodPost && !query && permitted && encoding != "gzip" && validFrame
		if shouldForward && method == "Solve" {
			var solve gateway.SolveRequest
			shouldForward = proto.Unmarshal(body[5:], &solve) == nil
			if shouldForward {
				_, shouldForward = expectedFuzzOperations(solve.Definition.GetDef())
			}
		}
		if forwarded == 0 {
			if status == "0" {
				t.Fatalf("relay reported success without reaching the upstream (target=%q body=%q)", target, body)
			}
			if shouldForward {
				t.Fatalf("relay refused a valid %s request with status %s", method, status)
			}
			return
		}

		if !shouldForward {
			t.Fatalf("relay forwarded a request it must refuse: method=%s target=%q encoding=%q", reqMethod, target, encoding)
		}
		if sentMethod != http.MethodPost || sentTarget != target {
			t.Fatalf("relay forwarded %s %q, want POST %q", sentMethod, sentTarget, target)
		}
		if !bytes.Equal(sent, body) {
			t.Fatalf("relay rewrote the frontend frame: sent %q, upstream got %q", body, sent)
		}
		reply, err := io.ReadAll(result.Body)
		if err != nil || result.StatusCode != http.StatusOK || status != "0" || !bytes.Equal(reply, responseFrame) {
			t.Fatalf("relay returned HTTP %d, gRPC %q, frame %x, read error %v", result.StatusCode, status, reply, err)
		}
	})
}

// FuzzOperationReporter feeds arbitrary operation blobs (the frontend's
// Solve definition) to the operation reporter. The report is the audit trail
// of what a build asked for, so on every accepted definition each distinct
// blob appears exactly once with its own sha256 digest and original bytes, and
// the reporter's counters match what was written. A rejected blob stops the
// definition at that point, and retrying it fails the same way without
// duplicating anything already on the trail.
func FuzzOperationReporter(f *testing.F) {
	op := func(identifier string) []byte {
		raw, err := proto.Marshal(&pb.Op{Op: &pb.Op_Source{Source: &pb.SourceOp{Identifier: identifier}}})
		if err != nil {
			f.Fatal(err)
		}
		return raw
	}
	join := func(blobs ...[]byte) []byte {
		var out []byte
		for _, blob := range blobs {
			out = append(out, byte(len(blob)>>8), byte(len(blob)))
			out = append(out, blob...)
		}
		return out
	}
	f.Add(join(op("docker-image://alpine:3.20")))
	f.Add(join(op("a"), op("b"), op("a")))
	f.Add(join(nil))
	f.Add(join(nil, nil))
	f.Add(join([]byte{0xff}))
	f.Add(join(op("a"), []byte{0xff}, op("b")))
	f.Add(join(append(op("a"), 0xf8, 0x07, 0x01)))
	f.Add([]byte{0xff, 0xff, 0x01})
	f.Add([]byte(nil))

	f.Fuzz(func(t *testing.T, packed []byte) {
		if len(packed) > maxRelayFuzzBytes {
			t.Skip()
		}
		var blobs [][]byte
		for len(packed) >= 2 {
			size := int(packed[0])<<8 | int(packed[1])
			packed = packed[2:]
			if size > len(packed) {
				size = len(packed)
			}
			blobs = append(blobs, packed[:size])
			packed = packed[size:]
		}

		var out bytes.Buffer
		reporter := newOperationReporter(&out)
		err := reporter.write(&pb.Definition{Def: blobs})

		expected, accepted := expectedFuzzOperations(blobs)
		if accepted != (err == nil) {
			t.Fatalf("reporter accepted = %t, want %t (error: %v)", err == nil, accepted, err)
		}

		trail := out.String()
		decoder := json.NewDecoder(bytes.NewReader(out.Bytes()))
		total := 0
		for i, want := range expected {
			var record operationRecord
			if decodeErr := decoder.Decode(&record); decodeErr != nil {
				t.Fatalf("cannot read record %d of %d: %v", i+1, len(expected), decodeErr)
			}
			if !bytes.Equal(record.Encoded, want.raw) || record.Digest != fmt.Sprintf("sha256:%x", sha256.Sum256(want.raw)) {
				t.Fatalf("record %d has the wrong digest or raw operation", i+1)
			}
			var description pb.Op
			if err := protojson.Unmarshal(record.Operation, &description); err != nil {
				t.Fatalf("record %d has an invalid operation description: %v", i+1, err)
			}
			if !proto.Equal(&description, want.operation) {
				t.Fatalf("record %d description does not match its encoded operation", i+1)
			}
			total += len(want.raw)
		}
		if err := decoder.Decode(new(operationRecord)); !errors.Is(err, io.EOF) {
			t.Fatalf("report has data after its %d expected records: %v", len(expected), err)
		}
		if len(reporter.seen) != len(expected) || reporter.bytes != total {
			t.Fatalf("reporter counts (%d ops, %d bytes), want (%d ops, %d bytes)", len(reporter.seen), reporter.bytes, len(expected), total)
		}
		if accepted {
			return
		}
		if again := reporter.write(&pb.Definition{Def: blobs}); again == nil || again.Error() != err.Error() {
			t.Fatalf("retry of a refused definition: first %v, then %v", err, again)
		}
		if out.String() != trail {
			t.Fatal("retrying a refused definition changed the report")
		}
	})
}

type fuzzExpectedOperation struct {
	raw       []byte
	operation *pb.Op
}

func expectedFuzzOperations(blobs [][]byte) ([]fuzzExpectedOperation, bool) {
	var prefix []fuzzExpectedOperation
	seen := make(map[string]struct{})
	total := 0
	for _, raw := range blobs {
		key := string(raw)
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		if len(prefix) == 4096 || total+len(raw) > 32<<20 {
			return prefix, false
		}
		// The JSON description carries only fields known to the protobuf schema.
		op := new(pb.Op)
		if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(raw, op); err != nil {
			return prefix, false
		}
		description, err := protojson.Marshal(op)
		if err != nil {
			return prefix, false
		}
		line, err := json.Marshal(operationRecord{Encoded: raw, Operation: description})
		if err != nil || json.Unmarshal(line, new(operationRecord)) != nil {
			return prefix, false
		}
		prefix = append(prefix, fuzzExpectedOperation{raw: raw, operation: op})
		seen[key] = struct{}{}
		total += len(raw)
	}
	return prefix, true
}
