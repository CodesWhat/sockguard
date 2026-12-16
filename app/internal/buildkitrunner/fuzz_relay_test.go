package buildkitrunner

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/gateway"
	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/pb"
	"github.com/codeswhat/sockguard/v3/app/internal/h2conn"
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
	f.Add(uint8(0), uint8(0), uint8(0), frameMessage(nil))
	f.Add(uint8(1), uint8(1), uint8(0), solve(op))
	f.Add(uint8(1), uint8(1), uint8(0), solve(op, op, []byte{0xff}))
	f.Add(uint8(1), uint8(1), uint8(0), solve())
	f.Add(uint8(1), uint8(1), uint8(0), frameMessage([]byte{0xff}))
	f.Add(uint8(1), uint8(2), uint8(0), frameMessage([]byte{0x0a, 0x00}))
	f.Add(uint8(1), uint8(0), uint8(1), frameMessage(nil))
	f.Add(uint8(1), uint8(0), uint8(2), frameMessage(nil))
	f.Add(uint8(0), uint8(11), uint8(0), frameMessage(nil))
	f.Add(uint8(0), uint8(12), uint8(0), frameMessage(nil))
	f.Add(uint8(0), uint8(0), uint8(3), frameMessage(nil))
	f.Add(uint8(0), uint8(0), uint8(0), []byte{0, 0, 0, 0})
	f.Add(uint8(0), uint8(0), uint8(0), append(frameMessage(nil), 0))
	f.Add(uint8(0), uint8(0), uint8(0), []byte{1, 0, 0, 0, 0})
	f.Add(uint8(0), uint8(0), uint8(0), []byte{0, 0xff, 0xff, 0xff, 0xff})
	f.Add(uint8(0), uint8(0), uint8(0), []byte(nil))

	var (
		mu       sync.Mutex
		upstream []byte
		reached  int
	)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		reached++
		upstream = body
		mu.Unlock()
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(frameMessage([]byte{0x0a, 0x00}))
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
		sent := bytes.Clone(upstream)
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

		allowed := reqMethod == http.MethodPost && !query && gatewayMethod(method) && (encoding == "" || encoding == "identity")
		if forwarded == 0 {
			if status == "0" {
				t.Fatalf("relay reported success without reaching the upstream (target=%q body=%q)", target, body)
			}
			if allowed && (len(body) >= 5 && body[0] == 0 && method != "Solve") {
				if payload, err := readMessage(bytes.NewReader(body)); err == nil {
					t.Fatalf("relay refused a well-framed %s request (payload %d bytes), status %s", method, len(payload), status)
				}
			}
			return
		}

		if !allowed {
			t.Fatalf("relay forwarded a request it must refuse: method=%s target=%q encoding=%q", reqMethod, target, encoding)
		}
		payload, err := readMessage(bytes.NewReader(body))
		if err != nil {
			t.Fatalf("relay forwarded a request whose framing is invalid: %v (body=%q)", err, body)
		}
		if !bytes.Equal(sent, body) {
			t.Fatalf("relay rewrote the frontend frame: sent %q, upstream got %q", body, sent)
		}
		if method == "Solve" {
			var solve gateway.SolveRequest
			if err := proto.Unmarshal(payload, &solve); err != nil {
				t.Fatalf("relay forwarded a Solve that does not parse: %v", err)
			}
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

		trail := out.String()
		decoder := json.NewDecoder(strings.NewReader(trail))
		written := make(map[string][]byte)
		var order []string
		total := 0
		for decoder.More() {
			var record operationRecord
			if decodeErr := decoder.Decode(&record); decodeErr != nil {
				t.Fatalf("report holds an undecodable record: %v", decodeErr)
			}
			if record.Digest != fmt.Sprintf("sha256:%x", sha256.Sum256(record.Encoded)) {
				t.Fatalf("record digest %q does not match its encoded bytes", record.Digest)
			}
			if !json.Valid(record.Operation) {
				t.Fatalf("record operation %q is not valid JSON", record.Operation)
			}
			if _, dup := written[record.Digest]; dup {
				t.Fatalf("operation %s reported twice", record.Digest)
			}
			written[record.Digest] = record.Encoded
			order = append(order, record.Digest)
			total += len(record.Encoded)
		}
		if len(reporter.seen) != len(written) || reporter.bytes != total {
			t.Fatalf("reporter counts (%d ops, %d bytes) disagree with the trail (%d ops, %d bytes)", len(reporter.seen), reporter.bytes, len(written), total)
		}

		// Records come out in the order the blobs went in, each blob once.
		next := 0
		for _, blob := range blobs {
			digest := fmt.Sprintf("sha256:%x", sha256.Sum256(blob))
			if next < len(order) && order[next] == digest {
				next++
			}
		}
		if err == nil {
			if next != len(order) || len(written) != distinctBlobs(blobs) {
				t.Fatalf("accepted definition reported %d of %d distinct operations", len(written), distinctBlobs(blobs))
			}
			for _, blob := range blobs {
				if got, ok := written[fmt.Sprintf("sha256:%x", sha256.Sum256(blob))]; !ok || !bytes.Equal(got, blob) {
					t.Fatalf("accepted definition lost operation %q", blob)
				}
			}
			return
		}

		// A refusal repeats on retry and the retry adds nothing: the blobs
		// that were accepted before the bad one are already on the trail.
		if again := reporter.write(&pb.Definition{Def: blobs}); again == nil || again.Error() != err.Error() {
			t.Fatalf("retry of a refused definition: first %v, then %v", err, again)
		}
		if out.String() != trail || strings.Count(trail, "\n") != len(order) {
			t.Fatalf("a refused definition changed the trail on retry: %q -> %q (order %d)", trail, out.String(), len(order))
		}
	})
}

func distinctBlobs(blobs [][]byte) int {
	seen := make(map[string]struct{}, len(blobs))
	for _, blob := range blobs {
		seen[string(blob)] = struct{}{}
	}
	return len(seen)
}
