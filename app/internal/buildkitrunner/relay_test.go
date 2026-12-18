package buildkitrunner

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/gateway"
	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/pb"
	"google.golang.org/protobuf/proto"
)

func TestOperationRecordJSONNesting(t *testing.T) {
	t.Parallel()
	const decoderNestingLimit = 10_000
	for _, tc := range []struct {
		name  string
		depth int
		valid bool
	}{
		{name: "record fits", depth: decoderNestingLimit - 1, valid: true},
		{name: "record wrapper exceeds limit", depth: decoderNestingLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record := operationRecord{
				Operation: json.RawMessage(strings.Repeat("[", tc.depth) + "0" + strings.Repeat("]", tc.depth)),
			}
			line, err := record.marshalLine()
			if !tc.valid {
				if err == nil || line != nil {
					t.Fatal("record exceeding decoder nesting limit was serialized")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got operationRecord
			if err := json.NewDecoder(bytes.NewReader(line)).Decode(&got); err != nil {
				t.Fatalf("serialized record does not decode: %v", err)
			}
		})
	}
}

func TestOperationReportPreservesOriginalBytes(t *testing.T) {
	op := &pb.Op{Op: &pb.Op_Exec{Exec: &pb.ExecOp{Meta: &pb.Meta{Args: []string{"/bin/sh", "-c", "echo reviewed"}}}}}
	raw, err := proto.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	// Unknown fields are included in the digest and report, even if the server will reject them.
	raw = append(raw, 0xf8, 0x07, 0x01)
	var output bytes.Buffer
	report := newOperationReporter(&output)
	def := &pb.Definition{Def: [][]byte{raw, raw}}
	if err := report.write(def); err != nil {
		t.Fatal(err)
	}
	var got operationRecord
	decoder := json.NewDecoder(&output)
	if err := decoder.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Digest != fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) || !bytes.Equal(got.Encoded, raw) {
		t.Fatal("report changed the operation identity")
	}
	if decoder.More() {
		t.Fatal("duplicate operation was reported twice")
	}
	if err := report.write(def); err != nil || output.Len() != 0 {
		t.Fatal("repeated solve duplicated operation records")
	}
}

func TestRelayRejectsNonGatewayBeforeUpstream(t *testing.T) {
	relay := &gatewayRelay{report: newOperationReporter(nil)}
	for _, path := range []string{"/moby.buildkit.v1.Control/Solve", "/" + gatewayService + "/ExecProcess", "/" + gatewayService + "/NewContainer", "/other/Ping"} {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(frameMessage(nil)))
		rec := httptest.NewRecorder()
		relay.ServeHTTP(rec, req)
		if rec.Header().Get("Grpc-Status") != "7" {
			t.Fatalf("non-gateway request accepted: %s", path)
		}
	}
}

func TestRelayRejectsMalformedSolveBeforeUpstream(t *testing.T) {
	relay := &gatewayRelay{report: newOperationReporter(nil)}
	payload, err := proto.Marshal(&gateway.SolveRequest{Definition: &pb.Definition{Def: [][]byte{{0xff}}}})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/"+gatewayService+"/Solve", bytes.NewReader(frameMessage(payload)))
	rec := httptest.NewRecorder()
	relay.ServeHTTP(rec, req)
	if rec.Header().Get("Grpc-Status") != "3" {
		t.Fatal("malformed graph reached upstream")
	}
}

func TestRPCErrorEscapesHeaderBoundaries(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ name, message, want string }{
		{name: "control before space", message: "\x1f", want: "%1F"},
		{name: "space", message: " ", want: " "},
		{name: "last printable", message: "~", want: "~"},
		{name: "DEL", message: "\x7f", want: "%7F"},
		{name: "high byte", message: "\x80", want: "%80"},
		{name: "UTF-8", message: "é", want: "%C3%A9"},
		{name: "percent", message: "%", want: "%25"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			rpcError(rec, "7", tt.message)
			if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/grpc" || rec.Header().Get("Grpc-Status") != "7" || rec.Header().Get("Grpc-Message") != tt.want {
				t.Fatalf("rpcError(%q) returned status=%d headers=%v, want message=%q", tt.message, rec.Code, rec.Header(), tt.want)
			}
		})
	}
}
