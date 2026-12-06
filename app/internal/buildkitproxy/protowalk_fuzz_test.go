package buildkitproxy

import (
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/control"
	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/pb"
)

// FuzzHasUnknownFields decodes arbitrary bytes as the control messages the
// bridge mediates and checks the unknown-field walk against an independent
// measure. Dropping unknown fields on decode shrinks a message exactly when it
// held some anywhere in its tree, so the walk has to agree with that size
// difference, and a message that was cleaned must read as clean.
//
// Run with:
//
//	go test -run='^$' -fuzz='^FuzzHasUnknownFields$' -fuzztime=20s ./internal/buildkitproxy/
func FuzzHasUnknownFields(f *testing.F) {
	solve := &control.SolveRequest{
		Ref:           "ref",
		Frontend:      "dockerfile.v0",
		FrontendAttrs: map[string]string{"filename": "Dockerfile"},
		Entitlements:  []string{"network.host"},
		Cache: &control.CacheOptions{
			Exports: []*control.CacheOptionsEntry{{Type: "registry", Attrs: map[string]string{"ref": "example.com/foo"}}},
		},
		Exporters:      []*control.Exporter{{Type: "image", Attrs: map[string]string{"name": "example.com/img"}}},
		FrontendInputs: map[string]*pb.Definition{"context": {Def: [][]byte{{0x01}}}},
	}
	clean := mustMarshalFuzz(solve)
	f.Add(clean, uint8(0))
	f.Add(mustMarshalFuzz(&control.StatusRequest{Ref: "ref"}), uint8(1))
	f.Add([]byte{}, uint8(0))

	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 9999, protowire.VarintType), 1)
	f.Add(append(append([]byte(nil), clean...), unknown...), uint8(0))
	nested := mustMarshalFuzz(&control.SolveRequest{Cache: &control.CacheOptions{}})
	f.Add(append(nested, protowire.AppendBytes(protowire.AppendTag(nil, 3, protowire.BytesType), unknown)...), uint8(0))
	f.Add(append(mustMarshalFuzz(&control.StatusRequest{Ref: "ref"}), unknown...), uint8(1))

	newMessage := func(kind uint8) proto.Message {
		if kind%2 == 1 {
			return &control.StatusRequest{}
		}
		return &control.SolveRequest{}
	}

	f.Fuzz(func(t *testing.T, payload []byte, kind uint8) {
		if len(payload) > 1<<16 {
			t.Skip()
		}
		kept := newMessage(kind)
		if err := proto.Unmarshal(payload, kept); err != nil {
			return
		}
		stripped := newMessage(kind)
		if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(payload, stripped); err != nil {
			t.Fatalf("decode failed only when discarding unknown fields: %v", err)
		}

		got := hasUnknownFields(kept)
		if got != hasUnknownFields(kept) {
			t.Fatal("not deterministic")
		}
		if hasUnknownFields(stripped) {
			t.Fatal("message reports unknown fields after they were discarded")
		}
		if want := proto.Size(kept) != proto.Size(stripped); got != want {
			t.Fatalf("hasUnknownFields = %v, size says %v (kept %d bytes, stripped %d)", got, want, proto.Size(kept), proto.Size(stripped))
		}

		// A clean message cannot be made to look unclean by re-encoding it, and
		// an unclean one cannot be made clean by it.
		again := newMessage(kind)
		reencoded, err := proto.Marshal(kept)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if err := proto.Unmarshal(reencoded, again); err != nil {
			t.Fatalf("re-decode: %v", err)
		}
		if hasUnknownFields(again) != got {
			t.Fatalf("re-encoding changed the verdict from %v", got)
		}

		// Appending an unknown field to any decodable message flips it to denied.
		extended := newMessage(kind)
		if err := proto.Unmarshal(append(append([]byte(nil), payload...), unknown...), extended); err == nil && !hasUnknownFields(extended) {
			t.Fatal("an appended unknown field went undetected")
		}
	})
}
