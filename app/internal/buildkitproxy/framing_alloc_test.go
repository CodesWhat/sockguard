package buildkitproxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"testing"
)

func grpcFrameHeader(length uint32) []byte {
	h := make([]byte, grpcMessageHeaderLen)
	binary.BigEndian.PutUint32(h[1:], length)
	return h
}

// A peer that declares a large frame and sends little of it must not make the
// proxy reserve the declared size.
func TestFrameReadersDoNotReserveDeclaredLengthBeforePayloadArrives(t *testing.T) {
	const (
		declared = 48 << 20
		sent     = 1 << 20
		budget   = 16 << 20
	)
	readers := []struct {
		name    string
		read    func(io.Reader, int64) ([]byte, []byte, error)
		wantErr error
	}{
		{"unary", readUnaryGRPCMessage, errUnaryFrameProtocolError},
		{"stream", readGRPCFrame, errStreamFrameProtocolError},
	}
	for _, rd := range readers {
		t.Run(rd.name, func(t *testing.T) {
			pr, pw := io.Pipe()
			type result struct {
				frame []byte
				err   error
			}
			done := make(chan result, 1)
			go func() {
				frame, _, err := rd.read(pr, 64<<20)
				done <- result{frame, err}
			}()

			var before runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)

			if _, err := pw.Write(grpcFrameHeader(declared)); err != nil {
				t.Fatal(err)
			}
			if _, err := pw.Write(make([]byte, sent)); err != nil {
				t.Fatal(err)
			}
			// Both writes returned, so the reader has consumed them and is
			// now blocked waiting for the rest of the frame.
			var after runtime.MemStats
			runtime.ReadMemStats(&after)
			if grown := after.TotalAlloc - before.TotalAlloc; grown > budget {
				t.Fatalf("reader allocated %d bytes while %d of %d declared payload bytes had arrived, want under %d",
					grown, sent, declared, budget)
			}

			_ = pw.Close()
			res := <-done
			if !errors.Is(res.err, rd.wantErr) || !errors.Is(res.err, io.ErrUnexpectedEOF) {
				t.Fatalf("err = %v, want a truncated-frame error wrapping %v and io.ErrUnexpectedEOF", res.err, rd.wantErr)
			}
		})
	}
}

func TestFrameReadersRoundTripAcrossTheEagerAllocationThreshold(t *testing.T) {
	for _, size := range []int{0, 1, grpcFrameEagerAllocBytes - 1, grpcFrameEagerAllocBytes, grpcFrameEagerAllocBytes + 1, 3*grpcFrameEagerAllocBytes + 7} {
		payload := bytes.Repeat([]byte{0xAB}, size)
		wire := append(grpcFrameHeader(uint32(size)), payload...)

		frame, got, err := readUnaryGRPCMessage(bytes.NewReader(wire), 64<<20)
		if err != nil || !bytes.Equal(frame, wire) || !bytes.Equal(got, payload) {
			t.Fatalf("unary size %d: frame ok=%v payload ok=%v err=%v", size, bytes.Equal(frame, wire), bytes.Equal(got, payload), err)
		}
		frame, got, err = readGRPCFrame(bytes.NewReader(wire), 64<<20)
		if err != nil || !bytes.Equal(frame, wire) || !bytes.Equal(got, payload) {
			t.Fatalf("stream size %d: frame ok=%v payload ok=%v err=%v", size, bytes.Equal(frame, wire), bytes.Equal(got, payload), err)
		}
	}
}
