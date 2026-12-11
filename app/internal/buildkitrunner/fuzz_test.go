package buildkitrunner

import (
	"bytes"
	"testing"
)

func FuzzReadMessage(f *testing.F) {
	frame := func(flag byte, size uint32, body string) []byte {
		out := []byte{flag, byte(size >> 24), byte(size >> 16), byte(size >> 8), byte(size)}
		return append(out, body...)
	}
	for _, seed := range [][]byte{
		nil,
		{0, 0, 0, 0},
		frame(0, 0, ""),
		frame(0, 3, "abc"),
		frame(0, 3, "ab"),
		frame(0, 3, "abcd"),
		frame(1, 3, "abc"),
		frame(0, maxMessageBytes-5, ""),
		frame(0, maxMessageBytes-4, ""),
		frame(0, 0xffffffff, "x"),
		frame(0, 1<<20, "short"),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		msg, err := readMessage(bytes.NewReader(data))
		if err != nil {
			if msg != nil {
				t.Fatalf("error with non-nil message")
			}
			return
		}
		if len(msg) > maxMessageBytes-5 {
			t.Fatalf("message of %d bytes exceeds cap", len(msg))
		}
		if len(data) != 5+len(msg) {
			t.Fatalf("accepted %d input bytes for a %d byte message", len(data), len(msg))
		}
	})
}
