package buildkitproxy

import (
	"errors"
	"io"
	"testing"
)

func TestReadGRPCFrameBodyLargeFrameReadFailure(t *testing.T) {
	t.Parallel()

	var header [grpcMessageHeaderLen]byte
	length := int64(grpcFrameEagerAllocBytes + 1024)
	boom := errors.New("read boom")

	tests := []struct {
		name string
		r    io.Reader
		want error
	}{
		{"non-EOF error mid payload surfaces", &errReaderAfterN{remaining: 100, err: boom}, boom},
		{"short payload is unexpected EOF", io.LimitReader(&errReaderAfterN{remaining: 1 << 30, err: io.EOF}, 100), io.ErrUnexpectedEOF},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			frame, err := readGRPCFrameBody(tt.r, header, length)
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if frame != nil {
				t.Fatalf("frame = %d bytes, want nil on failure", len(frame))
			}
		})
	}
}
