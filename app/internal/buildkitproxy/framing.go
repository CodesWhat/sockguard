// Package buildkitproxy — this file carries Phase 3 (issue #185)'s gRPC
// length-prefixed message framing helper: reading exactly one buffered
// message off a unary-request RPC's request stream, for the per-message
// decode bridge.go's forwardControlMediated performs before deciding
// whether to admit Control/Solve or Control/Status. See bridge.go's package
// doc for how this fits alongside Phase 2's byte-verbatim relay.
package buildkitproxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// grpcMessageHeaderLen is the 1-byte compression flag + 4-byte big-endian
// length prefix every gRPC length-prefixed message frame carries, per the
// gRPC-over-HTTP/2 wire format (https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md#length-prefixed-message-framing).
const grpcMessageHeaderLen = 5

// errUnaryFrameProtocolError is returned by readUnaryGRPCMessage for any
// framing violation that is NOT a size-cap trip: a nonzero/compressed flag,
// a truncated frame, or trailing bytes after the one message a unary RPC's
// request stream is allowed to carry. bridge.go's forwardControlMediated
// maps this to the buildkit_protocol_error audit reason and a per-stream
// gRPC status — never a whole-tunnel teardown, per the #185 Phase 3
// constraint that a single stream's decode failure stays stream-local.
var errUnaryFrameProtocolError = errors.New("buildkitproxy: malformed or multi-message gRPC unary request framing")

var errGRPCFrameRead = errors.New("buildkitproxy: gRPC frame read failed")

// Mark read failures without changing their messages.
type grpcFrameReadError struct{ error }

func (e grpcFrameReadError) Is(target error) bool { return target == errGRPCFrameRead }
func (e grpcFrameReadError) Unwrap() error        { return e.error }

func wrapGRPCFrameReadError(protocolErr error, operation string, err error) error {
	if !errors.Is(err, errMessageTooLarge) {
		err = grpcFrameReadError{err}
	}
	return fmt.Errorf("%w: %s: %w", protocolErr, operation, err)
}

// grpcFrameEagerAllocBytes is the largest declared payload whose frame buffer
// is allocated before the payload arrives. Past it the buffer grows with the
// bytes actually received.
const grpcFrameEagerAllocBytes = 64 << 10

// readGRPCFrameBody reads the length bytes of payload that follow header and
// returns the complete frame (header plus payload).
//
// The declared length has already passed the per-message cap, but the cap is
// large (64 MiB by default) and the length is the peer's claim, not data. A
// buffer sized from it would hold that much heap for as long as the peer
// chose to dribble the payload, once per concurrent stream. So a small frame
// is allocated exactly, and a larger one grows with what has arrived, which
// makes the memory a peer can pin proportional to the bytes it has actually
// sent. A short read returns io.ErrUnexpectedEOF.
func readGRPCFrameBody(r io.Reader, header [grpcMessageHeaderLen]byte, length int64) ([]byte, error) {
	if length <= grpcFrameEagerAllocBytes {
		frame := make([]byte, grpcMessageHeaderLen+length)
		copy(frame, header[:])
		if _, err := io.ReadFull(r, frame[grpcMessageHeaderLen:]); err != nil {
			return nil, err
		}
		return frame, nil
	}

	var buf bytes.Buffer
	buf.Grow(grpcMessageHeaderLen + grpcFrameEagerAllocBytes)
	buf.Write(header[:])
	n, err := io.Copy(&buf, io.LimitReader(r, length))
	if err != nil {
		return nil, err
	}
	if n < length {
		return nil, io.ErrUnexpectedEOF
	}
	return buf.Bytes(), nil
}

// readUnaryGRPCMessage reads exactly one gRPC length-prefixed message frame
// from r — the shape every unary-request RPC this package mediates
// (Control/Solve, Control/Status) presents on its request stream — and
// confirms no further bytes follow. It returns the COMPLETE original frame
// (5-byte header + payload, byte-for-byte as read) for forwarding to the
// daemon after policy checks, and the payload alone for proto.Unmarshal.
// Control mediation translates top-level Ref and Solve.Session; the
// remaining wire bytes, including LLB operations, stay original.
//
// A nonzero compression flag is rejected outright: sockguard's mediator
// never negotiates message-level gRPC compression, so a compressed frame is
// either a client sockguard's mediation was never designed against, or an
// attempt to hide message content from the very inspection this function
// exists to perform — either way, fail closed rather than decompress
// untrusted input.
//
// maxLen bounds the payload length the frame's own header declares — a
// frame declaring more than maxLen fails closed with errMessageTooLarge
// BEFORE any attempt to read that many bytes, so an attacker-controlled
// length prefix can never itself force a large allocation. maxLen <= 0
// disables the cap.
func readUnaryGRPCMessage(r io.Reader, maxLen int64) (frame, payload []byte, err error) {
	var header [grpcMessageHeaderLen]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, nil, wrapGRPCFrameReadError(errUnaryFrameProtocolError, "reading message header", err)
	}
	if header[0] != 0 {
		return nil, nil, fmt.Errorf("%w: compressed message flag set", errUnaryFrameProtocolError)
	}

	length := int64(binary.BigEndian.Uint32(header[1:5]))
	if maxLen > 0 && length > maxLen {
		return nil, nil, errMessageTooLarge
	}

	frame, err = readGRPCFrameBody(r, header, length)
	if err != nil {
		return nil, nil, wrapGRPCFrameReadError(errUnaryFrameProtocolError, "reading message payload", err)
	}
	payload = frame[grpcMessageHeaderLen:]

	// A unary RPC's request stream carries exactly one message; anything
	// beyond it (a second frame, or stray bytes) is a protocol violation to
	// fail closed on, not a valid continuation sockguard should keep reading.
	var extra [1]byte
	switch n, err := io.ReadFull(r, extra[:]); {
	case n > 0:
		return nil, nil, fmt.Errorf("%w: trailing bytes after the single expected message", errUnaryFrameProtocolError)
	case !errors.Is(err, io.EOF):
		return nil, nil, wrapGRPCFrameReadError(errUnaryFrameProtocolError, "confirming end of stream", err)
	}

	return frame, payload, nil
}

// relayGRPCFramesPerMessageCap copies a gRPC server-streaming response from
// src to dst one length-prefixed frame at a time, capping each frame's
// declared payload at maxLen independently instead of capping the cumulative
// bytes of the whole stream. A long-lived stream such as Control/Status
// carries an unbounded number of messages, each small, so a cumulative cap
// would end every long build once its log output crossed it.
//
// The header is read first and a frame declaring more than maxLen fails with
// errMessageTooLarge before a single byte of it is forwarded; a payload is
// then copied through in chunks, so memory stays bounded by the copy buffer
// rather than by the frame. Frames are relayed byte for byte, the
// compression flag included, because the daemon, not sockguard, authors a
// response. A clean end of stream at a frame boundary returns nil. A
// truncated header or payload fails with errStreamFrameProtocolError, and a
// write error to dst is returned as is. maxLen <= 0 disables the cap.
func relayGRPCFramesPerMessageCap(dst io.Writer, src io.Reader, maxLen int64) error {
	for {
		var header [grpcMessageHeaderLen]byte
		n, err := io.ReadFull(src, header[:])
		if err != nil {
			if n == 0 && errors.Is(err, io.EOF) {
				return nil
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return fmt.Errorf("%w: reading message header: %w", errStreamFrameProtocolError, err)
			}
			return err
		}
		length := int64(binary.BigEndian.Uint32(header[1:5]))
		if maxLen > 0 && length > maxLen {
			return errMessageTooLarge
		}
		if _, err := dst.Write(header[:]); err != nil {
			return err
		}
		if copied, err := io.CopyN(dst, src, length); err != nil {
			if (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) && copied < length {
				return fmt.Errorf("%w: reading message payload: %w", errStreamFrameProtocolError, io.ErrUnexpectedEOF)
			}
			return err
		}
	}
}
