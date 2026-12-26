package credentialstream

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

var errStreamEnded = errors.New("credentialstream: the client credential is no longer good")

// pastDeadline is a connection deadline that has already passed.
var pastDeadline = time.Unix(1, 0)

// Guard is the ResponseWriter Serve hands to the handler whose stream it ends.
type Guard struct {
	http.ResponseWriter
	req     *http.Request
	stream  *Stream
	cancel  context.CancelFunc
	hasBody bool

	mu        sync.Mutex
	cause     Cause // why the stream was ended; empty while it wasn't
	committed bool  // the response head is out, or on its way
	rejected  bool  // the handler's response was replaced by the rejection
	hijacked  bool
	closers   []io.Closer
}

// Serve runs next and ends its stream when the credential expires or is removed:
//
//   - before the response head, the client gets the rejected-credential 401,
//     whatever the handler tried to answer;
//   - after it, the response is cut: an HTTP/1.1 connection is closed without
//     the last chunk and an HTTP/2 stream is reset;
//   - a hijacked connection is closed, along with everything passed to Track.
//
// The request context next sees is canceled when the stream is ended.
func (s *Stream) Serve(w http.ResponseWriter, r *http.Request, next func(http.ResponseWriter, *http.Request)) {
	if cause := s.Cause(); cause != "" {
		deny(w, r, cause)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	g := &Guard{
		ResponseWriter: w,
		req:            r,
		stream:         s,
		cancel:         cancel,
		hasBody:        r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0,
	}
	stop := s.Watch(g.end)
	defer func() {
		stop()
		cause := g.endedBy()
		p := recover()
		if cause == "" {
			if p != nil {
				panic(p)
			}
			return
		}
		switch {
		case g.rejected:
			// The reverse proxy aborts when it can't copy the body it was
			// refused. The rejection is complete, so let it be delivered.
			s.report(w, r, cause)
			if p != nil && p != http.ErrAbortHandler { //nolint:errorlint // net/http compares the sentinel itself
				panic(p)
			}
		case !g.committed && !g.hijacked && p == nil:
			deny(w, r, cause)
			s.report(w, r, cause)
		default:
			annotate(w, r, cause)
			s.report(w, r, cause)
			if p != nil {
				panic(p)
			}
			if !g.hijacked {
				// A normal return would finish the response cleanly.
				panic(http.ErrAbortHandler)
			}
		}
	}()
	next(g, r.WithContext(ctx))
}

// Track closes c when w's stream is ended, at once if it already has been. It
// does nothing when w is not a Guard.
func Track(w http.ResponseWriter, c io.Closer) {
	g, ok := w.(*Guard)
	if !ok {
		return
	}
	g.mu.Lock()
	ended := g.cause != ""
	if !ended {
		g.closers = append(g.closers, c)
	}
	g.mu.Unlock()
	if ended {
		_ = c.Close()
	}
}

// Ended reports whether w is a Guard whose stream has been ended.
func Ended(w http.ResponseWriter) bool {
	g, ok := w.(*Guard)
	return ok && g.endedBy() != ""
}

func (g *Guard) endedBy() Cause {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cause
}

// recheck ends the stream when the credential is already no longer good, so
// nothing starts a response in the time the watcher takes to wake.
func (g *Guard) recheck() {
	if cause := g.stream.Cause(); cause != "" {
		g.end(cause)
	}
}

func (g *Guard) end(cause Cause) {
	g.mu.Lock()
	if g.cause != "" {
		g.mu.Unlock()
		return
	}
	g.cause = cause
	committed, hijacked, closers := g.committed, g.hijacked, g.closers
	g.closers = nil
	g.mu.Unlock()

	g.cancel()
	if !hijacked {
		// Deadlines unblock a handler stuck on a client that has stopped
		// sending or reading. A writer that has none returns an error.
		controller := http.NewResponseController(g.ResponseWriter)
		if g.hasBody {
			_ = controller.SetReadDeadline(pastDeadline)
		}
		// Only once the head is out: before that the rejection still has to
		// be written. On HTTP/2 this resets the stream.
		if committed {
			_ = controller.SetWriteDeadline(pastDeadline)
		}
	}
	for _, c := range closers {
		_ = c.Close()
	}
}

// WriteHeader forwards the response head, or the rejection in its place once
// the stream has been ended.
func (g *Guard) WriteHeader(status int) {
	if status >= 100 && status < 200 && status != http.StatusSwitchingProtocols {
		g.ResponseWriter.WriteHeader(status)
		return
	}
	g.mu.Lock()
	committed := g.committed
	g.mu.Unlock()
	if !committed {
		g.recheck()
	}
	g.mu.Lock()
	if g.rejected {
		g.mu.Unlock()
		return
	}
	cause := g.cause
	reject := cause != "" && !g.committed
	g.rejected = reject
	g.committed = true
	g.mu.Unlock()
	if reject {
		clear(g.Header())
		deny(g.ResponseWriter, g.req, cause)
		return
	}
	g.ResponseWriter.WriteHeader(status)
}

func (g *Guard) Write(p []byte) (int, error) {
	g.commit()
	if g.rejected {
		return 0, errStreamEnded
	}
	return g.ResponseWriter.Write(p)
}

func (g *Guard) commit() {
	g.mu.Lock()
	committed := g.committed
	g.mu.Unlock()
	if !committed {
		g.WriteHeader(http.StatusOK)
	}
}

// FlushError sends buffered data, committing the response head first.
func (g *Guard) FlushError() error {
	g.commit()
	return http.NewResponseController(g.ResponseWriter).Flush()
}

// Flush implements http.Flusher.
func (g *Guard) Flush() {
	_ = g.FlushError()
}

// Hijack hands out the connection and tracks it. It fails once the stream has
// been ended, so no upgrade is written to the client.
func (g *Guard) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	g.recheck()
	if g.endedBy() != "" {
		return nil, nil, errStreamEnded
	}
	conn, buf, err := http.NewResponseController(g.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	g.mu.Lock()
	g.hijacked = true
	g.mu.Unlock()
	Track(g, conn)
	return conn, buf, nil
}

// Unwrap lets http.ResponseController reach the connection.
func (g *Guard) Unwrap() http.ResponseWriter { return g.ResponseWriter }

// RequestMeta keeps the request metadata reachable through the Guard.
func (g *Guard) RequestMeta() *logging.RequestMeta {
	return logging.MetaForRequest(g.ResponseWriter, g.req)
}
