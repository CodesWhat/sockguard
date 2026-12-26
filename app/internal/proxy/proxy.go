package proxy

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"sync"
	"syscall"

	"github.com/codeswhat/sockguard/v3/app/internal/bodycodec"
	"github.com/codeswhat/sockguard/v3/app/internal/credentialexpiry"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
	"github.com/codeswhat/sockguard/v3/app/internal/httpjson"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/responsefilter"
	"github.com/codeswhat/sockguard/v3/app/internal/upstream"
)

const (
	reasonCodeUpstreamSocketUnreachable = "upstream_socket_unreachable"
	reasonCodeUpstreamResponseRejected  = "upstream_response_rejected_by_policy"
	reasonCodeUpstreamResponseTooLarge  = "upstream_response_too_large"
	reasonCodeUpstreamRequestTimeout    = "upstream_request_timeout"
	reasonCodeUpstreamPathRejected      = "upstream_path_rejected"
)

// copyBufferSize matches the 32KB buffer httputil.ReverseProxy allocates per
// response when it has no BufferPool.
const copyBufferSize = 32 << 10

// copyBuffers hands the reverse proxy's response copy loop a reusable buffer
// instead of a fresh 32KB allocation per proxied response. It pools pointers to
// fixed-size arrays so Put stores the original pointer and never builds a new
// slice header.
var copyBuffers = sync.Pool{New: func() any { return new([copyBufferSize]byte) }}

// copyBufferPool adapts copyBuffers to httputil.BufferPool.
type copyBufferPool struct{}

func (copyBufferPool) Get() []byte { return copyBuffers.Get().(*[copyBufferSize]byte)[:] }

func (copyBufferPool) Put(buf []byte) {
	if cap(buf) < copyBufferSize {
		return
	}
	copyBuffers.Put((*[copyBufferSize]byte)(buf[:copyBufferSize]))
}

// Options configures reverse-proxy behavior beyond the fixed upstream socket.
type Options struct {
	ModifyResponse func(*http.Response) error
}

// NewWithOptions creates a reverse proxy that forwards requests to the upstream
// Docker socket and optionally enforces response-side policy. It is the
// single-local-socket shorthand: callers with a plain socket path get a
// one-endpoint resolver. The multi-endpoint/remote path uses NewWithTransport.
func NewWithOptions(upstreamSocket string, logger *slog.Logger, opts Options) *httputil.ReverseProxy {
	return NewWithTransport(upstream.NewSingleSocket(upstreamSocket), logger, opts)
}

// NewWithTransport creates a reverse proxy that forwards requests through rt —
// typically an *upstream.Resolver, which owns endpoint selection, per-endpoint
// connection pooling (MaxIdleConns 100, IdleConnTimeout 90s, ResponseHeader
// timeout 30s, matching the historical single-socket transport), client TLS,
// and automatic failover. Streaming endpoints (logs follow, events, stats) send
// headers promptly and stream the body, so the header timeout does not cap
// long-lived responses; hijacked attach/exec-start connections bypass this
// pooled transport entirely.
func NewWithTransport(rt http.RoundTripper, logger *slog.Logger, opts Options) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = "docker"
			pr.Out.Host = pr.Out.URL.Host
			// Every request the read-side filters act on passes through here
			// exactly once, and this is the last point before the wire, so the
			// conditional headers are dropped once rather than at each of the
			// three layers that would otherwise have to agree on which paths
			// they cover. Dropping them unconditionally also keeps the
			// guarantee independent of which layers are configured: the
			// response filter has no request-side hook of its own, and its
			// path set is the dispatch table rather than a predicate a
			// middleware could consult without going stale.
			//
			// pr.Out is ReverseProxy's clone, so the client's own request and
			// the access/audit record of what it sent are untouched.
			responsefilter.StripConditionalRequestHeaders(pr.Out.Header)
			// Same hook, same reasoning, different header. A client that
			// asks for gzip and reaches a daemon through something that
			// honors it hands the read-side filters a compressed body they
			// cannot parse, and every filtered read becomes a 502 on the
			// gzip magic bytes. Pinning identity here means the upstream
			// does not compress at all rather than compressing bytes this
			// proxy would immediately decompress. The response side still
			// decodes gzip if an upstream ignores this.
			responsefilter.PinIdentityAcceptEncoding(pr.Out.Header)
			// The carrier layer strips the credential from the trailer map
			// when the request arrives, but net/http repopulates that map at
			// body EOF, which can come later (body matching reads the body to
			// the end before the proxy clones the request). Strip it again on
			// the last hop so a declared or late trailer never reaches the
			// daemon.
			headercredential.StripTrailer(pr.Out.Trailer)
		},
		Transport:      rt,
		BufferPool:     copyBufferPool{},
		ModifyResponse: opts.ModifyResponse,
		FlushInterval:  -1, // immediate flush for streaming endpoints
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// The expiry cancelled this request, so nothing failed upstream.
			// The writer answers with the credential rejection instead.
			if credentialexpiry.Ended(w) {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			message := "upstream Docker socket unreachable"
			reasonCode := reasonCodeUpstreamSocketUnreachable
			status := http.StatusBadGateway
			switch {
			case errors.Is(err, responsefilter.ErrResponseTooLarge), errors.Is(err, bodycodec.ErrTooLarge):
				// Name the setting to raise instead of the generic rejection
				// text, so the operator doesn't have to guess why a large host
				// 502s on a list.
				message = filter.ResponseTooLargeMessage()
				reasonCode = reasonCodeUpstreamResponseTooLarge
			case errors.Is(err, responsefilter.ErrResponseRejected):
				message = "upstream Docker response rejected by sockguard policy"
				reasonCode = reasonCodeUpstreamResponseRejected
			case errors.Is(err, upstream.ErrPathEscapesPrefix):
				message = "request path is not valid for this upstream"
				reasonCode = reasonCodeUpstreamPathRejected
				status = http.StatusBadRequest
			case errors.Is(err, context.DeadlineExceeded):
				// The per-request upstream deadline (WithRequestTimeout) fired:
				// the daemon accepted the request but did not finish it in time.
				// Surface it as a Gateway Timeout, distinct from an unreachable
				// socket, so callers and access logs can tell a hung daemon apart
				// from a dead one. Client-initiated cancellation surfaces as
				// context.Canceled and stays on the 502 path.
				message = "upstream request timed out"
				reasonCode = reasonCodeUpstreamRequestTimeout
				status = http.StatusGatewayTimeout
			}
			// Transport errors can quote raw request trailers. Log only the
			// classified reason and, when available, the operating system error.
			detail := message
			if errno, ok := errors.AsType[syscall.Errno](err); ok {
				detail = errno.Error()
			}
			attrs := logging.AppendCorrelationAttrsForResponseWriter(nil, r, w)
			attrs = append(attrs, slog.String("error", detail))
			logger.LogAttrs(r.Context(), slog.LevelError, "upstream request failed", attrs...)
			if meta := logging.MetaForRequest(w, r); meta != nil {
				meta.ReasonCode = reasonCode
				meta.Reason = message
			}

			if encErr := httpjson.Write(w, status, httpjson.ErrorResponse{Message: message, ReasonCode: logging.ReasonCodeForRequest(w, r)}); encErr != nil {
				attrs := logging.AppendCorrelationAttrsForResponseWriter(nil, r, w)
				attrs = append(attrs, slog.String("error", logging.SafeString(encErr.Error())))
				logger.LogAttrs(r.Context(), slog.LevelWarn, "failed to encode error response", attrs...)
			}
		},
	}
}
