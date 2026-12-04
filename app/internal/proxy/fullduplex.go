package proxy

import "net/http"

// WithFullDuplex lets the proxied handler keep reading the request body after
// it has started writing the response.
//
// net/http's HTTP/1 server is half-duplex by default: once the handler writes
// response headers, the server drains up to 256 KiB of the unread request body
// and closes the rest. ReverseProxy flushes the daemon's headers the moment
// they arrive (FlushInterval -1), so a daemon that answers while it is still
// reading the upload cuts the client's stream off mid-body. Docker Engine 29.5
// does exactly that for POST /build (moby/moby#52364): it writes progress while
// it is still reading the context, and a streamed build upload fails with
// "unexpected EOF".
//
// Apply this innermost, directly around the reverse proxy, so it runs only
// after every filter, inspector, ownership and rate-limit layer has admitted
// the request. The error is ignored on purpose: HTTP/2 connections are already
// full-duplex and report http.ErrNotSupported, and writers that do not
// unwrap to the connection (httptest recorders) report the same. In both cases
// there is nothing to enable.
func WithFullDuplex(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && r.Body != http.NoBody {
			_ = http.NewResponseController(w).EnableFullDuplex()
		}
		next.ServeHTTP(w, r)
	})
}
