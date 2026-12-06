package inbound

import "context"

// PeerCredentials is the kernel-reported identity of the process on the other
// end of a Unix socket connection: SO_PEERCRED on Linux, LOCAL_PEERCRED and
// LOCAL_PEERPID on macOS. It is read once from the accepted net.Conn (see
// clientacl.ConnContext) and threaded through the request context, so like
// Identity it can never be influenced by request content.
//
// The PID is the peer's PID when it connected, as seen from the proxy's PID
// namespace: the kernel reports 0 when the peer runs in a PID namespace the
// proxy can't see (e.g. another container). A PID can be reused once that
// process exits, so treat it as a correlation hint, not an identity.
type PeerCredentials struct {
	UID uint32
	GID uint32
	PID int32
}

type peerCredentialsContextKey struct{}

// WithPeerCredentials returns a copy of ctx carrying creds.
func WithPeerCredentials(ctx context.Context, creds PeerCredentials) context.Context {
	return context.WithValue(ctx, peerCredentialsContextKey{}, creds)
}

// PeerCredentialsFromContext extracts the credentials stamped by
// WithPeerCredentials. ok is false for connections that carry none: TCP
// connections, and Unix connections whose credentials could not be read.
func PeerCredentialsFromContext(ctx context.Context) (PeerCredentials, bool) {
	creds, ok := ctx.Value(peerCredentialsContextKey{}).(PeerCredentials)
	return creds, ok
}
