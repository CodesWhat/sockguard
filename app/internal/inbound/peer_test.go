package inbound

import (
	"context"
	"testing"
)

func TestPeerCredentialsRoundTrip(t *testing.T) {
	tests := []struct {
		name  string
		creds PeerCredentials
	}{
		{name: "unprivileged caller", creds: PeerCredentials{UID: 2001, GID: 3000, PID: 4242}},
		{name: "root caller keeps zero values", creds: PeerCredentials{UID: 0, GID: 0, PID: 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := PeerCredentialsFromContext(WithPeerCredentials(context.Background(), tt.creds))
			if !ok {
				t.Fatal("PeerCredentialsFromContext() ok = false, want true")
			}
			if got != tt.creds {
				t.Fatalf("PeerCredentialsFromContext() = %+v, want %+v", got, tt.creds)
			}
		})
	}
}

func TestPeerCredentialsFromContextAbsent(t *testing.T) {
	ctx := WithIdentity(context.Background(), Identity{Name: "default", Role: RoleMain, Network: NetworkTCP})
	if got, ok := PeerCredentialsFromContext(ctx); ok {
		t.Fatalf("PeerCredentialsFromContext() = %+v, true; want none on a context without credentials", got)
	}
}
