package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
)

var peerCredentialKeys = map[string][]string{
	"access": {"peer_uid", "peer_gid", "peer_pid"},
	"audit":  {"actor_peer_uid", "actor_peer_gid", "actor_peer_pid"},
}

func TestLogsCarryUnixPeerCredentials(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		creds inbound.PeerCredentials
	}{
		{name: "unprivileged caller", creds: inbound.PeerCredentials{UID: 2001, GID: 3000, PID: 4242}},
		{name: "root caller renders zero, not absent", creds: inbound.PeerCredentials{UID: 0, GID: 0, PID: 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			want := []float64{float64(tt.creds.UID), float64(tt.creds.GID), float64(tt.creds.PID)}
			ctx := inbound.WithPeerCredentials(context.Background(), tt.creds)

			for kind, event := range map[string]map[string]any{
				"access": accessLogEventFor(t, ctx, nil),
				"audit":  auditEventFor(t, ctx, nil),
			} {
				for i, key := range peerCredentialKeys[kind] {
					if got := event[key]; got != want[i] {
						t.Fatalf("%s log %s = %#v, want %v", kind, key, got, want[i])
					}
				}
			}
		})
	}
}

func TestLogsOmitPeerPIDOutsidePIDNamespace(t *testing.T) {
	t.Parallel()

	// SO_PEERCRED reports PID 0 when the peer runs in a PID namespace the
	// proxy can't see, e.g. a client in another container.
	ctx := inbound.WithPeerCredentials(context.Background(), inbound.PeerCredentials{UID: 2001, GID: 3000, PID: 0})
	for kind, event := range map[string]map[string]any{
		"access": accessLogEventFor(t, ctx, nil),
		"audit":  auditEventFor(t, ctx, nil),
	} {
		keys := peerCredentialKeys[kind]
		if got := event[keys[0]]; got != float64(2001) {
			t.Fatalf("%s log %s = %#v, want 2001", kind, keys[0], got)
		}
		if got := event[keys[1]]; got != float64(3000) {
			t.Fatalf("%s log %s = %#v, want 3000", kind, keys[1], got)
		}
		if got, ok := event[keys[2]]; ok {
			t.Fatalf("%s log %s = %#v, want the key omitted for PID 0", kind, keys[2], got)
		}
	}
}

func TestLogsOmitPeerCredentialsWithoutUnixPeer(t *testing.T) {
	t.Parallel()

	// A TCP caller has no peer credentials. Headers must not be able to
	// supply them either.
	spoof := func(r *http.Request) {
		r.RemoteAddr = "203.0.113.10:4444"
		r.Header.Set("X-Peer-Uid", "0")
		r.Header.Set("X-Actor-Peer-Uid", "0")
	}
	for kind, event := range map[string]map[string]any{
		"access": accessLogEventFor(t, context.Background(), spoof),
		"audit":  auditEventFor(t, context.Background(), spoof),
	} {
		for _, key := range peerCredentialKeys[kind] {
			if got, ok := event[key]; ok {
				t.Fatalf("%s log %s = %#v, want the key omitted", kind, key, got)
			}
		}
	}
}

func TestAuditPeerCredentialsNilRequest(t *testing.T) {
	t.Parallel()

	if uid, gid, pid := auditPeerCredentials(nil); uid != nil || gid != nil || pid != nil {
		t.Fatalf("auditPeerCredentials(nil) = %v, %v, %v; want nil, nil, nil", uid, gid, pid)
	}
}

func accessLogEventFor(t *testing.T, ctx context.Context, mutate func(*http.Request)) map[string]any {
	t.Helper()

	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	handler := AccessLogMiddleware(logger)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodGet, "/_ping", nil).WithContext(ctx)
	if mutate != nil {
		mutate(req)
	}
	handler.ServeHTTP(httptest.NewRecorder(), req)

	var event map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(output.Bytes()), &event); err != nil {
		t.Fatalf("json.Unmarshal(access log): %v\n%s", err, output.String())
	}
	return event
}

func auditEventFor(t *testing.T, ctx context.Context, mutate func(*http.Request)) map[string]any {
	t.Helper()

	var output bytes.Buffer
	auditLogger := NewAuditLogger(&output)
	handler := AuditLogMiddleware(auditLogger, AuditOptions{Listener: "unix"})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodGet, "/_ping", nil).WithContext(ctx)
	if mutate != nil {
		mutate(req)
	}
	handler.ServeHTTP(httptest.NewRecorder(), req)
	closeAuditLogger(t, auditLogger)

	var event map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(output.Bytes()), &event); err != nil {
		t.Fatalf("json.Unmarshal(audit log): %v\n%s", err, output.String())
	}
	return event
}
