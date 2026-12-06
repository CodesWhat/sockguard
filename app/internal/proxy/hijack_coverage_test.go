package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/upstream"
)

type failingRequestDialer struct{ err error }

func (d failingRequestDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("unexpected DialContext call")
}

func (d failingRequestDialer) DialRequest(context.Context, *http.Request) (net.Conn, *http.Request, error) {
	return nil, nil, d.err
}

func TestUpgradeHijackConnectionDialerDialFailure(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantBody   string
	}{
		{"path escaping the upstream prefix is a client error", fmt.Errorf("dial: %w", upstream.ErrPathEscapesPrefix), http.StatusBadRequest, "request path is not valid for this upstream"},
		{"unreachable upstream is a bad gateway", errors.New("connection refused"), http.StatusBadGateway, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodPost, "http://client/v1.53/containers/abc/attach", nil)
			rec := httptest.NewRecorder()
			session, ok := upgradeHijackConnectionDialer(rec, req, failingRequestDialer{err: tt.err}, testLogger())
			if ok || session != nil {
				t.Fatalf("upgrade = (%v, %v), want failure", session, ok)
			}
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if !strings.Contains(rec.Body.String(), tt.wantBody) {
				t.Fatalf("body = %q, want it to contain %q", rec.Body.String(), tt.wantBody)
			}
		})
	}
}
