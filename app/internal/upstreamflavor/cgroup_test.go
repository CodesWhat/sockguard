package upstreamflavor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProbeCgroup(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		status  int
		body    string
		want    string
		private bool
		wantErr string
	}{
		{name: "v1", status: http.StatusOK, body: `{"CgroupVersion":"1","CgroupDriver":"cgroupfs"}`, want: "1"},
		{name: "v2", status: http.StatusOK, body: `{"CgroupVersion":"2"}`, want: "2"},
		{name: "absent", status: http.StatusOK, body: `{"ID":"x"}`, wantErr: "no string CgroupVersion"},
		{name: "numeric", status: http.StatusOK, body: `{"CgroupVersion":1}`, wantErr: "no string CgroupVersion"},
		{name: "unrecognized", status: http.StatusOK, body: `{"CgroupVersion":"3"}`, wantErr: "unrecognized"},
		{name: "empty", status: http.StatusOK, body: `{"CgroupVersion":""}`, wantErr: "unrecognized"},
		{name: "v1 with cgroupns", status: http.StatusOK, body: `{"CgroupVersion":"1","SecurityOptions":["name=seccomp,profile=default","name=cgroupns"]}`, want: "1", private: true},
		{name: "v1 with cgroupns among fields", status: http.StatusOK, body: `{"CgroupVersion":"1","SecurityOptions":["name=cgroupns,x=y"]}`, want: "1", private: true},
		{name: "v1 other options", status: http.StatusOK, body: `{"CgroupVersion":"1","SecurityOptions":["name=seccomp,profile=default","name=cgroupnsx"]}`, want: "1"},
		{name: "v1 null options", status: http.StatusOK, body: `{"CgroupVersion":"1","SecurityOptions":null}`, want: "1"},
		{name: "v1 string options", status: http.StatusOK, body: `{"CgroupVersion":"1","SecurityOptions":"name=cgroupns"}`, wantErr: "SecurityOptions"},
		{name: "v1 non-string option", status: http.StatusOK, body: `{"CgroupVersion":"1","SecurityOptions":[1]}`, wantErr: "SecurityOptions"},
		{name: "v2 with cgroupns", status: http.StatusOK, body: `{"CgroupVersion":"2","SecurityOptions":["name=cgroupns"]}`, want: "2", private: true},
		{name: "bad json", status: http.StatusOK, body: `{`, wantErr: "decode"},
		{name: "http error", status: http.StatusInternalServerError, body: `{"CgroupVersion":"1"}`, wantErr: "HTTP 500"},
		{name: "oversized", status: http.StatusOK, body: `{"x":"` + strings.Repeat("a", maxInfoBodyBytes) + `"}`, wantErr: "exceeds"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/info" {
					t.Errorf("path = %q, want /info", r.URL.Path)
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()
			got, err := ProbeCgroup(context.Background(), rewriteClient(srv))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want containing %q", err, tt.wantErr)
				}
				if got != (CgroupInfo{}) {
					t.Fatalf("info = %+v on error, want zero", got)
				}
				return
			}
			if want := (CgroupInfo{Version: tt.want, PrivateDefault: tt.private}); err != nil || got != want {
				t.Fatalf("ProbeCgroup() = %+v, %v, want %+v", got, err, want)
			}
		})
	}
}

func TestProbeCgroupNilClient(t *testing.T) {
	t.Parallel()
	if _, err := ProbeCgroup(context.Background(), nil); err == nil {
		t.Fatal("error = nil, want one for a nil client")
	}
}

// rewriteClient sends the fixed http://docker/... probe URL to srv.
func rewriteClient(srv *httptest.Server) *http.Client {
	return &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.URL.Scheme = "http"
		r.URL.Host = srv.Listener.Addr().String()
		return http.DefaultTransport.RoundTrip(r)
	})}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestProbeCgroupAtResponseLimit(t *testing.T) {
	t.Parallel()
	const document = `{"CgroupVersion":"1"}`
	for _, tt := range []struct {
		name    string
		size    int
		wantErr bool
	}{
		{name: "below limit", size: maxInfoBodyBytes - 1},
		{name: "exact limit", size: maxInfoBodyBytes},
		{name: "over limit", size: maxInfoBodyBytes + 1, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body := document + strings.Repeat(" ", tt.size-len(document))
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }))
			defer srv.Close()
			info, err := ProbeCgroup(t.Context(), rewriteClient(srv))
			if tt.wantErr {
				if err == nil || info.Version != "" || !strings.Contains(err.Error(), "exceeds") {
					t.Fatalf("probe=(%+v,%v), want size refusal", info, err)
				}
				return
			}
			if err != nil || info.Version != "1" {
				t.Fatalf("probe=(%+v,%v), want cgroup v1", info, err)
			}
		})
	}
}
