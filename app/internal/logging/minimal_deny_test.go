package logging

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMinimalDenyBodiesMiddleware(t *testing.T) {
	tests := []struct {
		name        string
		minimal     bool
		wantMinimal bool
	}{
		{"minimal stamps the request", true, true},
		{"verbose leaves the request untouched", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotMinimal bool
			var gotBody, gotCode string
			h := MinimalDenyBodiesMiddleware(tt.minimal)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				SetDeniedWithCode(w, r, "rule_deny", "denied", nil)
				gotMinimal = MinimalDenyBody(r)
				gotBody = BodyReasonCode(r, "rule_deny")
				gotCode = ReasonCodeForRequest(w, r)
			}))
			req := httptest.NewRequest(http.MethodGet, "/x", nil)
			req = req.WithContext(WithMeta(req.Context(), &RequestMeta{}))
			h.ServeHTTP(httptest.NewRecorder(), req)

			if gotMinimal != tt.wantMinimal {
				t.Errorf("MinimalDenyBody = %v, want %v", gotMinimal, tt.wantMinimal)
			}
			want := "rule_deny"
			if tt.minimal {
				want = ""
			}
			if gotBody != want || gotCode != want {
				t.Errorf("BodyReasonCode = %q, ReasonCodeForRequest = %q, want %q", gotBody, gotCode, want)
			}
		})
	}
}

func TestMinimalDenyBodyNilRequest(t *testing.T) {
	if MinimalDenyBody(nil) {
		t.Error("MinimalDenyBody(nil) = true, want false")
	}
	if got := BodyReasonCode(nil, "code"); got != "code" {
		t.Errorf("BodyReasonCode(nil) = %q, want code", got)
	}
}

func TestMinimalDenyKeepsReasonCodeInRequestMeta(t *testing.T) {
	rec := httptest.NewRecorder()
	var meta *RequestMeta
	h := MinimalDenyBodiesMiddleware(true)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		meta = MetaForRequest(w, r)
		SetDeniedWithCode(w, r, "rule_deny", "denied", nil)
	}))
	// Without the access-log wrapper the meta comes from the request context.
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req = req.WithContext(WithMeta(req.Context(), &RequestMeta{}))
	h.ServeHTTP(rec, req)
	if meta == nil || meta.ReasonCode != "rule_deny" {
		t.Errorf("meta = %+v, want ReasonCode preserved for access and audit logs", meta)
	}
}

func TestReasonCodeForRequestWithoutMeta(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	if got := ReasonCodeForRequest(w, r); got != "" {
		t.Errorf("ReasonCodeForRequest with no meta = %q, want empty", got)
	}
}
