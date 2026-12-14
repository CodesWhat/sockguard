package filter

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

func TestMiddlewareDeniesPathsWithControlCharacters(t *testing.T) {
	var rules []*CompiledRule
	for i, r := range []Rule{
		{Methods: []string{"POST"}, Pattern: "/containers/**", Action: ActionAllow},
		{Methods: []string{"PUT"}, Pattern: "/containers/**", Action: ActionAllow},
		{Methods: []string{"GET"}, Pattern: "/containers/**", Action: ActionAllow},
	} {
		r.Index = i
		c, err := CompileRule(r)
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, c)
	}

	cases := []struct {
		name      string
		method    string
		target    string
		mode      string
		wantReach bool
	}{
		{name: "exec with line feed", method: "POST", target: "/containers/a%0Ab/exec"},
		{name: "start with line feed", method: "POST", target: "/containers/a%0Ab/start"},
		{name: "update with line feed", method: "POST", target: "/containers/a%0Ab/update"},
		{name: "archive with line feed", method: "PUT", target: "/containers/a%0Ab/archive"},
		{name: "carriage return", method: "POST", target: "/containers/a%0Db/exec"},
		{name: "nul", method: "POST", target: "/containers/a%00b/start"},
		{name: "delete character", method: "POST", target: "/containers/a%7Fb/start"},
		{name: "versioned", method: "POST", target: "/v1.45/containers/a%0Ab/exec"},
		{name: "warn rollout still denied", method: "POST", target: "/containers/a%0Ab/exec", mode: "warn"},
		{name: "audit rollout still denied", method: "POST", target: "/containers/a%0Ab/exec", mode: "audit"},
		{name: "normal start passes", method: "POST", target: "/containers/abc/start", wantReach: true},
		{name: "encoded slash passes", method: "GET", target: "/containers/a%2Fb/json", wantReach: true},
		{name: "printable name passes", method: "GET", target: "/containers/a-b_c.d/json", wantReach: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reached := false
			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached = true
				w.WriteHeader(http.StatusTeapot)
			})
			req := httptest.NewRequest(tc.method, tc.target, nil)
			meta := &logging.RequestMeta{RolloutMode: tc.mode}
			req = req.WithContext(logging.WithMeta(req.Context(), meta))
			rec := httptest.NewRecorder()
			verboseMiddleware(rules, testLogger())(inner).ServeHTTP(rec, req)

			if reached != tc.wantReach {
				t.Fatalf("inner reached=%v, want %v (status %d)", reached, tc.wantReach, rec.Code)
			}
			if tc.wantReach {
				return
			}
			if rec.Code != http.StatusForbidden {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
			}
			if meta.ReasonCode != reasonCodePathControlCharacter {
				t.Errorf("meta.ReasonCode = %q, want %q", meta.ReasonCode, reasonCodePathControlCharacter)
			}
		})
	}
}

func TestPathHasControlCharacter(t *testing.T) {
	for p, want := range map[string]bool{
		"":                      false,
		"/containers/json":      false,
		"/containers/a b/json":  false,
		"/containers/a\nb":      true,
		"/containers/a\rb":      true,
		"/containers/a\x00b":    true,
		"/containers/a\x1fb":    true,
		"/containers/a\x7fb":    true,
		"/containers/é/json":    false,
		"/containers/a\tb/json": true,
	} {
		if got := pathHasControlCharacter(p); got != want {
			t.Errorf("pathHasControlCharacter(%q) = %v, want %v", p, got, want)
		}
	}
}
