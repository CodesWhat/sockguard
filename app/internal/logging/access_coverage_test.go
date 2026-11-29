package logging

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAccessLogWouldDenyLevelFollowsRolloutMode(t *testing.T) {
	tests := []struct {
		mode      string
		wantLevel string
	}{
		{"warn", "WARN"},
		{"audit", "INFO"},
	}
	for _, tt := range tests {
		t.Run(tt.mode, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				m := MetaFromResponseWriter(w)
				m.RolloutMode = tt.mode
				SetWouldDenyWithCode(w, r, "no_matching_allow_rule", "no rule matched", nil)
				w.WriteHeader(http.StatusOK)
			})
			AccessLogMiddleware(logger)(inner).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/containers/create", nil))

			var rec map[string]any
			if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
				t.Fatalf("log output is not one JSON record: %v\n%s", err, buf.String())
			}
			if rec["msg"] != "request_would_deny" || rec["level"] != tt.wantLevel {
				t.Fatalf("record = msg %v level %v, want request_would_deny at %s", rec["msg"], rec["level"], tt.wantLevel)
			}
			if rec["decision"] != DecisionWouldDeny || rec["rollout_mode"] != tt.mode {
				t.Fatalf("decision/rollout_mode = %v/%v, want %s/%s", rec["decision"], rec["rollout_mode"], DecisionWouldDeny, tt.mode)
			}
		})
	}
}
