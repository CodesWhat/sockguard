package filter

import (
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSubmittedWorkloadLabels(t *testing.T) {
	tests := []struct {
		name        string
		method      string
		path        string
		body        string
		wantApplies bool
		wantSets    []map[string]string
		wantErr     bool
	}{
		{"docker create", http.MethodPost, "/v1.45/containers/create", `{"Labels":{"a":"b"}}`, true, []map[string]string{{"a": "b"}}, false},
		{"docker create case-insensitive key", http.MethodPost, "/containers/create", `{"LABELS":{"a":"b"}}`, true, []map[string]string{{"a": "b"}}, false},
		{"libpod create", http.MethodPost, "/libpod/containers/create", `{"labels":{"a":"b"}}`, true, []map[string]string{{"a": "b"}}, false},
		{"service create", http.MethodPost, "/services/create", `{"Labels":{"s":"1"},"TaskTemplate":{"ContainerSpec":{"Labels":{"t":"2"}}}}`, true, []map[string]string{{"t": "2"}, {"s": "1"}}, false},
		{"service update", http.MethodPost, "/services/web/update", `{"TaskTemplate":{"ContainerSpec":{"Labels":{"t":"2"}}}}`, true, []map[string]string{{"t": "2"}, nil}, false},
		{"empty body", http.MethodPost, "/containers/create", ``, true, nil, false},
		{"malformed body", http.MethodPost, "/containers/create", `{`, true, nil, true},
		{"ambiguous keys", http.MethodPost, "/containers/create", `{"Labels":{},"labels":{}}`, true, nil, true},
		{"get is ignored", http.MethodGet, "/containers/create", `{"Labels":{"a":"b"}}`, false, nil, false},
		{"other post is ignored", http.MethodPost, "/containers/abc/start", `{"Labels":{"a":"b"}}`, false, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var rdr io.Reader
			if tt.body != "" {
				rdr = strings.NewReader(tt.body)
			}
			req := httptest.NewRequest(tt.method, tt.path, rdr)
			sets, applies, err := SubmittedWorkloadLabels(httptest.NewRecorder(), req)
			if applies != tt.wantApplies {
				t.Fatalf("applies = %v, want %v", applies, tt.wantApplies)
			}
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && !reflect.DeepEqual(sets, tt.wantSets) {
				t.Fatalf("sets = %#v, want %#v", sets, tt.wantSets)
			}
			if tt.wantApplies && !tt.wantErr && tt.body != "" {
				restored, _ := io.ReadAll(req.Body)
				if string(restored) != tt.body {
					t.Fatalf("restored body = %q, want %q", restored, tt.body)
				}
			}
		})
	}
}

func TestSubmittedWorkloadLabelsEdges(t *testing.T) {
	if _, applies, err := SubmittedWorkloadLabels(nil, nil); applies || err != nil {
		t.Fatalf("nil request: applies=%v err=%v", applies, err)
	}

	noURL := &http.Request{Method: http.MethodPost}
	if _, applies, err := SubmittedWorkloadLabels(nil, noURL); applies || err != nil {
		t.Fatalf("nil URL: applies=%v err=%v", applies, err)
	}

	// No body at all, and no response writer to set a deadline on.
	req := httptest.NewRequest(http.MethodPost, "/containers/create", nil)
	req.Body = nil
	sets, applies, err := SubmittedWorkloadLabels(nil, req)
	if !applies || err != nil || sets != nil {
		t.Fatalf("nil body: sets=%v applies=%v err=%v", sets, applies, err)
	}

	// A body over the cap is an error, and what was read is still forwarded.
	big := `{"Image":"` + strings.Repeat("a", maxContainerCreateBodyBytes) + `"}`
	req = httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(big))
	if _, applies, err := SubmittedWorkloadLabels(nil, req); !applies || err == nil {
		t.Fatalf("oversized: applies=%v err=%v", applies, err)
	}
	if rest, _ := io.ReadAll(req.Body); string(rest) != big {
		t.Fatalf("oversized body was not fully restored (%d of %d bytes)", len(rest), len(big))
	}
}

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (d *deadlineRecorder) SetReadDeadline(t time.Time) error {
	d.deadlines = append(d.deadlines, t)
	return nil
}

func TestSubmittedWorkloadLabelsAppliesAndClearsReadDeadline(t *testing.T) {
	w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	req := httptest.NewRequest(http.MethodPost, "/libpod/containers/create", strings.NewReader(`{"labels":{"a":"b"}}`))
	if _, applies, err := SubmittedWorkloadLabels(w, req); !applies || err != nil {
		t.Fatalf("applies=%v err=%v", applies, err)
	}
	if len(w.deadlines) != 2 || w.deadlines[0].IsZero() || !w.deadlines[1].IsZero() {
		t.Fatalf("deadlines = %v, want one set then one clear", w.deadlines)
	}
}

func TestSubmittedWorkloadLabelsRejectsMalformedBodies(t *testing.T) {
	for _, path := range []string{"/containers/create", "/libpod/containers/create", "/services/create", "/services/web/update"} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"Labels":[1]}`))
			if _, applies, err := SubmittedWorkloadLabels(nil, req); !applies || err == nil {
				t.Fatalf("applies=%v err=%v, want an error", applies, err)
			}
		})
	}
}

func TestSubmittedWorkloadSpec(t *testing.T) {
	tests := []struct {
		name        string
		method      string
		path        string
		body        string
		wantApplies bool
		want        SubmittedWorkload
		wantErr     bool
	}{
		{"docker create image", http.MethodPost, "/containers/create", `{"Image":"app:1","Labels":{"a":"b"}}`, true, SubmittedWorkload{Image: "app:1", Labels: []map[string]string{{"a": "b"}}}, false},
		{"libpod create image", http.MethodPost, "/v5.0.0/libpod/containers/create", `{"image":"app:2","labels":{"a":"b"}}`, true, SubmittedWorkload{Image: "app:2", Labels: []map[string]string{{"a": "b"}}}, false},
		{"libpod pod create infra image", http.MethodPost, "/libpod/pods/create", `{"infra_image":"pause:1","labels":{"a":"b"}}`, true, SubmittedWorkload{Image: "pause:1", Labels: []map[string]string{{"a": "b"}}}, false},
		{"libpod pod create without infra image", http.MethodPost, "/libpod/pods/create", `{"labels":{"a":"b"}}`, true, SubmittedWorkload{Labels: []map[string]string{{"a": "b"}}}, false},
		{"service has no image", http.MethodPost, "/services/create", `{"TaskTemplate":{"ContainerSpec":{"Image":"x","Labels":{"t":"2"}}}}`, true, SubmittedWorkload{Labels: []map[string]string{{"t": "2"}, nil}, Service: true}, false},
		{"play kube is opaque", http.MethodPost, "/libpod/play/kube", "apiVersion: v1\nkind: Pod\n", true, SubmittedWorkload{Opaque: KubeWorkload}, false},
		{"kube play alias is opaque", http.MethodPost, "/v5.0.0/libpod/kube/play", "apiVersion: v1\n", true, SubmittedWorkload{Opaque: KubeWorkload}, false},
		{"play kube get is ignored", http.MethodGet, "/libpod/play/kube", "", false, SubmittedWorkload{}, false},
		{"malformed pod create", http.MethodPost, "/libpod/pods/create", `{`, true, SubmittedWorkload{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var rdr io.Reader
			if tt.body != "" {
				rdr = strings.NewReader(tt.body)
			}
			req := httptest.NewRequest(tt.method, tt.path, rdr)
			got, applies, err := SubmittedWorkloadSpec(httptest.NewRecorder(), req)
			if applies != tt.wantApplies {
				t.Fatalf("applies = %v, want %v", applies, tt.wantApplies)
			}
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("spec = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestSubmittedWorkloadLabelsIgnoresPlayKube(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/libpod/play/kube", strings.NewReader("kind: Pod"))
	sets, applies, err := SubmittedWorkloadLabels(httptest.NewRecorder(), req)
	if applies || err != nil || sets != nil {
		t.Fatalf("got sets=%v applies=%v err=%v, want not applicable", sets, applies, err)
	}
}
