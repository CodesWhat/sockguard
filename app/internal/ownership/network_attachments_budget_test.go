package ownership

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// Labels an earlier layer already left on the request are reused without a
// daemon lookup, so they do not spend the membership budget either.
func TestNetworkAttachmentsReusedRequestLabelsAreFree(t *testing.T) {
	t.Parallel()
	const members = 300
	fi := &recordingInspector{resources: map[string]map[string]inspectResult{
		string(dockerresource.KindNetwork): {"shared": ownerLabel("job-123")},
	}}
	meta := &logging.RequestMeta{}
	var entries []string
	for i := range members {
		id := fmt.Sprintf("c%d", i)
		meta.RecordInspectedLabels(string(dockerresource.KindContainer), id, map[string]string{"com.sockguard.owner": "job-123"}, true)
		entries = append(entries, fmt.Sprintf(`%q:{"Name":%q}`, id, id))
	}
	body := fmt.Sprintf(`{"Name":"shared","Containers":{%s}}`, strings.Join(entries, ","))

	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	handler := middlewareWithDeps(testLogger(), opts, reuseRequestInspect(fi.inspectResource), fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	req := httptest.NewRequest(http.MethodGet, "/networks/shared", nil)
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 for %d reused members; body %.200s", rec.Code, members, rec.Body.String())
	}
	for _, call := range fi.calls {
		if call.kind == dockerresource.KindContainer {
			t.Fatalf("container %q was inspected although its labels were already on the request", call.id)
		}
	}
}

// A member the owner layer inspects leaves its labels on the request for the
// visibility layer under the kind and key the response names it by, and a
// lookup that fails leaves nothing there to reuse.
func TestNetworkAttachmentsRecordMemberLabelsOnlyOnSuccess(t *testing.T) {
	t.Parallel()
	fi := &recordingInspector{resources: map[string]map[string]inspectResult{
		string(dockerresource.KindNetwork): {"shared": ownerLabel("job-123")},
		string(dockerresource.KindContainer): {
			"c-mine":  ownerLabel("job-123"),
			"c-other": ownerLabel("job-999"),
			"c-down":  {err: errors.New("daemon down")},
		},
		string(dockerresource.KindService): {"svc-mine": ownerLabel("job-123")},
	}}
	serve := func(body string) *logging.RequestMeta {
		meta := &logging.RequestMeta{}
		opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
		handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		}))
		req := httptest.NewRequest(http.MethodGet, "/networks/shared", nil)
		req = req.WithContext(logging.WithMeta(req.Context(), meta))
		handler.ServeHTTP(httptest.NewRecorder(), req)
		return meta
	}

	meta := serve(`{"Name":"shared","Containers":{"c-mine":{},"c-other":{},"c-gone":{}},"Services":{"svc-mine":{}}}`)
	for _, want := range []struct {
		kind  dockerresource.Kind
		id    string
		found bool
	}{
		{dockerresource.KindContainer, "c-mine", true},
		{dockerresource.KindContainer, "c-other", true},
		{dockerresource.KindContainer, "c-gone", false},
		{dockerresource.KindService, "svc-mine", true},
	} {
		_, found, ok := meta.InspectedLabels(string(want.kind), want.id)
		if !ok || found != want.found {
			t.Errorf("%s %q: recorded = %v found = %v, want recorded with found = %v", want.kind, want.id, ok, found, want.found)
		}
	}
	if labels, _, _ := meta.InspectedLabels(string(dockerresource.KindContainer), "c-mine"); labels["com.sockguard.owner"] != "job-123" {
		t.Errorf("recorded labels = %v, want the member's own", labels)
	}

	meta = serve(`{"Name":"shared","Containers":{"c-down":{}}}`)
	if _, _, ok := meta.InspectedLabels(string(dockerresource.KindContainer), "c-down"); ok {
		t.Error("a failed lookup was recorded as reusable")
	}
}
