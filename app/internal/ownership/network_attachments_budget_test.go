package ownership

import (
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
