package visibility

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

const sharedHiddenBody = `{"message":"resource not found"}` + "\n"

// oracleReply is what a client sees from one refusal, plus the reason code the
// access log would record for it.
type oracleReply struct {
	status  int
	body    string
	logCode string
}

func (o oracleReply) assertNoReasonCode(t *testing.T, label string) {
	t.Helper()
	if o.status != http.StatusNotFound {
		t.Fatalf("%s: status = %d, want 404; body %s", label, o.status, o.body)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(o.body), &decoded); err != nil {
		t.Fatalf("%s: decode %q: %v", label, o.body, err)
	}
	if _, ok := decoded["reason_code"]; ok {
		t.Fatalf("%s: body %q carries reason_code, which tells a hidden resource from an absent one", label, o.body)
	}
	if o.body != sharedHiddenBody {
		t.Errorf("%s: body = %q, want the shared hidden-resource body %q", label, o.body, sharedHiddenBody)
	}
}

func serveOracle(t *testing.T, h http.Handler, method, target string) oracleReply {
	t.Helper()
	meta := &logging.RequestMeta{}
	req := httptest.NewRequest(method, target, nil)
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return oracleReply{status: rec.Code, body: rec.Body.String(), logCode: meta.ReasonCode}
}

// assertIndistinguishable checks the client view is byte-identical and the log
// view still differs, with the specific codes the logs are meant to keep.
func assertIndistinguishable(t *testing.T, label string, hidden, absent oracleReply, hiddenCode, absentCode string) {
	t.Helper()
	hidden.assertNoReasonCode(t, label+" hidden")
	absent.assertNoReasonCode(t, label+" absent")
	if hidden.body != absent.body {
		t.Errorf("%s: hidden body %q differs from absent body %q", label, hidden.body, absent.body)
	}
	if hidden.logCode != hiddenCode {
		t.Errorf("%s: hidden log code = %q, want %q", label, hidden.logCode, hiddenCode)
	}
	if absent.logCode != absentCode {
		t.Errorf("%s: absent log code = %q, want %q", label, absent.logCode, absentCode)
	}
	if hidden.logCode == absent.logCode {
		t.Errorf("%s: log codes are both %q, the log should still tell the cases apart", label, hidden.logCode)
	}
}

func TestHiddenAndAbsentInspectBodiesCarryNoReasonCode(t *testing.T) {
	t.Parallel()
	labels := map[string]map[string]string{
		"hidden":  {"com.sockguard.visible": "false"},
		"visible": {"com.sockguard.visible": "true"},
	}
	deps := visibilityDeps{
		inspectResource: func(_ context.Context, _ dockerresource.Kind, id string) (map[string]string, bool, error) {
			l, ok := labels[id]
			return l, ok, nil
		},
	}
	for _, path := range []string{
		"/v1.53/containers/%s/json",
		"/v1.53/volumes/%s",
		"/v5.0.0/libpod/pods/%s/json",
		"/v5.0.0/libpod/containers/%s/exists",
	} {
		h := middlewareWithDeps(testVisibilityLogger(), Options{
			VisibleResourceLabels: []string{"com.sockguard.visible=true"},
		}, deps)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Errorf("%s: refusal reached the daemon", path)
		}))
		hidden := serveOracle(t, h, http.MethodGet, strings.Replace(path, "%s", "hidden", 1))
		absent := serveOracle(t, h, http.MethodGet, strings.Replace(path, "%s", "absent", 1))
		assertIndistinguishable(t, path, hidden, absent, reasonCodeVisibilityPolicyHidResource, reasonCodeVisibilityResourceNotFound)
	}
}

func TestHiddenAndAbsentPinnedReadBodiesCarryNoReasonCode(t *testing.T) {
	t.Parallel()
	run := func(daemon *pinDaemon) oracleReply {
		h := MiddlewareWithRoundTripper(daemon, testVisibilityLogger(), Options{VisibleResourceLabels: []string{"env=prod"}})(
			http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("refusal reached the daemon") }))
		return serveOracle(t, h, http.MethodGet, "/containers/web/json")
	}
	hidden := run(&pinDaemon{resolutions: map[string][]string{
		"/containers/web/json": {pinContainerBody("1111111111111111111111111111111111111111111111111111111111111111", `{"env":"dev"}`)},
	}})
	absent := run(&pinDaemon{})
	hidden.assertNoReasonCode(t, "pinned read hidden")
	absent.assertNoReasonCode(t, "pinned read absent")
	if hidden.body != absent.body {
		t.Errorf("hidden body %q differs from absent body %q", hidden.body, absent.body)
	}
	if hidden.logCode == absent.logCode {
		t.Errorf("log codes are both %q, the log should still tell the cases apart", hidden.logCode)
	}
}

func TestHiddenAndAbsentCreatePreflightBodiesCarryNoReasonCode(t *testing.T) {
	t.Parallel()
	deps := visibilityDeps{inspectResource: func(_ context.Context, _ dockerresource.Kind, id string) (map[string]string, bool, error) {
		if id == "hidden-vol" {
			return map[string]string{"tier": "dev"}, true, nil
		}
		return nil, false, nil
	}}
	rec, _ := serveCreate(t, Options{VisibleResourceLabels: []string{"tier=prod"}}, deps, "/volumes/create", `{"Name":"hidden-vol"}`)
	oracleReply{status: rec.Code, body: rec.Body.String()}.assertNoReasonCode(t, "create preflight")
}

func TestHiddenAndAbsentImageExportBodiesCarryNoReasonCode(t *testing.T) {
	t.Parallel()
	deps := visibilityDeps{inspectResource: func(_ context.Context, _ dockerresource.Kind, id string) (map[string]string, bool, error) {
		if id == "hidden:1" {
			return map[string]string{"com.sockguard.visible": "false"}, true, nil
		}
		return nil, false, nil
	}}
	h := middlewareWithDeps(testVisibilityLogger(), Options{
		VisibleResourceLabels: []string{"com.sockguard.visible=true"},
	}, deps)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("refusal reached the daemon") }))
	hidden := serveOracle(t, h, http.MethodGet, "/libpod/images/export?references=hidden%3A1")
	absent := serveOracle(t, h, http.MethodGet, "/libpod/images/export?references=absent%3A1")
	hidden.assertNoReasonCode(t, "image export hidden")
	absent.assertNoReasonCode(t, "image export absent")
	if hidden.body != absent.body {
		t.Errorf("hidden body %q differs from absent body %q", hidden.body, absent.body)
	}
}

func TestPinnedIdentityMissingBodyCarriesNoReasonCode(t *testing.T) {
	t.Parallel()
	meta := &logging.RequestMeta{}
	meta.RecordInspectedIdentity(string(dockerresource.KindContainer), "web", "", false)
	req := httptest.NewRequest(http.MethodGet, "/containers/web/json", nil)
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	rec := httptest.NewRecorder()
	if pinVisibleRead(testVisibilityLogger(), rec, req, "/containers/web/json") {
		t.Fatal("pinVisibleRead allowed a read whose resource was inspected and not found")
	}
	reply := oracleReply{status: rec.Code, body: rec.Body.String(), logCode: meta.ReasonCode}
	reply.assertNoReasonCode(t, "identity pin")
	if reply.logCode != reasonCodeVisibilityResourceMissing {
		t.Errorf("identity pin log code = %q, want %q", reply.logCode, reasonCodeVisibilityResourceMissing)
	}
}

func TestHiddenNetworkInspectBodyCarriesNoReasonCode(t *testing.T) {
	t.Parallel()
	upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"Id":"abc","Name":"other-net","Containers":{}}`)
	})
	h := middlewareWithDeps(testVisibilityLogger(), Options{Networks: []string{"web-net"}}, visibilityDeps{})(upstream)
	reply := serveOracle(t, h, http.MethodGet, "/networks/abc")
	reply.assertNoReasonCode(t, "network inspect")
	if reply.logCode != reasonCodeVisibilityPolicyHidResource {
		t.Errorf("network inspect log code = %q, want %q", reply.logCode, reasonCodeVisibilityPolicyHidResource)
	}
}
