package visibility

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

const podInspectBody = `{"Id":"pod1","Name":"p","InfraContainerID":"infra-hidden","Containers":[` +
	`{"Id":"infra-hidden","Name":"pod1-infra","State":"running"},` +
	`{"Id":"c-web","Name":"web","State":"running"},` +
	`{"Id":"c-gone","Name":"gone","State":"running"}]}`

const podListBody = `[{"Id":"pod1","Name":"p","InfraId":"infra-hidden","Containers":[` +
	`{"Id":"infra-hidden","Names":"pod1-infra","Status":"Running"},{"Id":"c-web","Names":"web","Status":"Running"}]},` +
	`{"Id":"pod2","Name":"q","InfraId":"c-web","Containers":null}]`

func podDeps(fail bool) visibilityDeps {
	labels := map[string]map[string]string{
		"pod1":         {"v": "1"},
		"pod2":         {"v": "1"},
		"c-web":        {"v": "1"},
		"infra-hidden": {"v": "0"},
	}
	return visibilityDeps{
		inspectResource: func(_ context.Context, kind dockerresource.Kind, id string) (map[string]string, bool, error) {
			if fail && kind == dockerresource.KindContainer {
				return nil, false, errors.New("daemon unavailable")
			}
			l, ok := labels[id]
			return l, ok, nil
		},
	}
}

func TestPodInspectNarrowsHiddenContainerReferences(t *testing.T) {
	t.Parallel()
	for _, target := range []string{"/libpod/pods/pod1/json", "/v5.0.0/libpod/pods/pod1/json"} {
		rec := serveNetworkRead(t, Options{VisibleResourceLabels: []string{"v=1"}}, podDeps(false), http.StatusOK, podInspectBody, http.MethodGet, target, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d: %s", target, rec.Code, rec.Body.String())
		}
		var got struct {
			ID         string
			Name       string
			Infra      string `json:"InfraContainerID"`
			Containers []struct{ Id, Name string }
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Infra != "" || len(got.Containers) != 1 || got.Containers[0].Id != "c-web" || got.ID != "pod1" || got.Name != "p" {
			t.Errorf("%s: pod = %+v, want the hidden infra container and the missing member removed", target, got)
		}
		if strings.Contains(rec.Body.String(), "infra-hidden") || strings.Contains(rec.Body.String(), "pod1-infra") {
			t.Errorf("%s: hidden container still named: %s", target, rec.Body.String())
		}
		if rec.Header().Get("Etag") != "" {
			t.Errorf("%s: upstream representation header survived: %v", target, rec.Header())
		}
	}
}

func TestPodInspectKeepsVisibleInfraContainer(t *testing.T) {
	t.Parallel()
	body := `{"Id":"pod1","InfraContainerID":"c-web","Containers":[{"Id":"c-web","Name":"web"}]}`
	rec := serveNetworkRead(t, Options{VisibleResourceLabels: []string{"v=1"}}, podDeps(false), http.StatusOK, body, http.MethodGet, "/libpod/pods/pod1/json", nil)
	if !strings.Contains(rec.Body.String(), `"InfraContainerID":"c-web"`) || !strings.Contains(rec.Body.String(), `"Id":"c-web"`) {
		t.Fatalf("visible infra container was removed: %s", rec.Body.String())
	}
}

func TestPodListNarrowsHiddenContainerReferences(t *testing.T) {
	t.Parallel()
	rec := serveNetworkRead(t, Options{VisibleResourceLabels: []string{"v=1"}}, podDeps(false), http.StatusOK, podListBody, http.MethodGet, "/libpod/pods/json", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var got []struct {
		Infra      string `json:"InfraId"`
		Containers []struct{ Id string }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Infra != "" || len(got[0].Containers) != 1 || got[0].Containers[0].Id != "c-web" || got[1].Infra != "c-web" {
		t.Fatalf("list = %+v", got)
	}
}

func TestPodReadsFailClosedOnLookupError(t *testing.T) {
	t.Parallel()
	for _, target := range []string{"/libpod/pods/pod1/json", "/libpod/pods/json"} {
		body := podInspectBody
		if strings.HasSuffix(target, "pods/json") {
			body = podListBody
		}
		rec := serveNetworkRead(t, Options{VisibleResourceLabels: []string{"v=1"}}, podDeps(true), http.StatusOK, body, http.MethodGet, target, nil)
		if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "infra-hidden") {
			t.Errorf("%s: status = %d body = %s, want a fail-closed 502", target, rec.Code, rec.Body.String())
		}
	}
}

func TestPodHeadDropsUpstreamRepresentation(t *testing.T) {
	t.Parallel()
	rec := serveNetworkRead(t, Options{VisibleResourceLabels: []string{"v=1"}}, podDeps(false), http.StatusOK, "", http.MethodHead, "/libpod/pods/pod1/json", nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Etag") != "" {
		t.Fatalf("HEAD status = %d headers = %v", rec.Code, rec.Header())
	}
}
