package ownership

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

const memberAttributesContainerKind = string(dockerresource.KindContainer)

func memberAttributesServe(t *testing.T, rt http.RoundTripper, target, upstreamBody string) *logging.RequestMeta {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := MiddlewareWithRoundTripper(rt, logger, Options{Owner: "job-1", LabelKey: DefaultLabelKey})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, upstreamBody)
	}))
	meta := &logging.RequestMeta{}
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	handler.ServeHTTP(httptest.NewRecorder(), req)
	return meta
}

func memberAttributesTransport(inspectBody string) buildImageTransport {
	return func(r *http.Request) (*http.Response, error) {
		body := inspectBody
		if !strings.HasPrefix(r.URL.Path, "/containers/") {
			body = `{"Name":"shared","Labels":{"` + DefaultLabelKey + `":"job-1"}}`
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	}
}

func TestNetworkMemberInspectRecordsAttributes(t *testing.T) {
	t.Parallel()
	inspect := `{"Id":"` + strings.Repeat("a", 64) + `","Name":"/mine","Names":["/mine"],"Config":{"Image":"app:1","Labels":{"` + DefaultLabelKey + `":"job-1"}},"NetworkSettings":{"Networks":{"shared":{}}}}`
	rt := memberAttributesTransport(inspect)

	meta := memberAttributesServe(t, rt, "/networks/shared", `{"Name":"shared","Containers":{"c-mine":{}}}`)
	attrs, ok := meta.InspectedAttributes(memberAttributesContainerKind, "c-mine")
	if !ok || attrs.Image != "app:1" || !slices.Equal(attrs.Names, []string{"/mine"}) || !slices.Equal(attrs.Networks, []string{"shared"}) {
		t.Fatalf("attributes = %+v, %v", attrs, ok)
	}

	// An ordinary container request pays no extra decode and leaves nothing.
	meta = memberAttributesServe(t, rt, "/containers/web/json", inspect)
	if _, ok := meta.InspectedAttributes(memberAttributesContainerKind, "web"); ok {
		t.Fatal("a plain container inspect recorded attributes")
	}
}

func TestRecordMemberAttributesBestEffort(t *testing.T) {
	t.Parallel()
	good := []byte(`{"Names":["/m"],"Config":{"Image":"app:1"}}`)

	t.Run("no context flag", func(t *testing.T) {
		meta := &logging.RequestMeta{}
		ctx := logging.WithMeta(context.Background(), meta)
		recordMemberAttributes(ctx, dockerresource.KindContainer, "c1", good)
		if _, ok := meta.InspectedAttributes(memberAttributesContainerKind, "c1"); ok {
			t.Fatal("recorded without the member flag")
		}
	})
	t.Run("not a container", func(t *testing.T) {
		meta := &logging.RequestMeta{}
		ctx := withMemberAttributes(logging.WithMeta(context.Background(), meta))
		recordMemberAttributes(ctx, dockerresource.KindImage, "i1", good)
		if _, ok := meta.InspectedAttributes(string(dockerresource.KindImage), "i1"); ok {
			t.Fatal("recorded an image")
		}
	})
	t.Run("undecodable body", func(t *testing.T) {
		meta := &logging.RequestMeta{}
		ctx := withMemberAttributes(logging.WithMeta(context.Background(), meta))
		recordMemberAttributes(ctx, dockerresource.KindContainer, "c1", []byte(`{"Names":"x"}`))
		if _, ok := meta.InspectedAttributes(memberAttributesContainerKind, "c1"); ok {
			t.Fatal("recorded an undecodable body")
		}
	})
	t.Run("owner verdict unchanged", func(t *testing.T) {
		inspect := `{"Config":{"Labels":{"` + DefaultLabelKey + `":"job-1"}},"Names":"x"}`
		meta := memberAttributesServe(t, memberAttributesTransport(inspect), "/networks/shared", `{"Name":"shared","Containers":{"c-mine":{}}}`)
		labels, found, ok := meta.InspectedLabels(memberAttributesContainerKind, "c-mine")
		if !ok || !found || labels[DefaultLabelKey] != "job-1" {
			t.Fatalf("labels = %v, found = %v, ok = %v", labels, found, ok)
		}
		if _, ok := meta.InspectedAttributes(memberAttributesContainerKind, "c-mine"); ok {
			t.Fatal("recorded attributes the shared decoder could not read")
		}
	})
}
