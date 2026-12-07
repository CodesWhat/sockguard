package visibility

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// MUT-1b: tests that pin the remaining visibility mutation survivors.

// A pinned lookup by name leaves the labels on the request under the resolved
// ID as well, so later layers that see the path by ID read the same labels.
func TestInspectResourcePinnedByNameRecordsLabelsUnderTheID(t *testing.T) {
	t.Parallel()
	const id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	deps := newVisibilityDepsClient(&http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{},
			Body:       io.NopCloser(strings.NewReader(`{"Id":"` + id + `","Config":{"Labels":{"env":"prod"}}}`)),
			Request:    r,
		}, nil
	})})
	meta := &logging.RequestMeta{}
	ctx := logging.WithMeta(context.Background(), meta)

	if _, _, err := deps.inspectResource(ctx, dockerresource.KindContainer, "web"); err != nil {
		t.Fatal(err)
	}
	labels, found, ok := meta.InspectedLabels(string(dockerresource.KindContainer), id)
	if !ok || !found || labels["env"] != "prod" {
		t.Fatalf("labels under the resolved id = %v, %v, %v", labels, found, ok)
	}
}

// A create body of exactly the cap is read; the cap only refuses more.
func TestReadCreateNamesBodyCapIsInclusive(t *testing.T) {
	t.Parallel()
	pad := func(n int) string {
		head := `{"Name":"web"}`
		return head + strings.Repeat(" ", n-len(head))
	}

	at := pad(maxCreatePreflightBodyBytes)
	r := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(at))
	r.ContentLength = int64(len(at))
	names, err := readCreateNames(r)
	if err != nil {
		t.Fatalf("a body of exactly the cap was refused: %v", err)
	}
	if len(names) != 1 || names[0] != "web" {
		t.Fatalf("names = %v, want [web]", names)
	}

	over := pad(maxCreatePreflightBodyBytes + 1)
	r = httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(over))
	r.ContentLength = int64(len(over))
	if _, err := readCreateNames(r); !errors.Is(err, errCreateBodyTooLarge) {
		t.Fatalf("a body one byte over the cap error = %v, want errCreateBodyTooLarge", err)
	}
}
