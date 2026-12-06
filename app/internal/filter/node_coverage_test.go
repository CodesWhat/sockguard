package filter

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
)

func TestNodeInspectorFailsClosedOnUnusableRequestOrBody(t *testing.T) {
	t.Parallel()

	bodyResponse := func(body io.Reader) roundTripFunc {
		return func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(body)}, nil
		}
	}
	boom := errors.New("read boom")

	t.Run("nil context cannot build a request", func(t *testing.T) {
		t.Parallel()
		var noCtx context.Context
		inspect := NewDockerNodeInspectorWithRoundTripper(roundTripFunc(func(*http.Request) (*http.Response, error) {
			t.Error("transport must not be reached without a request")
			return nil, errors.New("unreachable")
		}))
		if _, found, err := inspect(noCtx, "node-1"); err == nil || found {
			t.Fatalf("found = %v, err = %v, want error", found, err)
		}
	})

	t.Run("body read failure is an error", func(t *testing.T) {
		t.Parallel()
		inspect := NewDockerNodeInspectorWithRoundTripper(bodyResponse(iotest.ErrReader(boom)))
		if _, found, err := inspect(context.Background(), "node-1"); !errors.Is(err, boom) || found {
			t.Fatalf("found = %v, err = %v, want read error", found, err)
		}
	})

	t.Run("oversized body is rejected", func(t *testing.T) {
		t.Parallel()
		huge := strings.NewReader(strings.Repeat("a", int(ResponseBodyLimit())+1))
		inspect := NewDockerNodeInspectorWithRoundTripper(bodyResponse(huge))
		if _, found, err := inspect(context.Background(), "node-1"); err == nil || !strings.Contains(err.Error(), "byte limit") || found {
			t.Fatalf("found = %v, err = %v, want byte limit error", found, err)
		}
	})
}
