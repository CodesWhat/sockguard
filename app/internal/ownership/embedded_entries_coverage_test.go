package ownership

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEmbeddedReferenceCollectorsSkipNonObjectEntries(t *testing.T) {
	t.Parallel()

	secrets, overflow := collectClusterVolumeSecretReferences(map[string]any{
		"ClusterVolumeSpec": map[string]any{"Secrets": []any{"junk", 3, map[string]any{"Secret": "mine"}}},
	})
	if overflow || len(secrets) != 1 || secrets[0].identifier != "mine" {
		t.Fatalf("cluster volume secrets = %+v overflow = %v, want only the object entry", secrets, overflow)
	}

	refs, overflow, _, _ := collectServiceEmbeddedReferencesWithTemplates(map[string]any{
		"TaskTemplate": map[string]any{"ContainerSpec": map[string]any{
			"Mounts": []any{"junk", nil, map[string]any{"Type": "volume", "Source": "data"}},
		}},
	})
	if overflow || len(refs) != 1 || refs[0].identifier != "data" {
		t.Fatalf("service mount refs = %+v overflow = %v, want only the object mount", refs, overflow)
	}
}

// deadlineFailingWriter accepts the first SetReadDeadline and rejects the
// reset that follows it.
type deadlineFailingWriter struct {
	*httptest.ResponseRecorder
	calls int
}

func (w *deadlineFailingWriter) SetReadDeadline(time.Time) error {
	w.calls++
	if w.calls > 1 {
		return errors.New("deadline reset refused")
	}
	return nil
}

func TestMutateOwnershipRequestBoundedLogsDeadlineResetFailure(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	w := &deadlineFailingWriter{ResponseRecorder: httptest.NewRecorder()}
	r := httptest.NewRequest(http.MethodGet, "/containers/json", nil)

	if _, err := mutateOwnershipRequestBounded(logger, w, r, "/containers/json", Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}); err != nil {
		t.Fatalf("mutateOwnershipRequestBounded error = %v, want nil", err)
	}
	if w.calls != 2 || !strings.Contains(logs.String(), "failed to clear body read deadline") {
		t.Fatalf("deadline calls = %d logs = %q, want the reset failure logged", w.calls, logs.String())
	}
}
