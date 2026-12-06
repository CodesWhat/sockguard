package visibility

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// deadlineRecorder is a ResponseWriter that supports read deadlines and
// records every one set on it.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	mu        sync.Mutex
	deadlines []time.Time
	onSet     func(time.Time)
}

func (d *deadlineRecorder) SetReadDeadline(t time.Time) error {
	d.mu.Lock()
	d.deadlines = append(d.deadlines, t)
	onSet := d.onSet
	d.mu.Unlock()
	if onSet != nil {
		onSet(t)
	}
	return nil
}

func (d *deadlineRecorder) recorded() []time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]time.Time(nil), d.deadlines...)
}

// stalledBody blocks every Read until the deadline recorder fires, then fails
// the way a net.Conn does once its read deadline passes.
type stalledBody struct{ expired chan struct{} }

func (b *stalledBody) Read([]byte) (int, error) {
	<-b.expired
	return 0, os.ErrDeadlineExceeded
}

func (b *stalledBody) Close() error { return nil }

func serveCreateWithWriter(t *testing.T, w http.ResponseWriter, req *http.Request, opts Options) (reached bool, forwarded string) {
	t.Helper()
	handler := middlewareWithDeps(testVisibilityLogger(), opts, visibleEverythingDeps())(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		b, _ := io.ReadAll(r.Body)
		forwarded = string(b)
		w.WriteHeader(http.StatusCreated)
	}))
	handler.ServeHTTP(w, req)
	return reached, forwarded
}

func TestCreatePreflightStalledBodyAnswers408(t *testing.T) {
	t.Parallel()
	expired := make(chan struct{})
	w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	w.onSet = func(deadline time.Time) {
		if !deadline.IsZero() {
			time.AfterFunc(time.Until(deadline), func() { close(expired) })
		}
	}
	meta := &logging.RequestMeta{}
	req := httptest.NewRequest(http.MethodPost, "/volumes/create", nil)
	req.Body = &stalledBody{expired: expired}
	req.ContentLength = -1
	req = req.WithContext(logging.WithMeta(req.Context(), meta))

	reached, _ := serveCreateWithWriter(t, w, req, Options{VisibleResourceLabels: []string{"v=1"}, BodyReadTimeout: 20 * time.Millisecond})

	if reached {
		t.Fatal("next handler was called after a stalled body")
	}
	if w.Code != http.StatusRequestTimeout {
		t.Fatalf("status = %d, want 408", w.Code)
	}
	if meta.ReasonCode != reasonCodeVisibilityCreateBodyTimeout {
		t.Fatalf("reason code = %q, want %q", meta.ReasonCode, reasonCodeVisibilityCreateBodyTimeout)
	}
	deadlines := w.recorded()
	if len(deadlines) != 2 || deadlines[0].IsZero() || !deadlines[1].IsZero() {
		t.Fatalf("deadlines = %v, want one deadline set then cleared", deadlines)
	}
}

func TestCreatePreflightClearsDeadlineAfterSuccessfulRead(t *testing.T) {
	t.Parallel()
	w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	var atForward []time.Time
	handler := middlewareWithDeps(testVisibilityLogger(), Options{VisibleResourceLabels: []string{"v=1"}}, visibleEverythingDeps())(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atForward = w.(*deadlineRecorder).recorded()
		w.WriteHeader(http.StatusCreated)
	}))
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/volumes/create", strings.NewReader(`{"Name":"v"}`)))

	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, want forwarded", w.Code)
	}
	if len(atForward) != 2 || atForward[0].IsZero() || !atForward[1].IsZero() {
		t.Fatalf("deadlines at forward = %v, want one deadline set then cleared", atForward)
	}
}

// An oversized body is refused in enforce mode and forwarded byte for byte in
// warn and audit, whether its length is declared or the body is chunked.
func TestCreatePreflightOversizedBodyHonorsRolloutMode(t *testing.T) {
	t.Parallel()
	body := `{"Name":"` + strings.Repeat("a", maxCreatePreflightBodyBytes) + `"}`
	shapes := []struct {
		name string
		body func() io.Reader
	}{
		{"declared length", func() io.Reader { return strings.NewReader(body) }},
		{"chunked", func() io.Reader { return io.NopCloser(strings.NewReader(body)) }},
	}
	for _, shape := range shapes {
		for _, mode := range []string{"", "warn", "audit"} {
			t.Run(shape.name+"/"+mode, func(t *testing.T) {
				t.Parallel()
				meta := &logging.RequestMeta{RolloutMode: mode}
				req := httptest.NewRequest(http.MethodPost, "/volumes/create", shape.body())
				req = req.WithContext(logging.WithMeta(req.Context(), meta))
				rec := httptest.NewRecorder()
				reached, forwarded := serveCreateWithWriter(t, rec, req, Options{VisibleResourceLabels: []string{"v=1"}})

				if mode == "" {
					if reached || rec.Code != http.StatusBadRequest || meta.Decision != logging.DecisionDeny {
						t.Fatalf("enforce: reached = %v status = %d decision = %q, want 400 denied", reached, rec.Code, meta.Decision)
					}
					return
				}
				if !reached || rec.Code != http.StatusCreated {
					t.Fatalf("%s: reached = %v status = %d, want forwarded", mode, reached, rec.Code)
				}
				if forwarded != body {
					t.Fatalf("%s: forwarded %d bytes, want the original %d byte for byte", mode, len(forwarded), len(body))
				}
				if meta.Decision != logging.DecisionWouldDeny || meta.ReasonCode != reasonCodeVisibilityCreateBody {
					t.Fatalf("%s: decision = %q reason = %q, want would_deny %q", mode, meta.Decision, meta.ReasonCode, reasonCodeVisibilityCreateBody)
				}
			})
		}
	}
}
