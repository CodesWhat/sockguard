package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fullDuplexDaemon answers the way Docker Engine 29.5+ answers POST /build: it
// commits a 200 and flushes it before it has read any of the request body,
// then reads the whole upload and reports how many bytes it saw and their
// sha256.
func fullDuplexDaemon(t *testing.T, label string) string {
	t.Helper()
	socketPath := tempSocketPath(t, label)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		if err := rc.EnableFullDuplex(); err != nil {
			t.Errorf("daemon EnableFullDuplex: %v", err)
		}
		w.WriteHeader(http.StatusOK)
		if err := rc.Flush(); err != nil {
			t.Errorf("daemon flush: %v", err)
		}
		hash := sha256.New()
		n, err := io.Copy(hash, r.Body)
		if err != nil {
			fmt.Fprintf(w, "read error after %d bytes: %v", n, err)
			return
		}
		fmt.Fprintf(w, "%d %s", n, hex.EncodeToString(hash.Sum(nil)))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return socketPath
}

// streamFullDuplexUpload sends a 4 MiB body through handler in two parts. The
// first 64 KiB goes out, then the client waits for the response headers before
// sending the rest, which is what a full-duplex daemon makes possible and a
// half-duplex proxy breaks.
var errNoEarlyHeaders = errors.New("no response headers within 3s while the upload was still open")

func streamFullDuplexUpload(t *testing.T, handler http.Handler) (count int, sum string, err error) {
	t.Helper()
	front := httptest.NewServer(handler)
	t.Cleanup(front.Close)

	payload := bytes.Repeat([]byte("sockguard-full-duplex-"), (4<<20)/len("sockguard-full-duplex-")+1)[:4<<20]
	pr, pw := io.Pipe()
	req, rerr := http.NewRequest(http.MethodPost, front.URL+"/build", pr)
	if rerr != nil {
		t.Fatalf("new request: %v", rerr)
	}
	req.Header.Set("Content-Type", "application/x-tar")

	type result struct {
		resp *http.Response
		err  error
	}
	headers := make(chan result, 1)
	go func() {
		resp, err := (&http.Client{}).Do(req)
		headers <- result{resp, err}
	}()

	const first = 64 << 10
	writeErr := make(chan error, 1)
	go func() {
		_, err := pw.Write(payload[:first])
		writeErr <- err
	}()

	var res result
	select {
	case res = <-headers:
	case <-time.After(3 * time.Second):
		_ = pw.CloseWithError(io.ErrClosedPipe)
		return 0, "", errNoEarlyHeaders
	}
	if res.err != nil {
		_ = pw.Close()
		return 0, "", res.err
	}
	defer res.resp.Body.Close()
	if werr := <-writeErr; werr != nil {
		return 0, "", fmt.Errorf("first write: %w", werr)
	}

	go func() {
		_, err := pw.Write(payload[first:])
		_ = pw.CloseWithError(err)
	}()
	body, err := io.ReadAll(res.resp.Body)
	if err != nil {
		return 0, "", err
	}
	if _, serr := fmt.Sscanf(string(body), "%d %s", &count, &sum); serr != nil {
		return 0, "", fmt.Errorf("unexpected daemon reply %q", body)
	}

	want := sha256.Sum256(payload)
	if count != len(payload) || sum != hex.EncodeToString(want[:]) {
		return count, sum, fmt.Errorf("daemon saw %d bytes sha256 %s, want %d bytes sha256 %s", count, sum, len(payload), hex.EncodeToString(want[:]))
	}
	return count, sum, nil
}

// TestWithFullDuplexLetsDaemonAnswerBeforeUploadEnds pins the Docker Engine
// 29.5 build behavior: the daemon sends its response headers while the client
// is still uploading, and the upload has to survive that.
func TestWithFullDuplexLetsDaemonAnswerBeforeUploadEnds(t *testing.T) {
	t.Parallel()
	rp := NewWithOptions(fullDuplexDaemon(t, "fd"), testLogger(), Options{})
	if _, _, err := streamFullDuplexUpload(t, WithFullDuplex(rp)); err != nil {
		t.Fatal(err)
	}
}

// TestWithoutFullDuplexBreaksEarlyResponse documents why the helper exists:
// the bare reverse proxy cannot carry an early response over an open upload.
func TestWithoutFullDuplexBreaksEarlyResponse(t *testing.T) {
	t.Parallel()
	rp := NewWithOptions(fullDuplexDaemon(t, "nfd"), testLogger(), Options{})
	_, _, err := streamFullDuplexUpload(t, rp)
	if err == nil {
		t.Fatal("upload through the bare proxy succeeded; the half-duplex failure this helper guards against no longer reproduces")
	}
	if !errors.Is(err, errNoEarlyHeaders) {
		t.Fatalf("bare proxy failed for the wrong reason: %v", err)
	}
}

func TestWithFullDuplexIgnoresWritersThatCannotEnableIt(t *testing.T) {
	t.Parallel()
	called := false
	h := WithFullDuplex(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))
	// httptest.ResponseRecorder does not support full duplex, and bodiless
	// requests skip the call entirely; neither may stop the request.
	for _, body := range []io.Reader{nil, strings.NewReader("payload")} {
		called = false
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/build", body))
		if !called || rec.Code != http.StatusNoContent {
			t.Fatalf("body=%v: called=%v code=%d", body, called, rec.Code)
		}
	}
}
