package cmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// fullDuplexBuildDaemon is POST /build on Docker Engine 29.5+
// (moby/moby#52364): it commits a 200 and flushes it before it has read the
// build context, then reads the whole upload and reports its size and sha256.
type fullDuplexBuildDaemon struct {
	t *testing.T
}

func (d fullDuplexBuildDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/version" {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"Components":[{"Name":"Engine"}]}`)
		return
	}
	rc := http.NewResponseController(w)
	if err := rc.EnableFullDuplex(); err != nil {
		d.t.Errorf("daemon EnableFullDuplex: %v", err)
	}
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		d.t.Errorf("daemon flush: %v", err)
	}
	hash := sha256.New()
	n, err := io.Copy(hash, r.Body)
	if err != nil {
		fmt.Fprintf(w, "read error after %d bytes: %v", n, err)
		return
	}
	fmt.Fprintf(w, "%d %s", n, hex.EncodeToString(hash.Sum(nil)))
}

// TestServeChainStreamedBuildSurvivesEarlyDaemonResponse sends a 4 MiB build
// context through the production chain with allow_run_instructions on, the one
// setting that forwards a build body as a stream instead of spooling it. The
// daemon answers before it has read the context, and the client holds back the
// rest of the upload until the response headers arrive. Access logging and
// metrics are on so their response wrappers are on the path the full-duplex
// call has to reach the connection through.
func TestServeChainStreamedBuildSurvivesEarlyDaemonResponse(t *testing.T) {
	addr := newEngineChain(t, "build-fd", fullDuplexBuildDaemon{t: t}, func(cfg *config.Config) {
		cfg.Log.AccessLog = true
		cfg.Metrics.Enabled = true
		cfg.RequestBody.Build.AllowRunInstructions = true
		cfg.RequestBody.Build.AllowRemoteContext = true
		cfg.Rules = []config.RuleConfig{
			{Match: config.MatchConfig{Method: http.MethodPost, Path: "/build"}, Action: "allow"},
			{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
		}
	})

	payload := bytes.Repeat([]byte("sockguard-full-duplex-"), (4<<20)/len("sockguard-full-duplex-")+1)[:4<<20]
	pr, pw := io.Pipe()
	req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/v1.45/build", pr)
	if err != nil {
		t.Fatalf("new request: %v", err)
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
	if _, err := pw.Write(payload[:first]); err != nil {
		t.Fatalf("first write: %v", err)
	}
	var res result
	select {
	case res = <-headers:
	case <-time.After(3 * time.Second):
		_ = pw.CloseWithError(io.ErrClosedPipe)
		t.Fatal("no response headers within 3s while the upload was still open")
	}
	if res.err != nil {
		_ = pw.Close()
		t.Fatalf("POST /build: %v", res.err)
	}
	defer res.resp.Body.Close()
	if res.resp.StatusCode != http.StatusOK {
		_ = pw.Close()
		body, _ := io.ReadAll(res.resp.Body)
		t.Fatalf("status = %d, want 200; body: %s", res.resp.StatusCode, body)
	}

	go func() {
		_, err := pw.Write(payload[first:])
		_ = pw.CloseWithError(err)
	}()
	body, err := io.ReadAll(res.resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	var count int
	var sum string
	if _, err := fmt.Sscanf(string(body), "%d %s", &count, &sum); err != nil {
		t.Fatalf("unexpected daemon reply %q", body)
	}
	want := sha256.Sum256(payload)
	if count != len(payload) || sum != hex.EncodeToString(want[:]) {
		t.Fatalf("daemon saw %d bytes sha256 %s, want %d bytes sha256 %s", count, sum, len(payload), hex.EncodeToString(want[:]))
	}
}
