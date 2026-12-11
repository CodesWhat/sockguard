package buildkitrunner

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/gateway"
	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/pb"
	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproto/worker"
	"github.com/codeswhat/sockguard/v3/app/internal/h2conn"
	"google.golang.org/protobuf/proto"
)

// Kills the 12-10 survivor at process.go `verifyCtx.Err() != nil` in the
// cleanup verification loop. After the container was seen present, a docker
// that can no longer be started (the binary lost its execute bit) while the
// verify deadline is still open is a cleanup verification failure, not a
// "survived cleanup" timeout break.
func TestFrontendCleanupQueryStartFailureAfterPresent(t *testing.T) {
	dir := t.TempDir()
	logDir := t.TempDir()
	logPath := filepath.Join(logDir, "calls.log")
	unknownPath := filepath.Join(logDir, "unknown.marker")
	script := `#!/bin/sh
shift 2
echo "$*" >> '` + logPath + `'
case "$1 $2" in
  'rm -f') exit 0;;
  'container ls')
    echo still-present
    echo "present" >> '` + logPath + `'
    /bin/chmod 0 "$0";;
  *) echo "$*" >> '` + unknownPath + `'; exit 2;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	// PATH holds only this directory: with the execute bit gone, a lookup that
	// fell through to a real docker would start a process and hide the case.
	t.Setenv("PATH", dir)
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	close(done)
	p := &frontendProcess{cmd: &exec.Cmd{}, conn: &pipeConn{read: read, write: write}, done: done, opts: Options{RuntimeContext: "isolated"}, name: "sockguard-cleanup-start-failure"}
	err = p.close()
	if err == nil {
		t.Fatal("cleanup error = nil, want a verification failure")
	}
	if !strings.Contains(err.Error(), "verify frontend container cleanup") {
		t.Errorf("cleanup error = %v, want it to contain %q", err, "verify frontend container cleanup")
	}
	if strings.Contains(err.Error(), "survived cleanup") {
		t.Errorf("cleanup error = %v, must not report the container as survived", err)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("cleanup error = %v, the verify deadline had not expired", err)
	}
	if unknown, readErr := os.ReadFile(unknownPath); readErr == nil {
		t.Errorf("fake docker received unexpected args: %s", unknown)
	}
	calls, readErr := os.ReadFile(logPath)
	if readErr != nil {
		t.Fatalf("read docker call log: %v", readErr)
	}
	lines := strings.Split(strings.TrimSpace(string(calls)), "\n")
	wantLines := []string{
		"rm -f sockguard-cleanup-start-failure",
		"container ls --all --filter name=^/sockguard-cleanup-start-failure$ --format {{.ID}}",
		"present",
	}
	if strings.Join(lines, "\n") != strings.Join(wantLines, "\n") {
		t.Errorf("docker calls = %q, want %q", lines, wantLines)
	}
}

// Kills the 12-10 survivor at run.go `MaxHeaderBytes: 64 << 10`: the gateway
// server a frontend talks to must carry exactly these limits. A shifted-away
// header limit silently becomes Go's 1 MiB default.
func TestRunGatewayServerConfigLimits(t *testing.T) {
	installRunnerFixture(t, "serve-error")

	var mu sync.Mutex
	var captured []h2conn.ServerConfig
	original := serveH2
	t.Cleanup(func() { serveH2 = original })
	serveH2 = func(ctx context.Context, conn net.Conn, config h2conn.ServerConfig) error {
		if config.MaxConcurrentStreams == 16 {
			mu.Lock()
			captured = append(captured, config)
			mu.Unlock()
			return errors.New("captured gateway config")
		}
		return original(ctx, conn, config)
	}

	pong, err := proto.Marshal(&gateway.PongResponse{Workers: []*worker.WorkerRecord{{ID: "w", Platforms: []*pb.Platform{{OS: "linux", Architecture: "amd64"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	stop, cancelStop := context.WithCancel(t.Context())
	defer cancelStop()
	var connections sync.WaitGroup
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		connections.Add(1)
		defer connections.Done()
		defer conn.Close()
		if _, err := rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n"); err != nil {
			t.Error(err)
			return
		}
		if err := rw.Flush(); err != nil {
			t.Error(err)
			return
		}
		if r.URL.Path == "/session" {
			<-stop.Done()
			return
		}
		_ = h2conn.Serve(stop, &bufferedConn{Conn: conn, reader: rw.Reader}, h2conn.ServerConfig{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, err := readMessage(r.Body); err != nil {
				return
			}
			if r.URL.Path == "/moby.buildkit.v1.Control/Solve" {
				<-r.Context().Done()
				return
			}
			fixtureRPCReply(w, pong)
		})})
	}))
	defer func() { cancelStop(); server.Close(); connections.Wait() }()

	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	err = Run(ctx, Options{Host: server.URL, Image: "example/frontend@sha256:" + strings.Repeat("a", 64), RuntimeContext: "isolated"})
	if err == nil || !strings.Contains(err.Error(), "captured gateway config") {
		t.Fatalf("Run error = %v, want the captured-config failure", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(captured) != 1 {
		t.Fatalf("captured %d gateway configs, want 1", len(captured))
	}
	got := captured[0]
	if got.MaxHeaderBytes != 65536 {
		t.Errorf("MaxHeaderBytes = %d, want 65536", got.MaxHeaderBytes)
	}
	if got.MaxConcurrentStreams != 16 {
		t.Errorf("MaxConcurrentStreams = %d, want 16", got.MaxConcurrentStreams)
	}
	if got.PrefaceTimeout != 10*time.Second {
		t.Errorf("PrefaceTimeout = %s, want 10s", got.PrefaceTimeout)
	}
}
