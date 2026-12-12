package filter

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// cancelAfterCtx reports context.Canceled from Err once Err has been called
// more than limit times, standing in for a client that disconnects mid-read.
type cancelAfterCtx struct {
	context.Context
	calls atomic.Int64
	limit int64
}

func (c *cancelAfterCtx) Err() error {
	if c.calls.Add(1) > c.limit {
		return context.Canceled
	}
	return nil
}

func spoolBigGzipBuildContext(t *testing.T, size int64) *os.File {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "sockguard-build-ctx-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	t.Cleanup(func() { _ = file.Close() })
	gz, err := gzip.NewWriterLevel(file, gzip.BestSpeed)
	if err != nil {
		t.Fatalf("gzip.NewWriterLevel: %v", err)
	}
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "big.bin", Mode: 0o644, Size: size, Typeflag: tar.TypeReg}); err != nil {
		t.Fatalf("WriteHeader: %v", err)
	}
	chunk := make([]byte, 1<<20)
	for written := int64(0); written < size; written += int64(len(chunk)) {
		if _, err := tw.Write(chunk); err != nil {
			t.Fatalf("tar write: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("Seek: %v", err)
	}
	return file
}

func TestInspectBuildContextStopsWhenContextIsCanceled(t *testing.T) {
	t.Parallel()
	const size = 64 << 20
	file := spoolBigGzipBuildContext(t, size)

	ctx := &cancelAfterCtx{Context: context.Background(), limit: 8}
	start := time.Now()
	_, err := defaultIODeps().inspectBuildContext(ctx, file, "application/gzip", []string{"Dockerfile"})
	elapsed := time.Since(start)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("inspectBuildContext() error = %v, want context.Canceled", err)
	}
	// 64 MiB read in 32 KiB steps is about 2000 reads; a prompt stop makes
	// only a handful past the limit.
	if calls := ctx.calls.Load(); calls > 64 {
		t.Fatalf("ctx.Err() called %d times, want a prompt stop", calls)
	}
	if elapsed > time.Second {
		t.Fatalf("inspectBuildContext() took %v after cancel, want well under 1s", elapsed)
	}
}

func TestInspectBuildContextPlainTarHonorsContext(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "Dockerfile", Mode: 0o644, Size: 4, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write([]byte("FROM"))
	_ = tw.Close()
	file, err := os.CreateTemp(t.TempDir(), "sockguard-build-ctx-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	if _, err := file.Write(buf.Bytes()); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = defaultIODeps().inspectBuildContext(ctx, file, "application/x-tar", []string{"Dockerfile"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("inspectBuildContext() error = %v, want context.Canceled", err)
	}
}

func TestBuildPolicyReportsClientGoneAsClosedRequest(t *testing.T) {
	t.Parallel()
	payload := mustBuildContextGzipTarSeed(t, "Dockerfile", "FROM busybox:latest\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/build", bytes.NewReader(payload))

	_, err := newBuildPolicy(BuildOptions{}).inspect(nil, req, "/build")
	t.Cleanup(func() {
		if req.Body != nil {
			_ = req.Body.Close()
		}
	})
	if err == nil {
		t.Fatal("inspect() error = nil, want a client-closed rejection")
	}
	rejection, ok := requestRejectionFromError(err)
	if !ok || rejection.status != statusClientClosedRequest {
		t.Fatalf("inspect() error = %v, want a %d rejection", err, statusClientClosedRequest)
	}
	if !isHardRejectionForTest(err) {
		t.Fatalf("inspect() rejection should be hard")
	}
}

func isHardRejectionForTest(err error) bool {
	rejection, ok := requestRejectionFromError(err)
	return ok && rejection.hard
}

type countingReadSeeker struct {
	rs   io.ReadSeeker
	read int64
}

func (c *countingReadSeeker) Read(p []byte) (int, error) {
	n, err := c.rs.Read(p)
	c.read += int64(n)
	return n, err
}

func (c *countingReadSeeker) Seek(offset int64, whence int) (int64, error) {
	return c.rs.Seek(offset, whence)
}

func TestInspectBuildContextTarSeeksPastLargeEntries(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	const big = 8 << 20
	if err := tw.WriteHeader(&tar.Header{Name: "big.bin", Mode: 0o644, Size: big, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(make([]byte, big)); err != nil {
		t.Fatal(err)
	}
	dockerfile := "FROM busybox:latest\n"
	if err := tw.WriteHeader(&tar.Header{Name: "Dockerfile", Mode: 0o644, Size: int64(len(dockerfile)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write([]byte(dockerfile))
	_ = tw.Close()

	counter := &countingReadSeeker{rs: bytes.NewReader(buf.Bytes())}
	isTar, reason, err := defaultIODeps().inspectBuildContextTar(tar.NewReader(&ctxReadSeeker{ctx: context.Background(), rs: counter}), []string{"Dockerfile"})
	if err != nil || !isTar || reason != "" {
		t.Fatalf("inspectBuildContextTar() = (%v, %q, %v), want a clean tar", isTar, reason, err)
	}
	if counter.read > 64<<10 {
		t.Fatalf("read %d bytes, want the 8 MiB entry skipped by seeking", counter.read)
	}
}
