package filter

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

type imageLoadZeros struct{}

func (imageLoadZeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// largeImageLoadArchive streams a Docker archive whose one layer is layerSize
// zero bytes, so a test can send hundreds of MiB without holding them. It
// returns the reader and the archive's length. layerSize must be a multiple of
// the 512 byte tar block.
func largeImageLoadArchive(t *testing.T, layerSize int64) (io.Reader, int64) {
	t.Helper()
	var header bytes.Buffer
	if err := tar.NewWriter(&header).WriteHeader(&tar.Header{Name: "sha256/layer.tar", Typeflag: tar.TypeReg, Mode: 0o600, Size: layerSize}); err != nil {
		t.Fatalf("write layer header: %v", err)
	}
	rest := mustContainerArchiveTar(t, containerArchiveTestEntry{name: "manifest.json", body: `[{"RepoTags":["registry.example.com/acme/app:latest"]}]`})
	length := int64(header.Len()) + layerSize + int64(len(rest))
	return io.MultiReader(&header, io.LimitReader(imageLoadZeros{}, layerSize), bytes.NewReader(rest)), length
}

func TestImageLoadBodyLimitAboveDefault(t *testing.T) {
	t.Parallel()
	const layerSize int64 = 512<<20 + 512
	tests := []struct {
		name       string
		maxBody    int64
		wantStatus int
	}{
		{name: "refused by default", wantStatus: http.StatusRequestEntityTooLarge},
		{name: "accepted with the key raised", maxBody: 513 << 20},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body, length := largeImageLoadArchive(t, layerSize)
			req := httptest.NewRequest(http.MethodPost, "/images/load", body)
			req.ContentLength = length
			policy := newImageLoadPolicy(ImageLoadOptions{AllowAllRegistries: true, MaxBodyBytes: tt.maxBody})
			policy.io.SpoolBudget = newSpoolBudget(1 << 30)

			reason, err := policy.inspect(nil, req, "/images/load")
			t.Cleanup(func() { _ = req.Body.Close() })

			if tt.wantStatus != 0 {
				var rejection *requestRejectionError
				if !errors.As(err, &rejection) || rejection.status != tt.wantStatus {
					t.Fatalf("inspect() = (%q, %v), want status %d", reason, err, tt.wantStatus)
				}
				return
			}
			if err != nil || reason != "" {
				t.Fatalf("inspect() = (%q, %v), want the load allowed", reason, err)
			}
			forwarded, err := io.Copy(io.Discard, req.Body)
			if err != nil || forwarded != length {
				t.Fatalf("forwarded %d bytes (%v), want %d", forwarded, err, length)
			}
		})
	}
}

func TestImageLoadConfiguredLimits(t *testing.T) {
	t.Parallel()
	plain := mustImageLoadTar(t, `[{"RepoTags":["registry.example.com/acme/app:latest"]}]`)
	compressed := mustGzip(t, plain)
	oci := mustContainerArchiveTar(t, mustOCIImageLoadEntriesWithPayloads(t, "registry.example.com/acme/app:latest", []byte(`{"architecture":"amd64","os":"linux"}`), make([]byte, 4096))...)
	var ociBlobs int64
	reader := tar.NewReader(bytes.NewReader(oci))
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("read OCI fixture: %v", err)
		}
		if isImageLoadOCIBlobPath(header.Name) {
			ociBlobs += header.Size
		}
	}
	decompressedDenial := func(limit int) string {
		return fmt.Sprintf("image load denied: decompressed image archive exceeds %d byte limit", limit)
	}

	tests := []struct {
		name            string
		body            []byte
		maxBody         int64
		maxDecompressed int64
		budget          int64
		wantReason      string
		wantStatus      int
		wantError       string
	}{
		{name: "body at a lowered limit", body: plain, maxBody: int64(len(plain))},
		{name: "body over a lowered limit", body: plain, maxBody: int64(len(plain)) - 1, wantStatus: http.StatusRequestEntityTooLarge, wantError: fmt.Sprintf("image load denied: request body exceeds %d byte limit", len(plain)-1)},
		{name: "gzip at the decompressed limit", body: compressed, maxDecompressed: int64(len(plain))},
		{name: "gzip over the decompressed limit", body: compressed, maxDecompressed: int64(len(plain)) - 1, wantReason: decompressedDenial(len(plain) - 1)},
		{name: "OCI logical size at the limit", body: oci, maxDecompressed: ociBlobs},
		{name: "OCI logical size over the limit", body: oci, maxDecompressed: ociBlobs - 1, wantReason: decompressedDenial(int(ociBlobs) - 1)},
		{name: "full budget", body: plain, maxBody: 1 << 30, budget: int64(len(plain)) - 1, wantStatus: http.StatusServiceUnavailable, wantError: spoolBudgetExceededReason},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/images/load", bytes.NewReader(tt.body))
			req.ContentLength = -1
			policy := newImageLoadPolicy(ImageLoadOptions{AllowAllRegistries: true, MaxBodyBytes: tt.maxBody, MaxDecompressedBytes: tt.maxDecompressed})
			if tt.budget > 0 {
				policy.io.SpoolBudget = newSpoolBudget(tt.budget)
			}
			reason, err := policy.inspect(nil, req, "/images/load")
			t.Cleanup(func() {
				if req.Body != nil {
					_ = req.Body.Close()
				}
			})
			if tt.wantStatus != 0 {
				var rejection *requestRejectionError
				if !errors.As(err, &rejection) || rejection.status != tt.wantStatus || rejection.reason != tt.wantError {
					t.Fatalf("inspect() = (%q, %v), want status %d and %q", reason, err, tt.wantStatus, tt.wantError)
				}
				return
			}
			if err != nil || reason != tt.wantReason {
				t.Fatalf("inspect() = (%q, %v), want (%q, nil)", reason, err, tt.wantReason)
			}
		})
	}
}

func TestImageLoadUnsetLimitsUseDefaults(t *testing.T) {
	t.Parallel()
	policy := newImageLoadPolicy(ImageLoadOptions{})
	if policy.maxBodyBytes != 512<<20 || policy.maxDecompressedBytes != 2<<30 {
		t.Fatalf("limits = (%d, %d), want (512 MiB, 2 GiB)", policy.maxBodyBytes, policy.maxDecompressedBytes)
	}
	if got := (ioDeps{}).imageLoadDecompressedLimit(); got != 2<<30 {
		t.Fatalf("imageLoadDecompressedLimit() = %d, want 2 GiB", got)
	}
}
