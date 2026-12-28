package filter

import (
	"io"
	"os"
)

// ioDeps groups the filesystem and stream primitives the request inspectors
// use. Threading the struct through each inspector instead of relying on
// package-level swappable globals lets tests inject stubs without mutating
// shared state, so policy-level tests can safely run under t.Parallel().
type ioDeps struct {
	CreateTempFile  func(dir, pattern string) (*os.File, error)
	RemoveFilePath  func(name string) error
	SeekToStart     func(file *os.File) error
	ReadAllLimited  func(reader io.Reader, limit int64) ([]byte, error)
	DrainReader     func(reader io.Reader) error
	CloseReadCloser func(closer io.Closer) error
	// SpoolBudget is the temp-storage budget body spools draw from. Nil means
	// the process-wide budget.
	SpoolBudget *spoolBudget
	// imageLoadMaxDecompressed carries the image load policy's decompressed
	// limit into the archive walk. Zero means the default.
	imageLoadMaxDecompressed int64
	// runAllowed and requireInternalNetworks carry the build policy into the
	// Dockerfile scan, which runs with these primitives. The zero values are
	// the restricted behavior: RUN instructions refused, no network rule.
	runAllowed              bool
	requireInternalNetworks bool
	// allowRemoteContext is allow_remote_context. Off, the Dockerfile is
	// scanned for ADD sources the daemon would fetch from the network.
	allowRemoteContext bool
	// baseImages, when set, holds every image a Dockerfile pulls to the image
	// pull allowlist (restrict_base_images_to_image_pull). Nil is off.
	baseImages *baseImageChecks
	// hostImages, when set, refuses a Dockerfile that reads an image from
	// Podman's own host. Nil is off.
	hostImages *buildHostImages
	// secretFiles names the context files a Podman build's secrets come from.
	secretFiles map[string]struct{}
}

// defaultIODeps returns the production wiring backed by the os and io
// packages. Each call returns a fresh struct so callers can mutate individual
// fields without affecting other tests.
func defaultIODeps() ioDeps {
	return ioDeps{
		CreateTempFile: os.CreateTemp,
		RemoveFilePath: os.Remove,
		SeekToStart: func(file *os.File) error {
			_, err := file.Seek(0, io.SeekStart)
			return err
		},
		ReadAllLimited: func(reader io.Reader, limit int64) ([]byte, error) {
			return io.ReadAll(io.LimitReader(reader, limit))
		},
		DrainReader: func(reader io.Reader) error {
			_, err := io.Copy(io.Discard, reader)
			return err
		},
		CloseReadCloser: func(closer io.Closer) error {
			return closer.Close()
		},
	}
}

func (io_ ioDeps) imageLoadDecompressedLimit() int64 {
	return imageLoadLimit(io_.imageLoadMaxDecompressed, DefaultImageLoadMaxDecompressedBytes)
}
