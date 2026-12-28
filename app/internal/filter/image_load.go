package filter

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// The limits request_body.image_load falls back to when max_body_bytes and
// max_decompressed_bytes are unset, and the highest decompressed limit it
// accepts. The body ceiling sits with the spool budget, in spool_budget.go.
const (
	DefaultImageLoadMaxBodyBytes         int64 = 512 << 20 // 512 MiB
	DefaultImageLoadMaxDecompressedBytes int64 = 2 << 30   // 2 GiB
	MaxImageLoadDecompressedBytesCeiling int64 = 64 << 30  // 64 GiB
)

const maxImageLoadManifestBytes = 1 << 20 // 1 MiB

// `podman save`, and `docker save` before Docker 25, write <id>/layer.tar as a
// symlink to the layer file. That spelling can only stand in for another layer,
// so it can't change which control file, config or blob the daemon reads. Every
// other link in an archive is refused.
var (
	imageLoadLayerLinkName   = regexp.MustCompile(`^[0-9a-f]{64}/layer\.tar$`)
	imageLoadLayerLinkTarget = regexp.MustCompile(`^\.\./[0-9a-f]{64}(\.tar|/layer\.tar)$`)
)

const maxImageLoadOCITrackedBlobs = 4096
const maxImageLoadOCIMetadataBytes = 16 << 20 // 16 MiB
const maxImageLoadOCIDescriptorVisits = 4096

// maxImageLoadConfigFiles bounds the .json entries of a Docker archive kept
// for the owner-label read, and maxImageLoadConfigs bounds the distinct image
// configs one archive is read for. The second matches the bound owner
// isolation puts on the names of one load: an archive with more images than
// that fails closed rather than being read in full.
const maxImageLoadConfigFiles = 4096
const maxImageLoadConfigs = 256

// errImageLoadDecompressedTooLarge is the loud sentinel returned when
// gzip decompression or logical OCI blob content exceeds the inspection limit.
var errImageLoadDecompressedTooLarge = errors.New("decompressed image archive exceeds byte limit")

// errImageLoadOCIUninspectable distinguishes a valid-looking OCI archive that
// exceeds this parser's proof from malformed OCI metadata that Podman can
// reject before falling back to Docker archive import.
var errImageLoadOCIUninspectable = errors.New("OCI image archive cannot be fully inspected")

// errImageLoadOCIPreNameFailure marks the OCI-archive failures the daemon
// reaches before it can choose any image name from index.json: a missing or
// undecodable index, and an index that does not hold exactly one manifest.
// Podman's libimage tries oci-archive before docker-archive and moves on to
// the next transport when one fails (podman v5.8.1
// pkg/domain/infra/abi/images.go -> libimage load.go), and containers/image
// returns ErrMoreThanOneImage from oci/layout before it reads a descriptor's
// annotations, so no OCI name can reach the image store in these cases and
// the Docker half is the only reference set the load can produce.
var errImageLoadOCIPreNameFailure = errors.New("OCI image archive cannot name an image")

// imageLoadOCIMultiImageError is the pre-name failure that still carries
// names. An index holding several manifests picks no single image on Podman,
// which moves on to the Docker archive, but a containerd-store dockerd
// imports that same index and records the name each descriptor's annotations
// carry, so the OCI names stay policy-relevant on the Docker-compat route
// even though no OCI image is selected. A missing or undecodable index has no
// names to carry and gets the plain sentinel instead.
type imageLoadOCIMultiImageError struct {
	count       int
	references  []string
	hasUntagged bool
}

func (e *imageLoadOCIMultiImageError) Error() string {
	return fmt.Sprintf("%s: decode index.json: Podman requires exactly one image when no OCI reference is selected, got %d", errImageLoadOCIPreNameFailure, e.count)
}

func (e *imageLoadOCIMultiImageError) Unwrap() error { return errImageLoadOCIPreNameFailure }

// ImageLoadOptions configures request-body inspection for POST /images/load
// and its libpod counterpart POST /libpod/images/load.
type ImageLoadOptions struct {
	AllowAllRegistries bool
	AllowOfficial      bool
	AllowedRegistries  []string
	AllowUntagged      bool
	// MaxBodyBytes caps the archive as sent. Zero or less uses
	// DefaultImageLoadMaxBodyBytes.
	MaxBodyBytes int64
	// MaxDecompressedBytes caps a gzip archive after decompression, and the
	// logical size of an OCI archive's blobs, sparse holes included. Zero or
	// less uses DefaultImageLoadMaxDecompressedBytes.
	MaxDecompressedBytes int64
	// AllowBlindWrites wires the top-level insecure_allow_body_blind_writes
	// acknowledgment, which is the only thing that admits
	// POST /libpod/local/images/load — the archive-by-daemon-host-path
	// variant this policy cannot read. It is not part of a request_body
	// block; internal/cmd/serve.go's attachRuntimeInspectors sets it, the
	// same way it does for BuildOptions and ExecOptions.
	AllowBlindWrites bool
	// OwnerLabelKey is the label owner isolation reads an image's owner from.
	// Set only when ownership is active: the inspector then reads that label
	// out of every image config the archive carries and hands the values to
	// the ownership layer on the request metadata. Empty reads nothing.
	OwnerLabelKey string
}

type imageLoadPolicy struct {
	allowUntagged    bool
	allowBlindWrites bool
	ownerLabelKey    string
	imagePolicy      imagePullPolicy
	io               ioDeps

	maxBodyBytes         int64
	maxDecompressedBytes int64
}

func newImageLoadPolicy(opts ImageLoadOptions) imageLoadPolicy {
	return imageLoadPolicy{
		allowUntagged:    opts.AllowUntagged,
		allowBlindWrites: opts.AllowBlindWrites,
		ownerLabelKey:    opts.OwnerLabelKey,
		imagePolicy: newImagePullPolicy(ImagePullOptions{
			AllowAllRegistries: opts.AllowAllRegistries,
			AllowOfficial:      opts.AllowOfficial,
			AllowedRegistries:  opts.AllowedRegistries,
		}),
		io:                   defaultIODeps(),
		maxBodyBytes:         imageLoadLimit(opts.MaxBodyBytes, DefaultImageLoadMaxBodyBytes),
		maxDecompressedBytes: imageLoadLimit(opts.MaxDecompressedBytes, DefaultImageLoadMaxDecompressedBytes),
	}
}

// imageLoadLimit returns configured, or fallback when it is unset.
func imageLoadLimit(configured, fallback int64) int64 {
	if configured <= 0 {
		return fallback
	}
	return configured
}

func (p imageLoadPolicy) inspect(_ *slog.Logger, r *http.Request, normalizedPath string) (string, error) {
	if hookOf(http.MethodPost, normalizedPath) != route.HookImageLoad {
		return "", nil
	}
	// POST /libpod/local/images/load carries no archive: it names one by
	// absolute path on the daemon host and Podman opens it server-side, so
	// the RepoTags check below has nothing to read and the registry
	// allowlist cannot be applied at all. Deny it under the blind-write
	// acknowledgment rather than letting the empty body fall through to
	// this function's size==0 allow.
	if isLibpodLocalImageLoadPath(normalizedPath) {
		if !p.allowBlindWrites {
			return "image load denied: Podman local image load reads a daemon-host path and requires insecure_allow_body_blind_writes", nil
		}
		return "", nil
	}
	if !p.allowsAnyImageLoad() {
		return "image load denied: loading image archives is not allowed", nil
	}
	if r.Body == nil {
		p.recordImageLoad(r, imageLoadArchiveInspection{format: imageLoadArchiveDocker})
		return "", nil
	}
	if p.io.CreateTempFile == nil {
		p.io = defaultIODeps()
	}

	spool, size, err := p.io.spoolRequestBodyForInspection(r, "sockguard-image-load-", p.maxBodyBytes)
	if err != nil {
		if isBodyTooLargeError(err) {
			return "", newRequestRejectionError(http.StatusRequestEntityTooLarge, fmt.Sprintf("image load denied: request body exceeds %d byte limit", p.maxBodyBytes))
		}
		return "", err
	}
	if spool == nil || size == 0 {
		p.recordImageLoad(r, imageLoadArchiveInspection{format: imageLoadArchiveDocker})
		return "", nil
	}

	deps := p.io
	deps.imageLoadMaxDecompressed = p.maxDecompressedBytes
	archive, err := deps.extractImageLoadArchive(spool.file, isLibpodImageLoadPath(normalizedPath))
	if err != nil {
		if errors.Is(err, errImageLoadDecompressedTooLarge) {
			return fmt.Sprintf("image load denied: decompressed image archive exceeds %d byte limit", p.maxDecompressedBytes), nil
		}
		if errors.Is(err, errImageLoadOCIUninspectable) {
			return "image load denied: OCI image archive cannot be fully inspected", nil
		}
		return "", fmt.Errorf("inspect image load manifest: %w", err)
	}
	if archive.format == imageLoadArchiveUnknown {
		if !p.allowUntagged {
			return "image load denied: image manifest is not inspectable", nil
		}
	} else {
		if archive.hasUntagged && !p.allowUntagged {
			return "image load denied: untagged images are not allowed", nil
		}
		for _, tag := range archive.references {
			// The untagged spellings are checked before Podman's localhost
			// normalization, not after: "<none>:<none>" would otherwise become
			// "localhost/<none>:<none>", which reads as an ordinary reference,
			// so allow_untagged would never apply on the libpod route and the
			// deny reason would name a registry instead of the real cause.
			if isLibpodImageLoadPath(normalizedPath) && !isUntaggedImageLoadReference(tag) {
				tag = normalizeLibpodImageLoadReference(tag)
			}
			if denyReason := p.denyReasonForTag(tag); denyReason != "" {
				return denyReason, nil
			}
		}
	}

	// The names read above are the ones in manifest.json and index.json. An
	// archive that also carries a legacy `repositories` file and no
	// manifest.json has names nobody read, on the one daemon that loads it
	// that way, so it passes only where no name could have been refused. See
	// imageLoadLegacyRepositoriesFile.
	if archive.legacyNames && !p.imagePolicy.allowAllRegistries && !isLibpodImageLoadPath(normalizedPath) {
		return "image load denied: archive names images in a legacy repositories file that is not inspected", nil
	}

	p.recordImageLoad(r, archive)
	return "", nil
}

// recordImageLoad leaves what this inspection read from the archive on the
// request's metadata, for the owner isolation layer. That layer authorizes
// the names a load assigns, the way it authorizes a retag's target, and the
// names are in the archive this policy has just spooled and parsed. Handing
// them over keeps the two layers on one reading of the archive and off a
// second pass over a body that can be half a gigabyte.
//
// It is called only on the paths that let the load through with its body
// read: a request with no body or an empty one carries no names, and an
// archive in neither format is marked unreadable, because allow_untagged
// admits it without anyone having read a name out of it. A request with no
// metadata on its context (a caller outside the middleware chain) records
// nothing.
//
// Under ownership it also records the owner label of every image config the
// archive carries, which is the one label a client must not choose. See
// logging.ImageLoadRecord.OwnerLabels.
func (p imageLoadPolicy) recordImageLoad(r *http.Request, archive imageLoadArchiveInspection) {
	meta := logging.Meta(r.Context())
	if meta == nil {
		return
	}
	record := &logging.ImageLoadRecord{
		References:  archive.references,
		Unreadable:  archive.format == imageLoadArchiveUnknown,
		LegacyNames: archive.legacyNames,
	}
	if p.ownerLabelKey != "" {
		record.OwnerLabelKey = p.ownerLabelKey
		record.OwnerLabels, record.ConfigsUnreadable = imageLoadOwnerLabels(archive, p.ownerLabelKey)
	}
	meta.ImageLoad = record
}

// imageLoadOwnerLabels reads the value of labelKey out of each image config
// the archive carries. A config that is missing, over the retention bounds, or
// not a config object makes the whole read unreadable, and the ownership layer
// refuses on that. An image with no such label, or an empty one, adds nothing:
// owner isolation treats it as unowned.
func imageLoadOwnerLabels(archive imageLoadArchiveInspection, labelKey string) ([]string, bool) {
	if archive.configsUnreadable {
		return nil, true
	}
	var values []string
	for _, body := range archive.configs {
		var config struct {
			Config struct {
				Labels map[string]string `json:"Labels"`
			} `json:"config"`
			ContainerConfig struct {
				Labels map[string]string `json:"Labels"`
			} `json:"container_config"`
		}
		if err := json.Unmarshal(body, &config); err != nil {
			return nil, true
		}
		// The ownership layer reads an image's labels from its inspect, which
		// falls back to container_config when config carries none
		// (dockerresource.DecodeLabels), so this reads them the same way.
		labels := config.Config.Labels
		if len(labels) == 0 {
			labels = config.ContainerConfig.Labels
		}
		if value := labels[labelKey]; value != "" {
			values = append(values, value)
		}
	}
	return values, false
}

func (p imageLoadPolicy) allowsAnyImageLoad() bool {
	return p.allowUntagged || p.imagePolicy.allowAllRegistries || p.imagePolicy.allowOfficial || len(p.imagePolicy.allowedRegistries) > 0
}

func (p imageLoadPolicy) denyReasonForTag(tag string) string {
	trimmed := strings.TrimSpace(tag)
	if isUntaggedImageLoadReference(trimmed) {
		if p.allowUntagged {
			return ""
		}
		return "image load denied: untagged images are not allowed"
	}
	if _, ok := parseImageReference(trimmed); !ok {
		return fmt.Sprintf("image load denied: image reference %q could not be inspected", trimmed)
	}
	return p.imagePolicy.denyReasonForReference(trimmed, "image load")
}

type imageLoadManifestEntry struct {
	RepoTags []string `json:"RepoTags"`
}

type imageLoadArchiveFormat uint8

const (
	imageLoadArchiveUnknown imageLoadArchiveFormat = iota
	imageLoadArchiveDocker
	imageLoadArchiveOCI
)

const ociImageRefNameAnnotation = "org.opencontainers.image.ref.name"
const containerdImageNameAnnotation = "io.containerd.image.name"

// imageLoadLegacyRepositoriesFile is the file a pre-1.10 `docker save` names
// its images in: {"repo": {"tag": "<image directory>"}} at the archive root,
// beside one directory per image holding `json` and `layer.tar`.
//
// Every archive since carries manifest.json, and a daemon that finds one reads
// its names from there. moby's classic image store, up to 28.x, still falls
// back to the old layout when manifest.json is absent (image/tarexport/load.go,
// legacyLoad), and it does so whatever else is in the archive: an index.json
// and an OCI layout beside the file change nothing, because that store never
// reads them. So an archive with an index.json, a `repositories` file and no
// manifest.json reads as an OCI archive here and loads under the file's names
// there. moby 29.0 removed the fallback, a containerd-store dockerd imports
// through containerd, which has never had it, and Podman reads manifest.json
// or index.json and nothing else.
//
// This inspector does not parse the file. It notes that the archive has one
// and no manifest.json (imageLoadArchiveInspection.legacyNames), and inspect
// refuses the archive on the Docker-compatible route unless every registry is
// allowed, since an unread name could be on any of them. Owner isolation
// refuses it there outright. See logging.ImageLoadRecord.
const imageLoadLegacyRepositoriesFile = "repositories"

type imageLoadArchiveInspection struct {
	format      imageLoadArchiveFormat
	references  []string
	hasUntagged bool
	// legacyNames reports a top-level `repositories` entry in an archive with
	// no manifest.json. See imageLoadLegacyRepositoriesFile.
	legacyNames bool
	// configs are the image config blobs the archive's manifests reference,
	// and configsUnreadable reports one that could not be read. See
	// collectImageLoadConfigs.
	configs           [][]byte
	configsUnreadable bool
}

// The schema versions are int64, as the engines decode them on a 64-bit host.
// An int on a 32-bit build failed to decode a value past its range, which
// parseImageLoadArchiveFormats and collectOCIIndex read as an index the daemon
// can't read either, so neither the OCI names nor the OCI configs were checked.
type imageLoadOCIIndex struct {
	SchemaVersion int64                         `json:"schemaVersion"`
	Manifests     []imageLoadOCIIndexDescriptor `json:"manifests"`
}

type imageLoadOCIIndexDescriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	URLs        []string          `json:"urls"`
	Annotations map[string]string `json:"annotations"`
}

type imageLoadOCIManifest struct {
	SchemaVersion int64                         `json:"schemaVersion"`
	Config        imageLoadOCIIndexDescriptor   `json:"config"`
	Layers        []imageLoadOCIIndexDescriptor `json:"layers"`
}

type imageLoadArchiveControlFiles struct {
	dockerManifest  []byte
	ociIndex        []byte
	ociLayout       []byte
	seenDocker      bool
	seenOCIIndex    bool
	seenOCILayout   bool
	ociBlobs        map[string]imageLoadOCIBlob
	ociMetadata     int64
	ociLogicalBytes int64
	ociContentErr   error

	// seenLegacyRepositories is set by an entry of any type at the path
	// imageLoadLegacyRepositoriesFile names. Its content is not read.
	seenLegacyRepositories bool

	// configFiles holds the bodies of the archive's .json entries, which is
	// where a Docker archive keeps an image config. A nil body is an entry
	// that was not retained. configFilesOverflow is set when entries past the
	// bound were dropped, after which no config lookup is trusted.
	configFiles         map[string][]byte
	configFilesBytes    int64
	configFilesOverflow bool
}

type imageLoadOCIBlob struct {
	size        int64
	digestMatch bool
	body        []byte
}

// extractImageLoadArchive classifies and reads policy-relevant references
// from Docker and OCI archives. Docker's /images/load accepts both a raw tar
// and a gzip-compressed tar, so probe gzip first and fall back to a plain tar
// walk only when the body is not gzip-compressed.
func (io_ ioDeps) extractImageLoadArchive(file *os.File, preferOCI bool) (imageLoadArchiveInspection, error) {
	if archive, compressed, err := io_.extractImageLoadArchiveFromGzip(file, preferOCI); compressed || err != nil {
		return archive, err
	}
	if err := io_.SeekToStart(file); err != nil {
		return imageLoadArchiveInspection{}, fmt.Errorf("rewind image load body: %w", err)
	}
	return io_.extractImageLoadArchiveFromTar(tar.NewReader(file), preferOCI)
}

// extractImageLoadArchiveFromGzip decompresses a gzip-wrapped tar through a
// loud, decompressed-byte-bounded reader (gzip-bomb guard) and walks its
// format control files. A non-gzip header returns compressed=false so the
// caller rewinds and reads the body as a plain tar.
func (io_ ioDeps) extractImageLoadArchiveFromGzip(file *os.File, preferOCI bool) (imageLoadArchiveInspection, bool, error) {
	gzr, err := gzip.NewReader(file)
	if err != nil {
		if errors.Is(err, gzip.ErrHeader) {
			return imageLoadArchiveInspection{}, false, nil
		}
		return imageLoadArchiveInspection{}, false, fmt.Errorf("create gzip reader: %w", err)
	}

	limited := &limitedReader{r: gzr, remaining: io_.imageLoadDecompressedLimit(), tooLarge: errImageLoadDecompressedTooLarge}
	archive, err := io_.extractImageLoadArchiveFromTar(tar.NewReader(limited), preferOCI)
	if err == nil {
		if drainErr := io_.DrainReader(limited); drainErr != nil {
			err = fmt.Errorf("drain gzip stream: %w", drainErr)
		}
	}
	if closeErr := io_.CloseReadCloser(gzr); err == nil && closeErr != nil {
		err = fmt.Errorf("close gzip reader: %w", closeErr)
	}
	if errors.Is(err, errImageLoadDecompressedTooLarge) {
		// Surface the sentinel unwrapped so inspect maps it to a clean 403 deny
		// rather than a 500.
		return imageLoadArchiveInspection{}, true, errImageLoadDecompressedTooLarge
	}
	return archive, true, err
}

func (io_ ioDeps) extractImageLoadArchiveFromTar(tr *tar.Reader, preferOCI bool) (imageLoadArchiveInspection, error) {
	var controls imageLoadArchiveControlFiles

	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return parseImageLoadArchiveControlFiles(controls, preferOCI)
		}
		if err != nil {
			return imageLoadArchiveInspection{}, fmt.Errorf("read tar entry: %w", err)
		}
		name := normalizeImageLoadArchivePath(header.Name)
		if name == ".." || strings.HasPrefix(name, "../") {
			return imageLoadArchiveInspection{}, fmt.Errorf("image archive entry %q escapes archive root", header.Name)
		}
		if header.Typeflag != tar.TypeReg && isImageLoadConfigFilePath(name) {
			// A link, device, directory or any other non-regular entry at a
			// config path carries no body, and a regular entry before it must
			// not be read as the file the archive ends up with. The daemon
			// applies entries in order, so the later one wins.
			io_.discardImageLoadConfigFile(&controls, name)
		}
		if header.Typeflag == tar.TypeSymlink || header.Typeflag == tar.TypeLink {
			if name == "manifest.json" {
				return imageLoadArchiveInspection{}, fmt.Errorf("image archive control file %s is not a regular file", name)
			}
			if header.Typeflag == tar.TypeSymlink && imageLoadLayerLinkName.MatchString(header.Name) && imageLoadLayerLinkTarget.MatchString(header.Linkname) {
				continue
			}
			if controls.ociContentErr == nil {
				controls.ociContentErr = fmt.Errorf("%w: archive link entry %q", errImageLoadOCIUninspectable, header.Name)
			}
			continue
		}
		if name == imageLoadLegacyRepositoriesFile {
			controls.seenLegacyRepositories = true
			continue
		}
		if header.Typeflag == tar.TypeReg && isImageLoadConfigFilePath(name) {
			if err := io_.retainImageLoadConfigFile(&controls, name, header, tr); err != nil {
				return imageLoadArchiveInspection{}, err
			}
			continue
		}
		if isImageLoadOCIBlobPath(name) {
			if controls.ociContentErr == nil {
				controls.ociContentErr = io_.recordImageLoadOCIBlob(&controls, name, header, tr)
				if errors.Is(controls.ociContentErr, errImageLoadDecompressedTooLarge) {
					return imageLoadArchiveInspection{}, errImageLoadDecompressedTooLarge
				}
			}
			continue
		}
		if name != "manifest.json" && name != "index.json" && name != "oci-layout" {
			continue
		}
		if header.Typeflag != tar.TypeReg {
			return imageLoadArchiveInspection{}, fmt.Errorf("image archive control file %s is not a regular file", name)
		}

		body, err := io_.ReadAllLimited(tr, maxImageLoadManifestBytes+1)
		if err != nil {
			return imageLoadArchiveInspection{}, fmt.Errorf("read %s: %w", name, err)
		}
		if len(body) > maxImageLoadManifestBytes {
			return imageLoadArchiveInspection{}, fmt.Errorf("%s exceeds %d byte limit", name, maxImageLoadManifestBytes)
		}

		switch name {
		case "manifest.json":
			if controls.seenDocker {
				return imageLoadArchiveInspection{}, errors.New("image archive contains duplicate manifest.json control files")
			}
			controls.seenDocker = true
			controls.dockerManifest = body
		case "index.json":
			if controls.seenOCIIndex {
				return imageLoadArchiveInspection{}, errors.New("image archive contains duplicate index.json control files")
			}
			controls.seenOCIIndex = true
			controls.ociIndex = body
		case "oci-layout":
			if controls.seenOCILayout {
				return imageLoadArchiveInspection{}, errors.New("image archive contains duplicate oci-layout control files")
			}
			controls.seenOCILayout = true
			controls.ociLayout = body
		}
	}
}

// isImageLoadConfigFilePath reports whether name is a path
// retainImageLoadConfigFile keeps the body of: a .json entry that is not a
// control file.
func isImageLoadConfigFilePath(name string) bool {
	return strings.HasSuffix(name, ".json") && name != "manifest.json" && name != "index.json" && !isImageLoadOCIBlobPath(name)
}

// discardImageLoadConfigFile marks a config path as not retained, which is
// how a later lookup of it fails closed. It is what a non-regular entry at the
// path does to a copy kept from an earlier regular one, and to a path that
// was never retained.
func (io_ ioDeps) discardImageLoadConfigFile(controls *imageLoadArchiveControlFiles, name string) {
	if controls.configFilesOverflow {
		return
	}
	if controls.configFiles == nil {
		controls.configFiles = make(map[string][]byte)
	}
	previous, seen := controls.configFiles[name]
	if !seen && len(controls.configFiles) >= maxImageLoadConfigFiles {
		controls.configFilesOverflow = true
		return
	}
	controls.configFilesBytes -= int64(len(previous))
	controls.configFiles[name] = nil
}

// retainImageLoadConfigFile keeps the body of a .json entry for the
// owner-label read, within the same per-entry and aggregate bounds the OCI
// metadata blobs get. An entry past a bound is remembered as not retained, so
// a later lookup of it fails closed instead of reading a stale earlier copy of
// the same path.
func (io_ ioDeps) retainImageLoadConfigFile(controls *imageLoadArchiveControlFiles, name string, header *tar.Header, reader io.Reader) error {
	if controls.configFilesOverflow {
		return nil
	}
	if controls.configFiles == nil {
		controls.configFiles = make(map[string][]byte)
	}
	previous, seen := controls.configFiles[name]
	if !seen && len(controls.configFiles) >= maxImageLoadConfigFiles {
		controls.configFilesOverflow = true
		return nil
	}
	if header.Size < 0 || header.Size > maxImageLoadManifestBytes || controls.configFilesBytes-int64(len(previous))+header.Size > maxImageLoadOCIMetadataBytes {
		controls.configFilesBytes -= int64(len(previous))
		controls.configFiles[name] = nil
		return nil
	}
	body, err := io_.ReadAllLimited(reader, maxImageLoadManifestBytes+1)
	if err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	controls.configFilesBytes += int64(len(body)) - int64(len(previous))
	controls.configFiles[name] = body
	return nil
}

func (io_ ioDeps) recordImageLoadOCIBlob(controls *imageLoadArchiveControlFiles, name string, header *tar.Header, reader io.Reader) error {
	if header.Typeflag != tar.TypeReg {
		return fmt.Errorf("%w: OCI image archive blob %s is not a regular file", errImageLoadOCIUninspectable, name)
	}
	if controls.ociBlobs == nil {
		controls.ociBlobs = make(map[string]imageLoadOCIBlob)
	}
	if _, exists := controls.ociBlobs[name]; exists {
		return fmt.Errorf("%w: OCI image archive contains duplicate blob path %s", errImageLoadOCIUninspectable, name)
	}
	if len(controls.ociBlobs) >= maxImageLoadOCITrackedBlobs {
		return fmt.Errorf("%w: OCI image archive exceeds %d tracked blob limit", errImageLoadOCIUninspectable, maxImageLoadOCITrackedBlobs)
	}

	digestHex, hasher, digestSize, ok := imageLoadOCIBlobHasher(name)
	if !ok {
		return fmt.Errorf("%w: OCI image archive uses unsupported blob path %s", errImageLoadOCIUninspectable, name)
	}
	// tar.Reader exposes the logical size, including synthesized sparse holes.
	// Reject before reading so hashing cannot expand a compact sparse archive.
	if header.Size < 0 || header.Size > io_.imageLoadDecompressedLimit()-controls.ociLogicalBytes {
		return errImageLoadDecompressedTooLarge
	}
	controls.ociLogicalBytes += header.Size
	var body bytes.Buffer
	writer := io.Writer(hasher)
	retainBody := header.Size >= 0 && header.Size <= maxImageLoadManifestBytes && controls.ociMetadata+header.Size <= maxImageLoadOCIMetadataBytes
	if retainBody {
		writer = io.MultiWriter(hasher, &body)
	}
	size, err := io.Copy(writer, reader)
	if err != nil {
		return fmt.Errorf("read OCI image archive blob %s: %w", name, err)
	}
	blob := imageLoadOCIBlob{
		size:        size,
		digestMatch: len(digestHex) == digestSize*2 && isLowerHex(digestHex) && fmt.Sprintf("%x", hasher.Sum(nil)) == digestHex,
	}
	if retainBody {
		blob.body = body.Bytes()
		controls.ociMetadata += int64(len(blob.body))
	}
	controls.ociBlobs[name] = blob
	return nil
}

func isImageLoadOCIBlobPath(name string) bool {
	for _, prefix := range []string{"blobs/sha256/", "blobs/sha384/", "blobs/sha512/"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func imageLoadOCIBlobHasher(name string) (string, hash.Hash, int, bool) {
	for _, candidate := range []struct {
		prefix string
		new    func() hash.Hash
		size   int
	}{
		{prefix: "blobs/sha256/", new: sha256.New, size: sha256.Size},
		{prefix: "blobs/sha384/", new: sha512.New384, size: sha512.Size384},
		{prefix: "blobs/sha512/", new: sha512.New, size: sha512.Size},
	} {
		if strings.HasPrefix(name, candidate.prefix) {
			return strings.TrimPrefix(name, candidate.prefix), candidate.new(), candidate.size, true
		}
	}
	return "", nil, 0, false
}

// parseImageLoadArchiveControlFiles reads the archive's names out of the
// control files the tar walk collected, and notes whether a daemon could take
// names from a file that walk did not read.
func parseImageLoadArchiveControlFiles(controls imageLoadArchiveControlFiles, preferOCI bool) (imageLoadArchiveInspection, error) {
	archive, err := parseImageLoadArchiveFormats(controls, preferOCI)
	if err != nil {
		return archive, err
	}
	archive.legacyNames = controls.seenLegacyRepositories && !controls.seenDocker
	if archive.format != imageLoadArchiveUnknown {
		archive.configs, archive.configsUnreadable = collectImageLoadConfigs(controls)
	}
	return archive, nil
}

// collectImageLoadConfigs gathers the image config every manifest in the
// archive points at: manifest.json's Config for a Docker archive, and the
// config of every manifest reachable from index.json for an OCI one. An
// archive carrying both is read as both, since either can be the one the
// daemon loads. It reports unreadable when a config the archive references
// cannot be read, is past the retention bounds, or the archive references more
// than maxImageLoadConfigs of them.
//
// An OCI descriptor whose blob is not in the archive is unreadable too. A
// containerd-store save lists the platforms it holds no content for, and
// nothing here can say what their configs carry.
func collectImageLoadConfigs(controls imageLoadArchiveControlFiles) ([][]byte, bool) {
	c := imageLoadConfigCollector{controls: controls, seen: map[string]struct{}{}, visited: map[string]struct{}{}}
	if controls.seenDocker {
		c.collectDocker()
	}
	if controls.seenOCIIndex && !c.unreadable {
		c.collectOCIIndex()
	}
	if c.unreadable {
		return nil, true
	}
	return c.configs, false
}

type imageLoadConfigCollector struct {
	controls   imageLoadArchiveControlFiles
	configs    [][]byte
	seen       map[string]struct{}
	visited    map[string]struct{}
	visits     int
	unreadable bool
}

func (c *imageLoadConfigCollector) add(key string, body []byte) {
	if _, dup := c.seen[key]; dup {
		return
	}
	if len(c.configs) >= maxImageLoadConfigs || body == nil {
		c.unreadable = true
		return
	}
	c.seen[key] = struct{}{}
	c.configs = append(c.configs, body)
}

func (c *imageLoadConfigCollector) collectDocker() {
	var manifest []struct {
		Config string `json:"Config"`
	}
	if err := json.Unmarshal(c.controls.dockerManifest, &manifest); err != nil {
		c.unreadable = true
		return
	}
	for _, entry := range manifest {
		name := normalizeImageLoadArchivePath(entry.Config)
		if name == "" || c.controls.configFilesOverflow {
			c.unreadable = true
			return
		}
		body, ok := c.controls.configFiles[name]
		if !ok {
			blob, found := c.controls.ociBlobs[name]
			body, ok = blob.body, found
		}
		if !ok || body == nil {
			c.unreadable = true
			return
		}
		c.add(name, body)
		if c.unreadable {
			return
		}
	}
}

func (c *imageLoadConfigCollector) collectOCIIndex() {
	var index imageLoadOCIIndex
	if err := json.Unmarshal(c.controls.ociIndex, &index); err != nil {
		// A Docker half beside an index the daemon cannot decode loads through
		// the Docker half, which was read above.
		c.unreadable = !c.controls.seenDocker
		return
	}
	for _, descriptor := range index.Manifests {
		c.walk(descriptor, 0)
		if c.unreadable {
			return
		}
	}
}

func (c *imageLoadConfigCollector) walk(descriptor imageLoadOCIIndexDescriptor, depth int) {
	if c.visits++; c.visits > maxImageLoadOCIDescriptorVisits || depth > 16 {
		c.unreadable = true
		return
	}
	if _, done := c.visited[descriptor.Digest]; done {
		return
	}
	c.visited[descriptor.Digest] = struct{}{}
	path, _, _, ok := imageLoadOCIDigestDetails(descriptor.Digest)
	if !ok {
		c.unreadable = true
		return
	}
	blob, present := c.controls.ociBlobs[path]
	if !present || !blob.digestMatch || blob.body == nil {
		c.unreadable = true
		return
	}
	var node struct {
		Manifests []imageLoadOCIIndexDescriptor `json:"manifests"`
		Config    *imageLoadOCIIndexDescriptor  `json:"config"`
	}
	if err := json.Unmarshal(blob.body, &node); err != nil {
		c.unreadable = true
		return
	}
	switch {
	case node.Manifests != nil && node.Config != nil:
		c.unreadable = true
		return
	case node.Manifests != nil:
		for _, child := range node.Manifests {
			c.walk(child, depth+1)
			if c.unreadable {
				return
			}
		}
	case node.Config != nil:
		configPath, _, _, ok := imageLoadOCIDigestDetails(node.Config.Digest)
		if !ok {
			c.unreadable = true
			return
		}
		config, present := c.controls.ociBlobs[configPath]
		if !present || !config.digestMatch {
			c.unreadable = true
			return
		}
		c.add(configPath, config.body)
	default:
		c.unreadable = true
	}
}

func parseImageLoadArchiveFormats(controls imageLoadArchiveControlFiles, preferOCI bool) (imageLoadArchiveInspection, error) {
	// The daemon extracts the complete outer tar before deciding which image
	// format it contains. A link can synthesize or replace OCI controls through
	// an aliased parent even when this streaming parser never saw those controls
	// at their final spelling, so no format fallback is safe once extraction
	// equivalence is uncertain.
	if controls.ociContentErr != nil {
		return imageLoadArchiveInspection{}, controls.ociContentErr
	}
	hasOCIControl := controls.seenOCIIndex
	if !hasOCIControl {
		if controls.seenDocker {
			return parseDockerImageLoadManifest(controls.dockerManifest)
		}
		return imageLoadArchiveInspection{format: imageLoadArchiveUnknown}, nil
	}

	if !controls.seenDocker {
		return parseOCIImageLoadManifest(controls)
	}

	// Podman tries OCI before Docker but can abandon an OCI candidate after
	// metadata inspection, while parsing its config or applying a layer. The
	// proxy cannot prove those later import steps will succeed. A mixed archive
	// is therefore safe only when both complete reference sets are inspectable
	// and satisfy policy, regardless of endpoint format preference.
	ociArchive, ociErr := parseOCIImageLoadManifest(controls)
	if ociErr != nil {
		if errors.Is(ociErr, errImageLoadOCIUninspectable) {
			return imageLoadArchiveInspection{}, ociErr
		}
		if !errors.Is(ociErr, errImageLoadOCIPreNameFailure) {
			return imageLoadArchiveInspection{}, fmt.Errorf("mixed image archive OCI archive invalid: %w", ociErr)
		}
		// The OCI half failed where the daemon fails it too, before any single
		// OCI image is selected, so the archive loads through its Docker half.
		// `docker save a:1 b:2` on Docker 25+'s containerd store writes exactly
		// this shape: a two-manifest index.json beside the compatibility
		// manifest.json. Denying it would refuse an ordinary multi-image save
		// that every supported daemon imports from manifest.json.
		dockerFallback, dockerErr := parseDockerImageLoadManifest(controls.dockerManifest)
		if dockerErr != nil {
			return imageLoadArchiveInspection{}, fmt.Errorf("mixed image archive Docker archive invalid: %w", dockerErr)
		}
		// A multi-manifest index still names images on a containerd-store
		// dockerd, which imports every descriptor in it, so those names are
		// checked alongside the Docker repo tags rather than dropped. Only a
		// missing or undecodable index carries nothing to check.
		var multiImage *imageLoadOCIMultiImageError
		if errors.As(ociErr, &multiImage) {
			dockerFallback.references = append(dockerFallback.references, multiImage.references...)
			dockerFallback.hasUntagged = dockerFallback.hasUntagged || multiImage.hasUntagged
		}
		return dockerFallback, nil
	}
	dockerArchive, dockerErr := parseDockerImageLoadManifest(controls.dockerManifest)
	if dockerErr != nil {
		return imageLoadArchiveInspection{}, fmt.Errorf("mixed image archive Docker archive invalid: %w", dockerErr)
	}

	archive := dockerArchive
	other := ociArchive
	if preferOCI {
		archive, other = ociArchive, dockerArchive
	}
	archive.references = append(archive.references, other.references...)
	archive.hasUntagged = archive.hasUntagged || other.hasUntagged
	return archive, nil
}

func parseDockerImageLoadManifest(body []byte) (imageLoadArchiveInspection, error) {
	var manifest []imageLoadManifestEntry
	if err := json.Unmarshal(body, &manifest); err != nil {
		return imageLoadArchiveInspection{}, fmt.Errorf("decode manifest.json: %w", err)
	}

	archive := imageLoadArchiveInspection{format: imageLoadArchiveDocker}
	for _, entry := range manifest {
		if len(entry.RepoTags) == 0 {
			archive.hasUntagged = true
		}
		archive.references = append(archive.references, entry.RepoTags...)
	}
	if len(manifest) == 0 {
		archive.hasUntagged = true
	}
	return archive, nil
}

func parseOCIImageLoadManifest(controls imageLoadArchiveControlFiles) (imageLoadArchiveInspection, error) {
	if !controls.seenOCIIndex {
		return imageLoadArchiveInspection{}, fmt.Errorf("%w: malformed OCI image archive requires index.json", errImageLoadOCIPreNameFailure)
	}

	var rawIndex map[string]json.RawMessage
	if err := json.Unmarshal(controls.ociIndex, &rawIndex); err != nil {
		return imageLoadArchiveInspection{}, fmt.Errorf("%w: decode index.json: %w", errImageLoadOCIPreNameFailure, err)
	}
	if _, ok := rawIndex["manifests"]; !ok || string(rawIndex["manifests"]) == "null" {
		return imageLoadArchiveInspection{}, fmt.Errorf("%w: decode index.json: manifests must be an array", errImageLoadOCIPreNameFailure)
	}
	var index imageLoadOCIIndex
	if err := json.Unmarshal(controls.ociIndex, &index); err != nil {
		return imageLoadArchiveInspection{}, fmt.Errorf("%w: decode index.json: %w", errImageLoadOCIPreNameFailure, err)
	}
	if len(index.Manifests) != 1 {
		references, hasUntagged, err := imageLoadOCIIndexReferences(withoutUntaggedAttestations(index.Manifests, controls.ociBlobs))
		if err != nil {
			return imageLoadArchiveInspection{}, err
		}
		return imageLoadArchiveInspection{}, &imageLoadOCIMultiImageError{count: len(index.Manifests), references: references, hasUntagged: hasUntagged}
	}
	referenced, err := validateImageLoadOCIManifestGraphReferences(index.Manifests[0], controls.ociBlobs)
	if err != nil {
		return imageLoadArchiveInspection{}, err
	}
	if !onlyLegacyConfigsUnreferenced(controls, referenced) {
		return imageLoadArchiveInspection{}, fmt.Errorf("%w: archive contains unreferenced blobs", errImageLoadOCIUninspectable)
	}

	references, hasUntagged, err := imageLoadOCIIndexReferences(index.Manifests)
	if err != nil {
		return imageLoadArchiveInspection{}, err
	}
	archive := imageLoadArchiveInspection{format: imageLoadArchiveOCI, references: references, hasUntagged: hasUntagged}
	if len(index.Manifests) == 0 {
		archive.hasUntagged = true
	}
	return archive, nil
}

// onlyLegacyConfigsUnreferenced reports whether every blob outside the OCI graph
// is a pre-1.10 layer config. Docker's classic image store writes one beside
// each layer's blob in every `docker save`, and no daemon reads them back when
// the archive has a manifest.json. One that manifest.json uses is not that.
func onlyLegacyConfigsUnreferenced(controls imageLoadArchiveControlFiles, referenced map[string]struct{}) bool {
	if len(referenced) == len(controls.ociBlobs) {
		return true
	}
	if !controls.seenDocker {
		return false
	}
	var manifest []struct {
		Config string   `json:"Config"`
		Layers []string `json:"Layers"`
	}
	if err := json.Unmarshal(controls.dockerManifest, &manifest); err != nil {
		return false
	}
	used := make(map[string]struct{})
	for _, entry := range manifest {
		for _, name := range append([]string{entry.Config}, entry.Layers...) {
			used[normalizeImageLoadArchivePath(name)] = struct{}{}
		}
	}
	for name, blob := range controls.ociBlobs {
		if _, ok := referenced[name]; ok {
			continue
		}
		if _, ok := used[name]; ok || !isLegacyImageConfigBlob(blob) {
			return false
		}
	}
	return true
}

// isLegacyImageConfigBlob reports a pre-1.10 layer config: an object with a
// 64-digit id and none of the keys that make a blob an image config, a manifest
// or an index. Keys are compared in any case, the way encoding/json reads them.
func isLegacyImageConfigBlob(blob imageLoadOCIBlob) bool {
	if !blob.digestMatch || blob.body == nil {
		return false
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(blob.body, &keys); err != nil {
		return false
	}
	for key := range keys {
		switch strings.ToLower(key) {
		case "rootfs", "history", "schemaversion", "mediatype", "manifests", "layers", "blobs":
			return false
		}
	}
	var id string
	if err := json.Unmarshal(keys["id"], &id); err != nil {
		return false
	}
	return len(id) == sha256.Size*2 && isLowerHex(id)
}

// withoutUntaggedAttestations drops the unnamed attestation entries that
// `docker save --platform` writes beside each image, so they don't count as
// untagged images. An entry is one only by its content: every layer is an
// in-toto statement, which no daemon can run.
func withoutUntaggedAttestations(descriptors []imageLoadOCIIndexDescriptor, blobs map[string]imageLoadOCIBlob) []imageLoadOCIIndexDescriptor {
	return slices.DeleteFunc(slices.Clone(descriptors), func(descriptor imageLoadOCIIndexDescriptor) bool {
		if descriptor.Annotations[containerdImageNameAnnotation] != "" || descriptor.Annotations[ociImageRefNameAnnotation] != "" {
			return false
		}
		body, err := validatedImageLoadOCIBlob(descriptor, blobs, true)
		if err != nil {
			return false
		}
		var node struct {
			Manifests json.RawMessage               `json:"manifests"`
			Layers    []imageLoadOCIIndexDescriptor `json:"layers"`
		}
		if json.Unmarshal(body, &node) != nil || node.Manifests != nil || len(node.Layers) == 0 {
			return false
		}
		return !slices.ContainsFunc(node.Layers, func(layer imageLoadOCIIndexDescriptor) bool {
			return layer.MediaType != "application/vnd.in-toto+json"
		})
	})
}

// imageLoadOCIIndexReferences reads the effective name of every index entry.
// Podman names an OCI-archive load from the containerd annotation first and
// only falls back to the OCI ref-name annotation when it is absent, and a
// containerd-store dockerd reads the same pair in the same order, so the
// policy must inspect that effective name or a second, lower-priority
// annotation can disguise the registry the daemon records. One reader serves
// the single-image path and the multi-image fallback so the precedence cannot
// diverge between them.
func imageLoadOCIIndexReferences(descriptors []imageLoadOCIIndexDescriptor) ([]string, bool, error) {
	var references []string
	hasUntagged := false
	for _, descriptor := range descriptors {
		reference := descriptor.Annotations[containerdImageNameAnnotation]
		if reference == "" {
			reference = descriptor.Annotations[ociImageRefNameAnnotation]
		}
		if reference != strings.TrimSpace(reference) {
			return nil, false, fmt.Errorf("OCI image archive effective name %q is not valid", reference)
		}
		if reference == "" {
			hasUntagged = true
			continue
		}
		// A name that carries a digest has to carry the digest of the
		// manifest it is attached to. A containerd-store dockerd records the
		// name as an image record of its own without comparing the two, so a
		// mismatch is a record no by-digest inspect resolves, and a later load
		// of the same name replaces it unseen.
		if _, digest, ok := strings.Cut(reference, "@"); ok && digest != descriptor.Digest {
			return nil, false, fmt.Errorf("OCI image archive name %q carries a digest that is not its manifest digest %q", reference, descriptor.Digest)
		}
		references = append(references, reference)
	}
	return references, hasUntagged, nil
}

func validateImageLoadOCIManifestGraph(descriptor imageLoadOCIIndexDescriptor, blobs map[string]imageLoadOCIBlob) error {
	_, err := validateImageLoadOCIManifestGraphReferences(descriptor, blobs)
	return err
}

func validateImageLoadOCIManifestGraphReferences(descriptor imageLoadOCIIndexDescriptor, blobs map[string]imageLoadOCIBlob) (map[string]struct{}, error) {
	const ociManifestMediaType = "application/vnd.oci.image.manifest.v1+json"
	const ociIndexMediaType = "application/vnd.oci.image.index.v1+json"
	const dockerManifestMediaType = "application/vnd.docker.distribution.manifest.v2+json"
	const dockerIndexMediaType = "application/vnd.docker.distribution.manifest.list.v2+json"
	referenced := make(map[string]struct{})
	visits := 0
	err := validateImageLoadOCIDescriptor(descriptor, blobs, referenced, map[string]struct{}{}, &visits, 0, ociManifestMediaType, ociIndexMediaType, dockerManifestMediaType, dockerIndexMediaType)
	return referenced, err
}

func validateImageLoadOCIDescriptor(descriptor imageLoadOCIIndexDescriptor, blobs map[string]imageLoadOCIBlob, referenced, ancestors map[string]struct{}, visits *int, depth int, ociManifestMediaType, ociIndexMediaType, dockerManifestMediaType, dockerIndexMediaType string) error {
	(*visits)++
	if *visits > maxImageLoadOCIDescriptorVisits {
		return fmt.Errorf("%w: OCI archive manifest graph exceeds descriptor visit limit %d", errImageLoadOCIUninspectable, maxImageLoadOCIDescriptorVisits)
	}
	if depth > 16 {
		return fmt.Errorf("%w: OCI archive manifest graph exceeds 16 levels", errImageLoadOCIUninspectable)
	}
	if _, exists := ancestors[descriptor.Digest]; exists {
		return fmt.Errorf("OCI archive manifest graph contains a cycle at %q", descriptor.Digest)
	}
	ancestors[descriptor.Digest] = struct{}{}
	defer delete(ancestors, descriptor.Digest)

	mediaType := descriptor.MediaType
	var body []byte
	if mediaType == "" {
		var err error
		body, err = validatedImageLoadOCIReferencedBlob(descriptor, blobs, referenced, true)
		if err != nil {
			return fmt.Errorf("infer OCI descriptor media type: %w", err)
		}
		mediaType, err = inferImageLoadOCIMediaType(body, ociManifestMediaType, ociIndexMediaType, dockerManifestMediaType, dockerIndexMediaType)
		if err != nil {
			return err
		}
	}

	switch mediaType {
	case ociIndexMediaType, dockerIndexMediaType:
		if body == nil {
			var err error
			body, err = validatedImageLoadOCIReferencedBlob(descriptor, blobs, referenced, true)
			if err != nil {
				return fmt.Errorf("validate OCI image index: %w", err)
			}
		}
		var index imageLoadOCIIndex
		if err := json.Unmarshal(body, &index); err != nil {
			return fmt.Errorf("decode OCI image index: %w", err)
		}
		if index.SchemaVersion != 2 || len(index.Manifests) == 0 {
			return fmt.Errorf("decode OCI image index: schemaVersion=%d manifests=%d", index.SchemaVersion, len(index.Manifests))
		}
		present := 0
		for i, child := range index.Manifests {
			// Saving a multi-platform image from Docker's containerd store
			// keeps the whole index and leaves out the platforms the daemon
			// doesn't hold.
			if path, _, _, ok := imageLoadOCIDigestDetails(child.Digest); ok && len(child.URLs) == 0 {
				if _, held := blobs[path]; !held {
					continue
				}
			}
			present++
			if err := validateImageLoadOCIDescriptor(child, blobs, referenced, ancestors, visits, depth+1, ociManifestMediaType, ociIndexMediaType, dockerManifestMediaType, dockerIndexMediaType); err != nil {
				return fmt.Errorf("%w: validate OCI image index member %d: %w", errImageLoadOCIUninspectable, i, err)
			}
		}
		if present == 0 {
			return fmt.Errorf("%w: OCI image index lists no image the archive holds", errImageLoadOCIUninspectable)
		}
		return nil
	case ociManifestMediaType, dockerManifestMediaType:
		// Continue below with the image-manifest-specific graph.
	default:
		return fmt.Errorf("OCI archive top-level mediaType %q is not a supported image manifest", mediaType)
	}
	if body == nil {
		var err error
		body, err = validatedImageLoadOCIReferencedBlob(descriptor, blobs, referenced, true)
		if err != nil {
			return fmt.Errorf("validate OCI image manifest: %w", err)
		}
	}

	var manifest imageLoadOCIManifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		return fmt.Errorf("decode OCI image manifest: %w", err)
	}
	if manifest.SchemaVersion != 2 {
		return fmt.Errorf("decode OCI image manifest: unsupported schemaVersion %d", manifest.SchemaVersion)
	}
	if _, err := validatedImageLoadOCIReferencedBlob(manifest.Config, blobs, referenced, false); err != nil {
		return fmt.Errorf("validate OCI image config: %w", err)
	}
	for i, layer := range manifest.Layers {
		if _, err := validatedImageLoadOCIReferencedBlob(layer, blobs, referenced, false); err != nil {
			return fmt.Errorf("validate OCI image layer %d: %w", i, err)
		}
	}
	return nil
}

func inferImageLoadOCIMediaType(body []byte, ociManifestMediaType, ociIndexMediaType, dockerManifestMediaType, dockerIndexMediaType string) (string, error) {
	var envelope struct {
		MediaType string          `json:"mediaType"`
		Manifests json.RawMessage `json:"manifests"`
		Config    json.RawMessage `json:"config"`
		Layers    json.RawMessage `json:"layers"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return "", fmt.Errorf("infer OCI descriptor media type: %w", err)
	}
	for _, supported := range []string{ociManifestMediaType, ociIndexMediaType, dockerManifestMediaType, dockerIndexMediaType} {
		if envelope.MediaType == supported {
			return supported, nil
		}
	}
	if envelope.Manifests != nil {
		return ociIndexMediaType, nil
	}
	if envelope.Config != nil && envelope.Layers != nil {
		return ociManifestMediaType, nil
	}
	return "", errors.New("OCI archive descriptor media type cannot be inferred")
}

func validatedImageLoadOCIReferencedBlob(descriptor imageLoadOCIIndexDescriptor, blobs map[string]imageLoadOCIBlob, referenced map[string]struct{}, requireBody bool) ([]byte, error) {
	if len(descriptor.URLs) > 0 {
		return nil, fmt.Errorf("%w: OCI image descriptor uses external URLs", errImageLoadOCIUninspectable)
	}
	body, err := validatedImageLoadOCIBlob(descriptor, blobs, requireBody)
	if err != nil {
		return nil, err
	}
	path, _, _, ok := imageLoadOCIDigestDetails(descriptor.Digest)
	if !ok {
		return nil, fmt.Errorf("unsupported or malformed digest %q", descriptor.Digest)
	}
	referenced[path] = struct{}{}
	return body, nil
}

func validatedImageLoadOCIBlob(descriptor imageLoadOCIIndexDescriptor, blobs map[string]imageLoadOCIBlob, requireBody bool) ([]byte, error) {
	path, _, _, ok := imageLoadOCIDigestDetails(descriptor.Digest)
	if !ok {
		return nil, fmt.Errorf("unsupported or malformed digest %q", descriptor.Digest)
	}
	blob, ok := blobs[path]
	if !ok {
		return nil, fmt.Errorf("referenced blob %q is missing", descriptor.Digest)
	}
	if !blob.digestMatch {
		return nil, fmt.Errorf("referenced blob %q does not match its digest", descriptor.Digest)
	}
	if descriptor.Size < 0 || blob.size != descriptor.Size {
		return nil, fmt.Errorf("referenced blob %q has size %d, want %d", descriptor.Digest, blob.size, descriptor.Size)
	}
	if requireBody && blob.body == nil {
		return nil, fmt.Errorf("%w: referenced manifest %q exceeds the inspectable metadata limit", errImageLoadOCIUninspectable, descriptor.Digest)
	}
	return blob.body, nil
}

func imageLoadOCIDigestDetails(digest string) (string, string, int, bool) {
	for _, candidate := range []struct {
		algorithm string
		size      int
	}{
		{algorithm: "sha256", size: sha256.Size},
		{algorithm: "sha384", size: sha512.Size384},
		{algorithm: "sha512", size: sha512.Size},
	} {
		prefix := candidate.algorithm + ":"
		if !strings.HasPrefix(digest, prefix) {
			continue
		}
		hex := strings.TrimPrefix(digest, prefix)
		if len(hex) != candidate.size*2 || !isLowerHex(hex) {
			return "", "", 0, false
		}
		return "blobs/" + candidate.algorithm + "/" + hex, hex, candidate.size, true
	}
	return "", "", 0, false
}

func isLowerHex(value string) bool {
	for index := range len(value) {
		if (value[index] < '0' || value[index] > '9') && (value[index] < 'a' || value[index] > 'f') {
			return false
		}
	}
	return true
}

// This compatibility helper keeps the focused parser tests and mutation tests
// expressed in terms of Docker manifest RepoTags while production uses the
// format-aware archive result above.
func (io_ ioDeps) extractImageLoadRepoTagsFromTar(tr *tar.Reader) ([]string, bool, error) {
	archive, err := io_.extractImageLoadArchiveFromTar(tr, false)
	return archive.references, archive.format == imageLoadArchiveDocker, err
}

// isUntaggedImageLoadReference reports the two spellings a Docker archive
// manifest uses for an image entry that carries no usable repo tag: an empty
// value and Docker's "<none>:<none>" placeholder.
func isUntaggedImageLoadReference(value string) bool {
	trimmed := strings.TrimSpace(value)
	return trimmed == "" || trimmed == "<none>:<none>"
}

func normalizeLibpodImageLoadReference(value string) string {
	reference := strings.TrimSpace(value)
	first, _, hasSlash := strings.Cut(reference, "/")
	if !hasSlash || !looksLikeRegistryComponent(first) {
		return "localhost/" + reference
	}
	return reference
}

func normalizeImageLoadArchivePath(value string) string {
	if value == "" {
		return ""
	}
	// Podman's OCI archive extraction runs filepath.Clean over every tar
	// header before writing it. Use slash-path Clean here because tar names
	// are slash-separated on every platform, so spellings such as
	// ./index.json and metadata/../index.json collide exactly as they do in
	// the daemon instead of letting a later control file replace the one we
	// inspected.
	cleaned := strings.TrimPrefix(path.Clean(value), "/")
	if cleaned == "" || cleaned == "." {
		return ""
	}
	return cleaned
}
