package filter

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// Survivors from the 2026-12-05 gremlins run (tree 99257dd), re-applied by
// hand to dev/v3.5 and killed here. The ones that cannot change behavior are
// recorded in the "equivalent mutants" block at the bottom of this file.

// The image load policy keeps an injected temp-file factory and only falls
// back to the real one when none is set. image_load.go `== nil` negated.
func TestImageLoadPolicyUsesInjectedTempFile(t *testing.T) {
	sentinel := errors.New("create temp failed")
	policy := newImageLoadPolicy(ImageLoadOptions{AllowUntagged: true})
	calls := 0
	policy.io.CreateTempFile = func(string, string) (*os.File, error) {
		calls++
		return nil, sentinel
	}
	req := httptest.NewRequest(http.MethodPost, "/images/load", strings.NewReader("not empty"))
	_, err := policy.inspect(nil, req, "/images/load")
	if !errors.Is(err, sentinel) {
		t.Fatalf("inspect() error = %v, want the injected temp-file error", err)
	}
	if calls != 1 {
		t.Fatalf("injected CreateTempFile calls = %d, want 1", calls)
	}
}

// Same contract for the libpod image import body spool. image_pull.go `== nil`
// negated.
func TestLibpodImageImportUsesInjectedTempFile(t *testing.T) {
	sentinel := errors.New("create temp failed")
	policy := newImagePullPolicy(ImagePullOptions{AllowImports: true})
	calls := 0
	policy.io.CreateTempFile = func(string, string) (*os.File, error) {
		calls++
		return nil, sentinel
	}
	req := httptest.NewRequest(http.MethodPost, "/libpod/images/import", strings.NewReader("not empty"))
	_, err := policy.inspectLibpodImport(nil, req, "/libpod/images/import")
	if !errors.Is(err, sentinel) {
		t.Fatalf("inspectLibpodImport() error = %v, want the injected temp-file error", err)
	}
	if calls != 1 {
		t.Fatalf("injected CreateTempFile calls = %d, want 1", calls)
	}
}

// parsePushDestination refuses control characters, space and DEL up front, so
// a transport-shaped value carrying one is "invalid", not a transport. Each
// case reaches the transport check if the byte loop lets the byte through.
// image_push.go:394 loop skipped, :396 `c <= ' '` and `c >= 0x7f` boundaries.
func TestParsePushDestinationRefusesUnsafeBytesBeforeTransportCheck(t *testing.T) {
	tests := []struct {
		name  string
		value string
	}{
		{"space", "oci:a b"},
		{"control byte", "oci:a\x01b"},
		{"newline", "oci:a\nb"},
		{"del", "oci:a\x7fb"},
		{"backslash", "oci:a\\b"},
		{"percent", "oci:a%b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parsePushDestination(tt.value, false)
			if got.problem != pushDestinationInvalid {
				t.Fatalf("parsePushDestination(%q).problem = %d, want invalid (%d)", tt.value, got.problem, pushDestinationInvalid)
			}
		})
	}
	// A clean value with the same shape is still a transport, so the cases
	// above are not passing just because "oci:" is refused for another reason.
	if got := parsePushDestination("oci:ab", false); got.problem != pushDestinationTransport || got.transport != "oci" {
		t.Fatalf("parsePushDestination(%q) = %+v, want a transport problem naming oci", "oci:ab", got)
	}
}

// A colon at the very start of the first path component is a transport shape
// with an empty name, not a plain invalid reference. image_push.go:410
// `IndexByte(head, ':') >= 0`.
func TestParsePushDestinationEmptyTransportName(t *testing.T) {
	got := parsePushDestination(":abc/repo", false)
	if got.problem != pushDestinationTransport || got.transport != "" {
		t.Fatalf("parsePushDestination(%q) = %+v, want a transport problem with an empty transport", ":abc/repo", got)
	}
}

// image_push.go:461 loop skipped.
func TestAllASCIIDigits(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"", false},
		{"0", true},
		{"5000", true},
		{"12a", false},
		{"a12", false},
		{"1 2", false},
	}
	for _, tt := range tests {
		if got := allASCIIDigits(tt.in); got != tt.want {
			t.Errorf("allASCIIDigits(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

// {name} in /libpod/manifests/{name}/registry/{destination} may be empty, which
// leaves "/registry/" at offset 0 of the remainder. That is still a valid
// split and the destination must be returned for the allowlist to judge.
// image_push.go:334 `first < 0 || last < 0` boundaries.
func TestRawManifestRegistryDestinationsAtOffsetZero(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/libpod/manifests//registry/quay.io/team/app", nil)
	dests, ok := rawManifestRegistryDestinations(req)
	if !ok {
		t.Fatal("rawManifestRegistryDestinations() ok = false, want true for an empty manifest name")
	}
	if len(dests) != 1 || dests[0] != "quay.io/team/app" {
		t.Fatalf("rawManifestRegistryDestinations() = %q, want [quay.io/team/app]", dests)
	}
}

// A zero ContentLength on a non-nil body is a fixed length of zero, not an
// unknown one, so a body that fits the allowance is not refused for its
// framing. container_start.go:102 `ContentLength >= 0`.
func TestContainerStartZeroContentLengthShortBodyIsAllowed(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/containers/abc/start", io.NopCloser(strings.NewReader("{}")))
	req.ContentLength = 0
	reason, err := newContainerStartPolicy().inspect(nil, req, "/containers/abc/start")
	if err != nil || reason != "" {
		t.Fatalf("inspect() = %q, %v, want no opinion for a short body with ContentLength 0", reason, err)
	}
}

// A decode target holding exactly the reuse cap of annotations is still worth
// recycling; one past it is dropped. container_create_types.go:424.
func TestOversizedForReuseAnnotationsBoundary(t *testing.T) {
	at := &containerCreateRequest{HostConfig: containerCreateHostConfig{Annotations: makeStringMap(containerCreateReuseCap)}}
	if at.oversizedForReuse() {
		t.Fatal("oversizedForReuse() = true at the annotations cap, want false")
	}
	over := &containerCreateRequest{HostConfig: containerCreateHostConfig{Annotations: makeStringMap(containerCreateReuseCap + 1)}}
	if !over.oversizedForReuse() {
		t.Fatal("oversizedForReuse() = false past the annotations cap, want true")
	}
}

// ---------------------------------------------------------------------------
// Equivalent mutants (unkillable), each checked by hand-applying it to
// dev/v3.5 and running ./internal/filter:
//
// image_push.go:84 CONDITIONALS_BOUNDARY (len(opts.RegistryAliases) > 0):
//   With >= an empty alias set makes an empty map instead of leaving it nil.
//   The only reader is a map lookup, which answers the same on both.
//
// image_push.go:186 CONDITIONALS_BOUNDARY (len(value) > imagePushReasonMaxLen):
//   At exactly the limit value[:limit] is value itself.
//
// image_push.go:406 CONDITIONALS_BOUNDARY (IndexByte(s, '/') >= 0):
//   The mutant only differs for a leading "/". Original: head is "" with no
//   colon. Mutant: head is the whole string with hasSlash false, whose
//   transport test needs either a transport name (a leading "/" is not one) or
//   hasSlash, so it also finds nothing.
//
// image_push.go:419 CONDITIONALS_BOUNDARY (IndexByte(name, '@') >= 0):
//   Differs only for a leading "@". Original rejects the empty name. Mutant
//   keeps "@..." as the name, which no domain or path component pattern
//   accepts, so it is rejected as invalid too.
//
// image_load.go:616 CONDITIONALS_BOUNDARY (header.Size >= 0, retainBody):
//   A zero-size blob retained or not leaves blob.body nil (an empty
//   bytes.Buffer yields a nil slice) and adds 0 to ociMetadata.
//
// json_key_parity.go:74 CONDITIONALS_BOUNDARY (key[i] < utf8.RuneSelf):
//   Differs only for a 0x80 byte, which can only start a scan as a stray
//   continuation byte. It decodes as a width-1 RuneError wherever the range
//   starts, so skipping it finds the same first divergent rune.
//
// libpod_container_create.go:564 CONDITIONALS_BOUNDARY (len(Devices) > 0):
//   An empty device list builds an empty rules slice, and the next gate is
//   guarded by len(rules) > 0.
//
// libpod_container_update.go:300-303 ARITHMETIC_BASE (make capacity sum):
//   Capacity hint only. A negative result would panic at init, and none does.
//
// libpod_container_update.go:353 CONDITIONALS_BOUNDARY (len(unknown) > limit):
//   At exactly the limit extra is 0 and the three-index reslice is a no-op.
//
// libpod_container_update.go:385 CONDITIONALS_BOUNDARY (len(trimmed) > 0):
//   An empty string is valid UTF-8, so the loop exits on its own.
//
// libpod_network.go:204 CONDITIONALS_BOUNDARY (len(req.Options) > 0):
//   An empty map instead of nil. Every reader tests len(DriverOpts) > 0.
//
// libpod_pod_create_inherited.go:46 CONDITIONALS_BOUNDARY (len(req.Devices) > 0):
//   An empty device slice has nothing to deny.
//
// libpod_pod_create_inherited.go:183 CONDITIONALS_BOUNDARY (splitSecurityOpt i < 0):
//   Differs only for a leading "=" or ":", which yields key "". The caller's
//   switch has no case for "", so ok=false (skip) and ok=true are the same.
//
// local_volume_bind.go:436 CONDITIONALS_NEGATION (digit loop in validVolumeNumber):
//   Skipping the loop leaves strconv.ParseUint(value, 10, 64) to reject any
//   non-digit: it refuses signs, underscores and whitespace in base 10.
//
// local_volume_bind.go:469 CONDITIONALS_BOUNDARY (len(host) > 2, bracketed IPv6):
//   For "[]" the bracket branch parses "" and fails; the fallthrough hostname
//   pattern rejects "[]" as well.
//
// log_driver.go:63 CONDITIONALS_BOUNDARY (len(endpointOptions) > 0):
//   An empty map instead of nil. The only reader is a map lookup.
//
// body_read.go:42 CONDITIONALS_BOUNDARY (n < 0 in SetResponseBodyLimit):
//   n == 0 is set to 0, which it already is.
//
// build.go:787 INCREMENT_DECREMENT (entries++ to entries--):
//   entries is only compared with 0, true on the first pass in both.
//
// container_create.go:1074 ARITHMETIC_BASE (2*len(keys) map size hint):
//   Capacity hint only. len(keys) is at least the fan-out limit there, so
//   there is no divide by zero.
//
// container_create.go:1130 ARITHMETIC_BASE (body[k.start+1:k.end-1]):
//   Moving the start back one byte adds the opening quote and the byte before
//   it, a JSON structural character, to an ASCII-only check.
//
// container_create.go:1192 CONDITIONALS_BOUNDARY (lr > 'z'):
//   Treating 'z' as non-matching returns false early. No case-sensitive data
//   map field name contains a 'z', so the full comparison returns false too.
//
// container_create.go:1267 CONDITIONALS_BOUNDARY (k < w.key):
//   Map keys are distinct, so k == w.key never happens.
//
// container_create.go:1277 CONDITIONALS_BOUNDARY / NEGATION (len(t) >= limit):
//   Hashing and pairwise comparison find the same duplicate for any width.
//   Which one is chosen is a cost decision, not an outcome.
//
// container_create.go:1689 CONDITIONALS_BOUNDARY (len(trimmed) <= len(prefix)):
//   For "container:" alone the mutant continues, trims the ref to "" and
//   returns false there.
//
// container_create_types.go:306 CONDITIONALS_NEGATION (req == nil after Get):
//   The pool has a New, so Get never returns nil. Negated, every call
//   returns a fresh target and pooling is skipped, which only costs an
//   allocation.
//
// create_list_allowlist.go:33 CONDITIONALS_NEGATION (CanonicalGID digit loop):
//   Skipping the loop leaves strconv.ParseUint(s, 10, 32) to reject anything
//   that is not plain digits.
// ---------------------------------------------------------------------------
