package filter

import (
	"archive/tar"
	"bytes"
	"strings"
	"testing"
)

// MUT-1b: tests that pin the remaining filter mutation survivors.

// An overlay option with an empty upperdir, workdir or append path is recorded
// and denied: "" is not a canonical allowlisted path. An empty element in a
// lowerdir list is the one empty path that is skipped.
func TestLocalVolumeOverlayEmptyPaths(t *testing.T) {
	t.Parallel()
	allowed := []string{"/safe/ovl", "/safe/l", "/safe/u", "/safe/w", "/safe/a"}
	tests := []struct {
		name       string
		o          string
		wantReason string
	}{
		{"empty upperdir", "lowerdir=/safe/l,upperdir=,workdir=/safe/w", `volume create denied: local volume upperdir path "" is noncanonical or not allowlisted`},
		{"empty workdir", "lowerdir=/safe/l,upperdir=/safe/u,workdir=", `volume create denied: local volume workdir path "" is noncanonical or not allowlisted`},
		{"empty lowerdir+ path", "lowerdir=/safe/l,lowerdir+=,upperdir=/safe/u,workdir=/safe/w", `volume create denied: local volume lowerdir+ path "" is noncanonical or not allowlisted`},
		{"empty element in a lowerdir list is skipped", "lowerdir=/safe/a::/safe/l,upperdir=/safe/u,workdir=/safe/w", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := denyLocalVolumeBindDeviceReason("local", map[string]string{"type": "overlay", "device": "/safe/ovl", "o": tt.o}, allowed, "volume create")
			if got != tt.wantReason {
				t.Fatalf("reason = %q, want %q", got, tt.wantReason)
			}
		})
	}
}

func TestQuoteJSONKeyQuotesTheKey(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"Privileged": `"Privileged"`,
		`a"b`:        `"a\"b"`,
		"":           `""`,
	} {
		if got := quoteJSONKey(in); got != want {
			t.Errorf("quoteJSONKey(%q) = %s, want %s", in, got, want)
		}
	}
}

// A zero-byte JSON entry is retained as an empty body, not recorded as one
// that went past a bound.
func TestRetainImageLoadConfigFileKeepsAnEmptyFile(t *testing.T) {
	t.Parallel()
	var controls imageLoadArchiveControlFiles
	header := &tar.Header{Typeflag: tar.TypeReg, Size: 0}
	if err := defaultIODeps().retainImageLoadConfigFile(&controls, "config.json", header, bytes.NewReader(nil)); err != nil {
		t.Fatal(err)
	}
	body, ok := controls.configFiles["config.json"]
	if !ok || body == nil || len(body) != 0 {
		t.Fatalf("configFiles[config.json] = %#v (present %v), want an empty non-nil body", body, ok)
	}

	// A file past the per-entry bound is the one recorded as not retained.
	big := &tar.Header{Typeflag: tar.TypeReg, Size: maxImageLoadManifestBytes + 1}
	if err := defaultIODeps().retainImageLoadConfigFile(&controls, "big.json", big, strings.NewReader("")); err != nil {
		t.Fatal(err)
	}
	if body, ok := controls.configFiles["big.json"]; !ok || body != nil {
		t.Fatalf("configFiles[big.json] = %#v (present %v), want a nil marker", body, ok)
	}
}
