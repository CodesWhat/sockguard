package filter

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// keySpansFor lays names out back to back as quoted JSON strings and returns
// the body with the span of each one, the shape the scanner hands
// recordSiblingKey.
func keySpansFor(names []string) ([]byte, []caseVariantKeySpan) {
	var body []byte
	spans := make([]caseVariantKeySpan, 0, len(names))
	for _, name := range names {
		start := len(body)
		body = append(body, '"')
		body = append(body, name...)
		body = append(body, '"')
		spans = append(spans, caseVariantKeySpan{start: start, end: len(body)})
	}
	return body, spans
}

func TestKeyBytesAreASCIIBoundary(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   []byte
		want bool
	}{
		{"empty", nil, true},
		{"last ASCII byte", []byte{0x7F}, true},
		{"first non-ASCII byte", []byte{0x80}, false},
		{"ASCII then 0x7F", []byte("ab\x7f"), true},
		{"ASCII then 0x80", []byte("ab\x80"), false},
		{"0x80 then ASCII", []byte("\x80ab"), false},
		{"0xFF", []byte{0xFF}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := keyBytesAreASCII(tt.in); got != tt.want {
				t.Fatalf("keyBytesAreASCII(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestKeyIsCaseSensitiveDataMapFieldBoundaries(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		key  string
		want bool
	}{
		{"name with a", "labels", true},
		{"name with underscore", "secret_env", true},
		{"upper case name", "LABELS", true},
		{"mixed case name", "Storage_Opts", true},
		{"longest name", "throttlewriteiopsdevice", true},
		{"one byte past the longest name", "throttlewriteiopsdevicex", false},
		{"one byte short of the longest name", "throttlewriteiopsdevic", false},
		{"backtick before a", "`abels", false},
		{"backtick inside a name", "label`", false},
		{"backtick before the name", "`labels", false},
		{"brace after z", "{abels", false},
		{"brace inside a name", "labe{s", false},
		{"brace after the name", "labels{", false},
		{"lone a", "a", false},
		{"lone z", "z", false},
		{"lone underscore", "_", false},
		{"underscore prefixed name", "_labels", false},
		{"digit in name", "labels1", false},
		{"empty", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := caseVariantKeyScanner{body: []byte(`"` + tt.key + `"`)}
			span := caseVariantKeySpan{start: 0, end: len(s.body)}
			if got := s.keyIsCaseSensitiveDataMapField(span); got != tt.want {
				t.Fatalf("keyIsCaseSensitiveDataMapField(%q) = %v, want %v", tt.key, got, tt.want)
			}
			if got := isCaseSensitiveDataMapField(tt.key); got != tt.want {
				t.Fatalf("isCaseSensitiveDataMapField(%q) = %v, want %v", tt.key, got, tt.want)
			}
		})
	}

	t.Run("escaped key decodes before matching", func(t *testing.T) {
		t.Parallel()
		s := caseVariantKeyScanner{body: []byte(`"l\u0061bels"`)}
		span := caseVariantKeySpan{start: 0, end: len(s.body), escaped: true}
		if !s.keyIsCaseSensitiveDataMapField(span) {
			t.Fatal("escaped spelling of labels was not classified as a data map field")
		}
	})
}

func TestContainerNamespaceRefPrefixBoundary(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		mode    string
		wantRef string
		wantOK  bool
	}{
		{"prefix only", "container:", "", false},
		{"prefix only padded", "  container:  ", "", false},
		{"prefix and blank ref", "container:   ", "", false},
		{"one char ref", "container:x", "x", true},
		{"one char ref padded", " container:x ", "x", true},
		{"prefix is case-insensitive", "CONTAINER:Ab", "Ab", true},
		{"ref is trimmed", "container: web ", "web", true},
		{"one byte short of the prefix", "container", "", false},
		{"prefix with the wrong separator", "container;x", "", false},
		{"prefix shortened by a byte plus a ref", "containe:xx", "", false},
		{"empty", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ref, ok := ContainerNamespaceRef(tt.mode)
			if ref != tt.wantRef || ok != tt.wantOK {
				t.Fatalf("ContainerNamespaceRef(%q) = (%q, %v), want (%q, %v)", tt.mode, ref, ok, tt.wantRef, tt.wantOK)
			}
		})
	}
}

// TestRecordSiblingKeyFanoutLimitBoundary pins the sibling count at which an
// object switches from the pairwise scan to the hashed one, and that a
// case-variant duplicate is refused on either side of it.
func TestRecordSiblingKeyFanoutLimitBoundary(t *testing.T) {
	t.Parallel()

	distinct := func(n int) []string {
		names := make([]string, n)
		for i := range names {
			names[i] = fmt.Sprintf("k%d", i)
		}
		return names
	}

	t.Run("hash switch happens exactly at the limit", func(t *testing.T) {
		t.Parallel()
		body, spans := keySpansFor(distinct(caseVariantFoldFanoutLimit))
		s := caseVariantKeyScanner{body: body}
		var keys []caseVariantKeySpan
		var folded map[string]caseVariantKeySpan
		for i, span := range spans {
			var err error
			keys, folded, err = s.recordSiblingKey(keys, folded, span)
			if err != nil {
				t.Fatalf("recordSiblingKey(k%d) error = %v", i, err)
			}
			count := i + 1
			if count < caseVariantFoldFanoutLimit && folded != nil {
				t.Fatalf("fold map built after %d siblings, before the limit of %d", count, caseVariantFoldFanoutLimit)
			}
			if count == caseVariantFoldFanoutLimit {
				if folded == nil {
					t.Fatalf("fold map not built at %d siblings", count)
				}
				if len(folded) != caseVariantFoldFanoutLimit {
					t.Fatalf("fold map holds %d keys, want %d", len(folded), caseVariantFoldFanoutLimit)
				}
			}
		}
	})

	t.Run("case variant of an earlier key is refused around the limit", func(t *testing.T) {
		t.Parallel()
		for _, n := range []int{
			1,
			caseVariantFoldFanoutLimit - 2,
			caseVariantFoldFanoutLimit - 1,
			caseVariantFoldFanoutLimit,
			caseVariantFoldFanoutLimit + 1,
		} {
			names := distinct(n)
			names = append(names, "K0")
			body, spans := keySpansFor(names)
			s := caseVariantKeyScanner{body: body}
			var keys []caseVariantKeySpan
			var folded map[string]caseVariantKeySpan
			var err error
			for i, span := range spans {
				keys, folded, err = s.recordSiblingKey(keys, folded, span)
				if i < n && err != nil {
					t.Fatalf("n=%d: distinct key %d refused: %v", n, i, err)
				}
			}
			if err == nil || !strings.Contains(err.Error(), "duplicate case-variant JSON keys") {
				t.Fatalf("n=%d: duplicate K0 after %d siblings error = %v, want a duplicate-key refusal", n, n, err)
			}
		}
	})

	t.Run("distinct key after the limit is accepted", func(t *testing.T) {
		t.Parallel()
		for _, n := range []int{caseVariantFoldFanoutLimit - 1, caseVariantFoldFanoutLimit, caseVariantFoldFanoutLimit + 1} {
			names := append(distinct(n), "other")
			body, spans := keySpansFor(names)
			s := caseVariantKeyScanner{body: body}
			var keys []caseVariantKeySpan
			var folded map[string]caseVariantKeySpan
			for i, span := range spans {
				var err error
				keys, folded, err = s.recordSiblingKey(keys, folded, span)
				if err != nil {
					t.Fatalf("n=%d: key %d refused: %v", n, i, err)
				}
			}
		}
	})

	t.Run("folded form refuses the Kelvin sign variant", func(t *testing.T) {
		t.Parallel()
		names := distinct(caseVariantFoldFanoutLimit)
		names = append(names, "\u212a0")
		body, spans := keySpansFor(names)
		s := caseVariantKeyScanner{body: body}
		var keys []caseVariantKeySpan
		var folded map[string]caseVariantKeySpan
		var err error
		for _, span := range spans {
			keys, folded, err = s.recordSiblingKey(keys, folded, span)
		}
		if err == nil {
			t.Fatal("Kelvin sign variant of k0 was accepted past the limit")
		}
	})
}

func TestDenyBindSpecReasonPartCountBoundaries(t *testing.T) {
	t.Parallel()
	policy := newContainerCreatePolicy(ContainerCreateOptions{AllowedBindMounts: []string{"/srv/roots/a"}})
	permissive := newContainerCreatePolicy(ContainerCreateOptions{
		AllowedBindMounts:        []string{"/srv/roots/a"},
		AllowMountSourceMutation: true,
	})
	const mutates = `container create denied: mount option %q mutates its source and requires allow_mount_source_mutation`

	tests := []struct {
		name       string
		policy     containerCreatePolicy
		bind       string
		wantReason string
	}{
		{name: "two parts with an option-like destination", policy: policy, bind: "/srv/roots/a:z"},
		{name: "two parts", policy: policy, bind: "/srv/roots/a:/b"},
		{name: "three parts without a mutating option", policy: policy, bind: "/srv/roots/a:/b:ro"},
		{name: "three parts relabel z", policy: policy, bind: "/srv/roots/a:/b:z", wantReason: fmt.Sprintf(mutates, "z")},
		{name: "three parts relabel Z", policy: policy, bind: "/srv/roots/a:/b:Z", wantReason: fmt.Sprintf(mutates, "Z")},
		{name: "three parts chown U", policy: policy, bind: "/srv/roots/a:/b:U", wantReason: fmt.Sprintf(mutates, "U")},
		{name: "three parts comma list", policy: policy, bind: "/srv/roots/a:/b:ro,z", wantReason: fmt.Sprintf(mutates, "z")},
		{name: "third part carries a colon", policy: policy, bind: "/srv/roots/a:/b:ro:z", wantReason: fmt.Sprintf(mutates, "z")},
		{name: "three parts mutation allowed", policy: permissive, bind: "/srv/roots/a:/b:z"},
		{name: "relative dot source", policy: policy, bind: ".:/b", wantReason: `container create denied: bind mount source "." is not an absolute path`},
		{name: "relative parent source", policy: policy, bind: "../x:/b", wantReason: `container create denied: bind mount source "../x" is not an absolute path`},
		{name: "backslash source with destination", policy: policy, bind: `\a:/b`, wantReason: `container create denied: bind mount source "\\a" is a backslash path`},
		{name: "one letter volume with destination", policy: policy, bind: "c:/h"},
		{name: "one letter source with absolute third part", policy: policy, bind: "c:/x:/h", wantReason: `container create denied: bind mount source "c" is a Windows drive letter path`},
		{name: "one letter source with option third part", policy: policy, bind: "c:/x:ro"},
		{name: "one letter source with four parts", policy: policy, bind: "c:/x:ro:rw", wantReason: `container create denied: bind mount source "c" is a Windows drive letter path`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.policy.denyBindSpecReason(tt.bind); got != tt.wantReason {
				t.Fatalf("denyBindSpecReason(%q) = %q, want %q", tt.bind, got, tt.wantReason)
			}
		})
	}
}

// TestDecodedKeyWalkKeepsTheSmallestDivergentKey pins that the divergent key
// an error names is the smallest one in the value, wherever it sits, and
// doesn't depend on map iteration order.
func TestDecodedKeyWalkKeepsTheSmallestDivergentKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		value   map[string]any
		wantKey string
		notKey  string
	}{
		{
			name:    "siblings",
			value:   map[string]any{"\u212a2": 1, "\u212a1": 1, "\u212a3": 1},
			wantKey: `\u212a1`,
			notKey:  `\u212a2`,
		},
		{
			name:    "smaller key nested under a larger one",
			value:   map[string]any{"\u212a2": map[string]any{"\u212a1": 1}},
			wantKey: `\u212a1`,
			notKey:  `\u212a2`,
		},
		{
			name:    "larger key nested under a smaller one",
			value:   map[string]any{"\u212a1": map[string]any{"\u212a2": 1}},
			wantKey: `\u212a1`,
			notKey:  `\u212a2`,
		},
		{
			name:    "same key at two levels",
			value:   map[string]any{"\u212a1": map[string]any{"\u212a1": 1}},
			wantKey: `\u212a1`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			for range 40 {
				err := checkDuplicateCaseVariantKeys(tt.value, false)
				if !errors.Is(err, errDecoderDivergentKey) {
					t.Fatalf("error = %v, want errDecoderDivergentKey", err)
				}
				if !strings.Contains(err.Error(), tt.wantKey) {
					t.Fatalf("error = %q, want it to name %s", err, tt.wantKey)
				}
				if tt.notKey != "" && strings.Contains(err.Error(), tt.notKey) {
					t.Fatalf("error = %q, must not name %s", err, tt.notKey)
				}
			}
		})
	}
}
