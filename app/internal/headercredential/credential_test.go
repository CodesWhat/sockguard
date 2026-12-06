package headercredential

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestGenerateParseRoundTrip(t *testing.T) {
	for _, id := range []string{"a", "team-a", "team-a-2027q1", "0", "a-b", strings.Repeat("x", MaxIDLen)} {
		t.Run(id, func(t *testing.T) {
			cred, err := Generate(id)
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			wire := cred.Wire()
			if want := "sgc1_" + id + "_" + cred.Secret; wire != want {
				t.Fatalf("Wire = %q, want %q", wire, want)
			}
			if len(cred.Secret) != SecretHexLen {
				t.Fatalf("secret length = %d, want %d", len(cred.Secret), SecretHexLen)
			}
			got, err := Parse(wire)
			if err != nil {
				t.Fatalf("Parse(generated): %v", err)
			}
			if got != cred {
				t.Fatalf("round trip = %#v, want %#v", got, cred)
			}
			// The digest is an independent SHA-256 of the wire string.
			sum := sha256.Sum256([]byte(wire))
			if got, want := cred.DigestHex(), hex.EncodeToString(sum[:]); got != want {
				t.Fatalf("DigestHex = %q, want %q", got, want)
			}
			if Digest(wire) != sum || cred.Digest() != sum {
				t.Fatal("Digest does not match an independent sha256 of the wire string")
			}
		})
	}
}

func TestGenerateUsesDistinctSecrets(t *testing.T) {
	a, err := Generate("a")
	if err != nil {
		t.Fatal(err)
	}
	b, err := Generate("a")
	if err != nil {
		t.Fatal(err)
	}
	if a.Secret == b.Secret {
		t.Fatal("two generated credentials share a secret")
	}
}

func TestGenerateFromErrors(t *testing.T) {
	if _, err := GenerateFrom(bytes.NewReader(nil), "ok"); err == nil || !strings.Contains(err.Error(), "entropy") {
		t.Fatalf("short entropy: err = %v, want an entropy error", err)
	}
	if _, err := GenerateFrom(bytes.NewReader(make([]byte, 64)), "Bad_ID"); !errors.Is(err, ErrBadID) {
		t.Fatalf("bad id: err = %v, want ErrBadID", err)
	}
	cred, err := GenerateFrom(bytes.NewReader(bytes.Repeat([]byte{0xab}, 32)), "ok")
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Repeat("ab", 32); cred.Secret != want {
		t.Fatalf("secret = %q, want %q", cred.Secret, want)
	}
}

func TestParseMalformed(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want error
	}{
		{"empty", "", ErrEmpty},
		{"wrong prefix", "xgc1_a_" + hex64, ErrMalformed},
		{"wrong version", "sgc2_a_" + hex64, ErrMalformed},
		{"no prefix separator", "sgc1" + hex64, ErrMalformed},
		{"uppercase prefix", "SGC1_a_" + hex64, ErrMalformed},
		{"uppercase hex", "sgc1_a_" + strings.ToUpper(hex64), ErrMalformed},
		{"63 hex", "sgc1_a_" + hex64[:63], ErrMalformed},
		{"65 hex", "sgc1_a_" + hex64 + "0", ErrMalformed},
		{"non hex char", "sgc1_a_" + hex64[:63] + "g", ErrMalformed},
		{"empty id", "sgc1__" + hex64, ErrBadID},
		{"id with underscore", "sgc1_a_b_" + hex64, ErrBadID},
		{"id with uppercase", "sgc1_Team_" + hex64, ErrBadID},
		{"id leading hyphen", "sgc1_-a_" + hex64, ErrBadID},
		{"id trailing hyphen", "sgc1_a-_" + hex64, ErrBadID},
		{"id too long", "sgc1_" + strings.Repeat("a", MaxIDLen+1) + "_" + hex64, ErrBadID},
		{"id with space", "sgc1_a b_" + hex64, ErrBadID},
		{"no secret separator", "sgc1_abc", ErrMalformed},
		{"129 bytes", "sgc1_a_" + hex64 + strings.Repeat("0", MaxRawLen+1-len("sgc1_a_")-len(hex64)), ErrTooLong},
		{"embedded NUL", "sgc1_a\x00_" + hex64, ErrBadID},
		{"NUL in secret", "sgc1_a_" + hex64[:63] + "\x00", ErrMalformed},
		{"trailing newline", "sgc1_a_" + hex64 + "\n", ErrMalformed},
		{"trailing space", "sgc1_a_" + hex64 + " ", ErrMalformed},
		{"leading space", " sgc1_a_" + hex64, ErrMalformed},
		{"trailing CR", "sgc1_a_" + hex64 + "\r", ErrMalformed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(tc.raw)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Parse err = %v, want %v", err, tc.want)
			}
			if got != (Credential{}) {
				t.Fatalf("Parse returned %#v on error, want the zero value", got)
			}
			if tc.raw != "" && strings.Contains(err.Error(), tc.raw) {
				t.Fatalf("error %q echoes the input", err)
			}
		})
	}
}

func TestParseLongestLegal(t *testing.T) {
	raw := "sgc1_" + strings.Repeat("a", MaxIDLen) + "_" + hex64
	if len(raw) != 102 {
		t.Fatalf("longest legal credential is %d bytes, want 102", len(raw))
	}
	if _, err := Parse(raw); err != nil {
		t.Fatalf("Parse(longest legal): %v", err)
	}
}

func TestValidID(t *testing.T) {
	tests := []struct {
		id   string
		want bool
	}{
		{"a", true}, {"0", true}, {"a-b", true}, {"team-a-2026q4", true},
		{strings.Repeat("a", 32), true},
		{"", false}, {"-", false}, {"-a", false}, {"a-", false}, {"A", false},
		{"a_b", false}, {"a.b", false}, {"a b", false}, {"é", false},
		{strings.Repeat("a", 33), false},
	}
	for _, tc := range tests {
		if got := ValidID(tc.id); got != tc.want {
			t.Errorf("ValidID(%q) = %v, want %v", tc.id, got, tc.want)
		}
	}
}

func TestRandomIDIsValid(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		id, err := RandomID()
		if err != nil {
			t.Fatal(err)
		}
		if len(id) != 10 || !ValidID(id) {
			t.Fatalf("RandomID = %q, want 10 chars matching the id pattern", id)
		}
		seen[id] = true
	}
	if len(seen) < 190 {
		t.Fatalf("only %d distinct ids in 200 draws", len(seen))
	}
	if _, err := RandomIDFrom(bytes.NewReader(nil)); err == nil {
		t.Fatal("RandomIDFrom with no entropy: want an error")
	}
}

func TestCredentialFormattingRedactsSecret(t *testing.T) {
	cred := Credential{ID: "team-a", Secret: hex64}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if out := fmt.Sprintf(format, cred); strings.Contains(out, hex64) {
			t.Errorf("Sprintf(%q) = %q leaks the secret", format, out)
		}
	}
	if out := fmt.Sprintf("%v", cred); !strings.Contains(out, "team-a") {
		t.Errorf("redacted form %q lost the id", out)
	}
}

func TestParseDigest(t *testing.T) {
	want := sha256.Sum256([]byte("x"))
	good := hex.EncodeToString(want[:])
	tests := []struct {
		name string
		in   string
		ok   bool
	}{
		{"bare", good, true},
		{"prefixed", "sha256:" + good, true},
		{"uppercase", strings.ToUpper(good), false},
		{"mixed case", good[:63] + "A", false},
		{"short", good[:63], false},
		{"long", good + "0", false},
		{"empty", "", false},
		{"prefix only", "sha256:", false},
		{"double prefix", "sha256:sha256:" + good, false},
		{"other prefix", "sha512:" + good, false},
		{"non hex", good[:63] + "g", false},
		{"surrounding space", " " + good, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseDigest(tc.in)
			if (err == nil) != tc.ok {
				t.Fatalf("ParseDigest err = %v, want ok=%v", err, tc.ok)
			}
			if tc.ok && got != want {
				t.Fatal("digest bytes differ")
			}
			if !tc.ok && (got != [32]byte{} || (len(tc.in) > 16 && strings.Contains(err.Error(), tc.in))) {
				t.Fatalf("failure returned %x / %q", got, err)
			}
		})
	}
}

func FuzzParseCredential(f *testing.F) {
	for _, seed := range []string{
		"", "sgc1_a_" + hex64, "sgc1_team-a_" + hex64, "sgc1__" + hex64, "sgc1_a_b_" + hex64,
		"sgc1_a_" + strings.ToUpper(hex64), "sgc1_a_" + hex64 + "\n", "sgc2_a_" + hex64,
		"sgc1_a_" + hex64[:63], "sgc1_" + strings.Repeat("a", 33) + "_" + hex64,
		"sgc1_a\x00_" + hex64, strings.Repeat("sgc1_", 40),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		cred, err := Parse(raw)
		if err != nil {
			if cred != (Credential{}) {
				t.Fatalf("Parse(%q) returned %#v with error %v", raw, cred, err)
			}
			return
		}
		if got := cred.Wire(); got != raw {
			t.Fatalf("Parse(%q) accepted a value that re-serializes to %q", raw, got)
		}
		if !ValidID(cred.ID) || len(cred.Secret) != SecretHexLen || len(raw) > MaxRawLen {
			t.Fatalf("Parse(%q) accepted out-of-contract parts %#v", raw, cred)
		}
	})
}
