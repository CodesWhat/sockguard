// Package headercredential holds the wire format, parser, generator and digest
// for the client credential carried in the X-Sockguard-Credential header, and
// the carrier layer that strips that header before any other code can see it.
//
// A credential is the string sgc1_<id>_<secret>: a fixed prefix with a format
// version, a public id, and exactly 64 lowercase hex characters (32 bytes from
// crypto/rand). The digest sockguard stores and compares is the lowercase hex
// SHA-256 of the whole string. The secret is fixed-shape and 256 bits on
// purpose: it is what makes a single fast hash safe, because a value that is
// not in this shape never authenticates, so nobody can store the digest of a
// guessable password. Everything here is stdlib only.
package headercredential

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// HeaderName is the canonical carrier. It is fixed, not configurable, so
	// the strip set never depends on config or reload.
	HeaderName = "X-Sockguard-Credential"

	// Prefix is the fixed credential prefix. The digit is the format version.
	Prefix = "sgc1"

	// SecretHexLen is the length of the secret: 32 random bytes as hex.
	SecretHexLen = 64
	// SecretBytes is the number of random bytes behind the secret.
	SecretBytes = 32

	// MaxIDLen is the longest id the pattern allows.
	MaxIDLen = 32

	// MaxRawLen bounds any presented value. The longest legal credential is
	// 102 bytes; anything over this is rejected before parsing.
	MaxRawLen = 128

	// DigestHexLen is the length of a hex-encoded SHA-256 digest.
	DigestHexLen = 64

	separator = "_"
)

// Parse errors. They carry no part of the input.
var (
	ErrEmpty     = errors.New("credential is empty")
	ErrTooLong   = errors.New("credential is too long")
	ErrMalformed = errors.New("credential is malformed")
	ErrBadID     = errors.New("credential id is invalid")
)

// Credential is a parsed credential. The secret is held only by code that
// generates or checks one (the CLI and tests); the request path keeps just the
// id and the digest.
type Credential struct {
	ID     string
	Secret string
}

// Wire returns the credential in wire form, the exact string a client sends.
// It is the secret; callers must not log it.
func (c Credential) Wire() string {
	return Prefix + separator + c.ID + separator + c.Secret
}

// String and GoString keep the secret out of %v, %+v and %#v output, so a
// Credential that lands in a log line or an error prints its id only.
func (c Credential) String() string {
	return Prefix + separator + c.ID + separator + "<redacted>"
}

// GoString implements fmt.GoStringer; see String.
func (c Credential) GoString() string {
	return fmt.Sprintf("headercredential.Credential{ID:%q, Secret:<redacted>}", c.ID)
}

// Digest is the SHA-256 of the exact wire string.
func (c Credential) Digest() [sha256.Size]byte {
	return sha256.Sum256([]byte(c.Wire()))
}

// DigestHex is Digest as lowercase hex.
func (c Credential) DigestHex() string {
	d := c.Digest()
	return hex.EncodeToString(d[:])
}

// Digest returns the SHA-256 of a credential string exactly as presented.
func Digest(credential string) [sha256.Size]byte {
	return sha256.Sum256([]byte(credential))
}

// DigestPrefix is the optional prefix a configured digest may carry.
const DigestPrefix = "sha256:"

var errBadDigest = errors.New("digest must be 64 lowercase hex characters, with an optional sha256: prefix")

// ParseDigest reads a digest from config: exactly 64 lowercase hex characters,
// with an optional "sha256:" prefix. Uppercase is refused so one digest has one
// spelling, which keeps the duplicate check honest. Errors carry no input.
func ParseDigest(s string) ([sha256.Size]byte, error) {
	var out [sha256.Size]byte
	hexPart := strings.TrimPrefix(s, DigestPrefix)
	if len(hexPart) != DigestHexLen {
		return out, errBadDigest
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return out, errBadDigest
		}
	}
	if _, err := hex.Decode(out[:], []byte(hexPart)); err != nil {
		return [sha256.Size]byte{}, errBadDigest
	}
	return out, nil
}

// ValidID reports whether id matches ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$.
// It is written out by hand so the check is allocation-free and the request
// path carries no regexp.
func ValidID(id string) bool {
	n := len(id)
	if n == 0 || n > MaxIDLen {
		return false
	}
	for i := 0; i < n; i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-' && i != 0 && i != n-1:
		default:
			return false
		}
	}
	return true
}

// validSecret reports whether s is exactly 64 lowercase hex characters.
func validSecret(s string) bool {
	if len(s) != SecretHexLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Parse validates a presented credential and splits it. It rejects anything
// that is not exactly sgc1_<id>_<64 lowercase hex>, including embedded NULs,
// surrounding whitespace and a trailing newline. A value accepted here always
// re-serializes to itself.
func Parse(raw string) (Credential, error) {
	if raw == "" {
		return Credential{}, ErrEmpty
	}
	if len(raw) > MaxRawLen {
		return Credential{}, ErrTooLong
	}
	rest, ok := strings.CutPrefix(raw, Prefix+separator)
	if !ok {
		return Credential{}, ErrMalformed
	}
	// The secret is hex and the id has no underscore, so the last separator
	// splits them.
	cut := strings.LastIndex(rest, separator)
	if cut < 0 {
		return Credential{}, ErrMalformed
	}
	id, secret := rest[:cut], rest[cut+1:]
	if !ValidID(id) {
		return Credential{}, ErrBadID
	}
	if !validSecret(secret) {
		return Credential{}, ErrMalformed
	}
	return Credential{ID: id, Secret: secret}, nil
}

// Generate makes a credential for id with a secret from crypto/rand.
func Generate(id string) (Credential, error) {
	return GenerateFrom(rand.Reader, id)
}

// GenerateFrom is Generate with an explicit entropy source, for tests.
func GenerateFrom(r io.Reader, id string) (Credential, error) {
	if !ValidID(id) {
		return Credential{}, ErrBadID
	}
	var secret [SecretBytes]byte
	if _, err := io.ReadFull(r, secret[:]); err != nil {
		return Credential{}, fmt.Errorf("read entropy for credential: %w", err)
	}
	return Credential{ID: id, Secret: hex.EncodeToString(secret[:])}, nil
}

// RandomID returns a fresh id of 10 lowercase base32 characters, which always
// satisfies ValidID.
func RandomID() (string, error) {
	return RandomIDFrom(rand.Reader)
}

// RandomIDFrom is RandomID with an explicit entropy source, for tests.
func RandomIDFrom(r io.Reader) (string, error) {
	var b [7]byte // 56 bits covers the 50 bits behind 10 base32 characters.
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return "", fmt.Errorf("read entropy for credential id: %w", err)
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:])
	return strings.ToLower(enc[:10]), nil
}
