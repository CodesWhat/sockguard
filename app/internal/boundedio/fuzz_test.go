package boundedio

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// FuzzReadFile writes arbitrary content and asks for an arbitrary limit. A
// bounded reader has three obligations: it never hands back more than the
// limit, it returns the whole file whenever the file fits, and it fails
// closed with ErrTooLarge when it does not.
func FuzzReadFile(f *testing.F) {
	f.Add([]byte("hello"), int64(5))
	f.Add([]byte("hello"), int64(4))
	f.Add([]byte("hello"), int64(6))
	f.Add([]byte{}, int64(1))
	f.Add([]byte("x"), int64(0))
	f.Add([]byte("x"), int64(-3))
	f.Add(bytes.Repeat([]byte("ab"), 600), int64(1200))
	f.Add(bytes.Repeat([]byte("ab"), 600), int64(1199))

	path := filepath.Join(f.TempDir(), "input")
	f.Fuzz(func(t *testing.T, content []byte, limit int64) {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := ReadFile(path, limit)
		switch {
		case limit <= 0:
			if err == nil {
				t.Fatalf("ReadFile accepted non-positive limit %d", limit)
			}
		case int64(len(content)) <= limit:
			if err != nil {
				t.Fatalf("ReadFile(%d bytes, limit %d) failed: %v", len(content), limit, err)
			}
			if !bytes.Equal(got, content) {
				t.Fatalf("ReadFile(%d bytes, limit %d) returned different content (%d bytes)", len(content), limit, len(got))
			}
		default:
			if !errors.Is(err, ErrTooLarge) {
				t.Fatalf("ReadFile(%d bytes, limit %d) = (%d bytes, %v), want ErrTooLarge", len(content), limit, len(got), err)
			}
			if got != nil {
				t.Fatalf("ReadFile returned %d bytes alongside an error", len(got))
			}
		}
		if int64(len(got)) > limit && limit > 0 {
			t.Fatalf("ReadFile returned %d bytes over limit %d", len(got), limit)
		}
	})
}
