package filter

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
)

// readHook runs before each read of the reader it wraps.
type readHook struct {
	io.Reader
	before func()
}

func (h readHook) Read(p []byte) (int, error) {
	h.before()
	return h.Reader.Read(p)
}

// A process killed with a name in the temp directory leaves the file behind, so
// the name is gone before the first byte of the body arrives.
func TestSpooledBodyHasNoNameWhileItIsOpen(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	payload := bytes.Repeat([]byte("x"), 1<<20)

	var removed []string
	iod := defaultIODeps()
	iod.SpoolBudget = newSpoolBudget(8 << 20)
	iod.RemoveFilePath = func(name string) error {
		removed = append(removed, name)
		return os.Remove(name)
	}
	upload := readHook{Reader: bytes.NewReader(payload), before: func() {
		if names := spooledBodyFiles(t, dir); len(names) != 0 {
			t.Fatalf("spool directory holds %v during the upload, want nothing", names)
		}
	}}
	req := httptest.NewRequest(http.MethodPost, "/build", upload)

	spool, _, err := iod.spoolRequestBodyToTempFile(req, "sockguard-test-", 2<<20)
	if err != nil {
		t.Fatalf("spoolRequestBodyToTempFile() error = %v", err)
	}
	if names := spooledBodyFiles(t, dir); len(names) != 0 {
		t.Fatalf("spool directory holds %v while the body is open, want nothing", names)
	}
	if inspected, err := io.ReadAll(spool.file); err != nil || !bytes.Equal(inspected, payload) {
		t.Fatalf("inspector read %d bytes, %v; want %d", len(inspected), err, len(payload))
	}
	if sent, err := io.ReadAll(req.Body); err != nil || !bytes.Equal(sent, payload) {
		t.Fatalf("body = %d bytes, %v; want %d", len(sent), err, len(payload))
	}
	for i := range 2 {
		if err := req.Body.Close(); err != nil {
			t.Fatalf("Close() #%d error = %v", i, err)
		}
	}
	// The name is free once removed, so another request may hold it by now.
	if len(removed) != 1 {
		t.Errorf("removed %v, want one removal and none on Close", removed)
	}
	if used := budgetUsed(iod.SpoolBudget); used != 0 {
		t.Errorf("budget used after Close = %d, want 0", used)
	}
}

func TestSpoolFailureRemovesTheNameOnce(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)

	var removed []string
	iod := defaultIODeps()
	iod.RemoveFilePath = func(name string) error {
		removed = append(removed, name)
		return os.Remove(name)
	}
	readErr := errors.New("client went away")
	req := httptest.NewRequest(http.MethodPost, "/build", errReader{readErr})

	if _, _, err := iod.spoolRequestBodyToTempFile(req, "sockguard-test-", 1<<20); !errors.Is(err, readErr) {
		t.Fatalf("spool err = %v, want %v", err, readErr)
	}
	if len(removed) != 1 {
		t.Errorf("removed %v, want one removal", removed)
	}
	if names := spooledBodyFiles(t, dir); len(names) != 0 {
		t.Errorf("spool directory holds %v, want nothing", names)
	}
}

// Where an open file can't be unlinked, the name stays until the body closes.
func TestSpoolRemovesOnCloseWhenTheEarlyRemovalFails(t *testing.T) {
	readErr := errors.New("client went away")
	for _, tt := range []struct {
		name string
		body io.Reader
		want error
	}{
		{name: "body spooled", body: bytes.NewReader([]byte("upload"))},
		{name: "body read fails", body: errReader{readErr}, want: readErr},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("TMPDIR", dir)

			var removed []string
			iod := defaultIODeps()
			iod.SpoolBudget = newSpoolBudget(1 << 20)
			iod.RemoveFilePath = func(name string) error {
				removed = append(removed, name)
				if len(removed) == 1 {
					return errors.New("file is open")
				}
				return os.Remove(name)
			}
			req := httptest.NewRequest(http.MethodPost, "/build", tt.body)

			_, _, err := iod.spoolRequestBodyToTempFile(req, "sockguard-test-", 1<<20)
			if !errors.Is(err, tt.want) {
				t.Fatalf("spool err = %v, want %v", err, tt.want)
			}
			if err == nil {
				if names := spooledBodyFiles(t, dir); len(names) != 1 {
					t.Fatalf("spool directory holds %v while the body is open, want the one file", names)
				}
				if sent, err := io.ReadAll(req.Body); err != nil || string(sent) != "upload" {
					t.Fatalf("body = %q, %v; want %q", sent, err, "upload")
				}
				for i := range 2 {
					if err := req.Body.Close(); err != nil {
						t.Fatalf("Close() #%d error = %v", i, err)
					}
				}
			}
			if len(removed) != 2 || !slices.Equal(removed[:1], removed[1:]) {
				t.Errorf("removed %v, want the early attempt and one more for the same name", removed)
			}
			if names := spooledBodyFiles(t, dir); len(names) != 0 {
				t.Errorf("spool directory holds %v, want nothing", names)
			}
			if used := budgetUsed(iod.SpoolBudget); used != 0 {
				t.Errorf("budget used = %d, want 0", used)
			}
		})
	}
}
