package cmd

import (
	"encoding/binary"
	"errors"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func checkCredentialDirectoryACL(path string) error {
	f, err := os.Open(path) // #nosec G304 -- operator-chosen credential output directory.
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return checkCredentialACL(f)
}

func checkCredentialACL(f *os.File) error {
	raw, err := f.SyscallConn()
	if err != nil {
		return err
	}
	attrs := unix.Attrlist{Bitmapcount: unix.ATTR_BIT_MAP_COUNT, Commonattr: unix.ATTR_CMN_EXTENDED_SECURITY}
	// getattrlist(2) puts the buffer length, then an attrreference containing
	// the offset and byte length. A zero byte length means no ACL was returned.
	// Request only the fixed header; the attribute's contents are not needed.
	var response [12]byte
	var callErr syscall.Errno
	if err := raw.Control(func(fd uintptr) {
		_, _, callErr = syscall.Syscall6(syscall.SYS_FGETATTRLIST, fd,
			uintptr(unsafe.Pointer(&attrs)),       //nolint:gosec // G103: the syscall reads the fixed Darwin attrlist.
			uintptr(unsafe.Pointer(&response[0])), //nolint:gosec // G103: the syscall writes at most len(response) bytes.
			uintptr(len(response)), 0, 0)
	}); err != nil {
		return err
	}
	if callErr != 0 {
		return os.NewSyscallError("fgetattrlist", callErr)
	}
	if binary.NativeEndian.Uint32(response[:4]) < uint32(len(response)) {
		return errors.New("could not read extended ACL information")
	}
	if binary.NativeEndian.Uint32(response[8:]) != 0 {
		return errors.New("use a path without an extended ACL")
	}
	return nil
}
