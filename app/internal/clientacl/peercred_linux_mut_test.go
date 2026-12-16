//go:build linux

package clientacl

import (
	"errors"
	"syscall"
	"testing"
)

func TestPeerCredentialsFromSyscallerReturnsRawConnControlError(t *testing.T) {
	wantErr := errors.New("control failed")
	_, err := peerCredentialsFromSyscaller(fakeSyscallConner{raw: fakeRawConn{controlErr: wantErr}})
	if !errors.Is(err, wantErr) {
		t.Fatalf("peerCredentialsFromSyscaller() error = %v, want %v", err, wantErr)
	}
}

func TestPeerCredentialsFromSyscallerReadsTheSocketCredentials(t *testing.T) {
	orig := readPeerUCred
	t.Cleanup(func() { readPeerUCred = orig })
	var gotFD int
	readPeerUCred = func(fd int) (*syscall.Ucred, error) {
		gotFD = fd
		return &syscall.Ucred{Pid: 4242, Uid: 1001, Gid: 2002}, nil
	}

	creds, err := peerCredentialsFromSyscaller(fakeSyscallConner{raw: fakeRawConn{fd: 7}})
	if err != nil {
		t.Fatalf("peerCredentialsFromSyscaller() error = %v", err)
	}
	if gotFD != 7 {
		t.Fatalf("readPeerUCred fd = %d, want 7", gotFD)
	}
	if creds != (unixPeerCredentials{UID: 1001, GID: 2002, PID: 4242}) {
		t.Fatalf("creds = %+v, want uid 1001 gid 2002 pid 4242", creds)
	}
}

func TestPeerCredentialsFromSyscallerReturnsLookupError(t *testing.T) {
	orig := readPeerUCred
	t.Cleanup(func() { readPeerUCred = orig })
	wantErr := errors.New("getsockopt failed")
	readPeerUCred = func(int) (*syscall.Ucred, error) { return nil, wantErr }

	_, err := peerCredentialsFromSyscaller(fakeSyscallConner{raw: fakeRawConn{fd: 7}})
	if !errors.Is(err, wantErr) {
		t.Fatalf("peerCredentialsFromSyscaller() error = %v, want %v", err, wantErr)
	}
}
