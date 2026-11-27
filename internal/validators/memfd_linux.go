//go:build linux

package validators

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"syscall"
	"unsafe"
)

const (
	mfdCloexec      = 0x0001
	mfdAllowSealing = 0x0002
	fAddSeals       = 1033
	fSealSeal       = 0x0001
	fSealShrink     = 0x0002
	fSealGrow       = 0x0004
	fSealWrite      = 0x0008
)

// createSealedExecutableMemFD copies at most maxBytes from src into an anonymous Linux
// memfd while hashing the exact copied bytes, seals the memfd against all further writes
// or resizing, and returns a read-only CLOEXEC descriptor suitable for /proc/self/fd execution
// without ETXTBSY or in-place mutation TOCTOU.
func createSealedExecutableMemFD(src *os.File, maxBytes int64) (*os.File, string, error) {
	namePtr, err := syscall.BytePtrFromString("agw-val")
	if err != nil {
		return nil, "", err
	}
	wfd, _, errno := syscall.Syscall(sysMemfdCreate, uintptr(unsafe.Pointer(namePtr)), uintptr(mfdCloexec|mfdAllowSealing), 0)
	if errno != 0 {
		return nil, "", fmt.Errorf("memfd_create: %w", errno)
	}
	wFile := os.NewFile(wfd, "agw-val-memfd")
	closedW := false
	defer func() {
		if !closedW {
			_ = wFile.Close()
		}
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(h, wFile), io.LimitReader(src, maxBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("copy executable into sealed memfd: %w", err)
	}
	if n > maxBytes {
		return nil, "", fmt.Errorf("executable exceeds %d bytes", maxBytes)
	}
	if _, err := wFile.Seek(0, io.SeekStart); err != nil {
		return nil, "", fmt.Errorf("rewind sealed memfd: %w", err)
	}

	const allSeals = fSealWrite | fSealShrink | fSealGrow | fSealSeal
	if _, _, sealErr := syscall.Syscall(syscall.SYS_FCNTL, wFile.Fd(), fAddSeals, allSeals); sealErr != 0 {
		return nil, "", fmt.Errorf("seal executable memfd: %w", sealErr)
	}

	rofd, err := syscall.Open(fmt.Sprintf("/proc/self/fd/%d", wFile.Fd()), syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", fmt.Errorf("reopen sealed executable memfd read-only: %w", err)
	}
	if err := wFile.Close(); err != nil {
		_ = syscall.Close(rofd)
		return nil, "", fmt.Errorf("close writable memfd: %w", err)
	}
	closedW = true

	return os.NewFile(uintptr(rofd), "agw-val-ro"), "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}
