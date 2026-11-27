//go:build linux

package executil

import (
	"os"
	"strconv"
	"syscall"
)

// CloseNonStdioFDsOnExec marks every open file descriptor above stderr (fd > 2)
// with FD_CLOEXEC so child processes cannot inherit ambient launcher descriptors.
func CloseNonStdioFDsOnExec() error {
	dir, err := os.Open("/proc/self/fd")
	if err != nil {
		return err
	}
	defer dir.Close()
	dirFD := int(dir.Fd())

	entries, err := dir.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		fd, convErr := strconv.Atoi(entry.Name())
		if convErr != nil || fd <= 2 || fd == dirFD {
			continue
		}
		flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
		if errno != 0 {
			if errno == syscall.EBADF {
				continue
			}
			return errno
		}
		if flags&syscall.FD_CLOEXEC == 0 {
			if _, _, setErr := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_SETFD, flags|syscall.FD_CLOEXEC); setErr != 0 && setErr != syscall.EBADF {
				return setErr
			}
		}
	}
	return nil
}
