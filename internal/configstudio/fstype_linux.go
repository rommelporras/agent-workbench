//go:build linux

package configstudio

import (
	"syscall"
	"unsafe"
)

// StatFSType returns the normalized Linux filesystem type for an open file descriptor.
func StatFSType(fd int) string {
	var st syscall.Statfs_t
	if err := syscall.Fstatfs(fd, &st); err != nil {
		return "unknown"
	}
	switch uint64(st.Type) {
	case 0xef53: // EXT4_SUPER_MAGIC / EXT2/EXT3
		return "ext4"
	case 0x01021994: // TMPFS_MAGIC
		return "tmpfs"
	case 0x9123683e: // BTRFS_SUPER_MAGIC
		return "btrfs"
	case 0x58465342: // XFS_SUPER_MAGIC
		return "xfs"
	case 0x01021997: // V9FS_MAGIC (WSL2 drvfs / 9p)
		return "9p"
	case 0xff534d42: // CIFS_SUPER_MAGIC
		return "cifs"
	case 0xfe534d42: // SMB2_SUPER_MAGIC
		return "smb2"
	case 0x794c7630: // OVERLAYFS_SUPER_MAGIC
		return "overlay"
	case 0x65735546: // FUSE_SUPER_MAGIC
		return "fuse"
	default:
		return "unknown"
	}
}

// IsWindowsMountFS reports whether fsType is a Windows-mounted filesystem (9p/cifs/smb2).
func IsWindowsMountFS(fsType string) bool {
	return fsType == "9p" || fsType == "cifs" || fsType == "smb2"
}

// IsLocalExt4FS reports whether fsType is a local Linux ext4 filesystem.
func IsLocalExt4FS(fsType string) bool {
	return fsType == "ext4"
}

func fstatatNoFollow(dirFD int, name string, st *syscall.Stat_t) error {
	const atSymlinkNoFollow = 0x100
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall6(
		syscall.SYS_NEWFSTATAT,
		uintptr(dirFD),
		uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(st)),
		uintptr(atSymlinkNoFollow),
		0,
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}
