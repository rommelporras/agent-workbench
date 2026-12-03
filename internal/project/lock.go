package project

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	dirPerm           os.FileMode = 0o700
	filePerm          os.FileMode = 0o600
	maxStoreJSONBytes             = 16 << 20
)

type scopeLock struct {
	stateDir *os.File // non-nil only when owned by this lock
	scopeDir *os.File
	regDir   *os.File
	lockFile *os.File
	lockDev  uint64
	lockIno  uint64
}

func (l *scopeLock) release() {
	if l == nil {
		return
	}
	if l.lockFile != nil {
		// Close without LOCK_UN so the kernel preserves flock across any still-live inherited child fds.
		_ = l.lockFile.Close()
		l.lockFile = nil
	}
	if l.regDir != nil {
		_ = l.regDir.Close()
		l.regDir = nil
	}
	if l.scopeDir != nil {
		_ = l.scopeDir.Close()
		l.scopeDir = nil
	}
	if l.stateDir != nil {
		_ = l.stateDir.Close()
		l.stateDir = nil
	}
}

func openDirNoFollow(dir string) (*os.File, syscall.Stat_t, error) {
	var st syscall.Stat_t
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, st, err
	}
	f := os.NewFile(uintptr(fd), dir)
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		_ = f.Close()
		return nil, st, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		_ = f.Close()
		return nil, st, fmt.Errorf("%w: %s is not a directory", ErrInsecurePermissions, dir)
	}
	return f, st, nil
}

func openDirAt(parentFD int, name string) (*os.File, syscall.Stat_t, error) {
	var st syscall.Stat_t
	fd, err := syscall.Openat(parentFD, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, st, err
	}
	f := os.NewFile(uintptr(fd), name)
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		_ = f.Close()
		return nil, st, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		_ = f.Close()
		return nil, st, fmt.Errorf("%w: %s is not a directory", ErrInsecurePermissions, name)
	}
	return f, st, nil
}

func ensureAndOpenDir(dir string) (*os.File, error) {
	f, _, err := openDirNoFollow(dir)
	if err == nil {
		if err := f.Chmod(dirPerm); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("%w: chmod %s: %v", ErrInsecurePermissions, dir, err)
		}
		return f, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return nil, fmt.Errorf("%w: directory %s must not be a symlink: %v", ErrInsecurePermissions, dir, err)
		}
		return nil, fmt.Errorf("open dir %s: %w", dir, err)
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return nil, fmt.Errorf("create dir %s: %w", dir, err)
	}
	f, _, err = openDirNoFollow(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: reopen dir %s: %v", ErrInsecurePermissions, dir, err)
	}
	if err := f.Chmod(dirPerm); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: chmod %s: %v", ErrInsecurePermissions, dir, err)
	}
	return f, nil
}

func validateSingleSegment(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return fmt.Errorf("%w: unsafe directory or file segment %q", ErrInvalidInput, name)
	}
	return nil
}

// EnsurePrivateDirAt creates (if needed) and opens a 0700 subdirectory under parentFD without following symlinks.
func EnsurePrivateDirAt(parentFD int, name string) (*os.File, error) {
	if err := validateSingleSegment(name); err != nil {
		return nil, err
	}
	return ensureAndOpenDirAt(parentFD, name)
}

// OpenDirAtReadOnly opens an existing 0700 subdirectory under parentFD without creating or mutating it.
func OpenDirAtReadOnly(parentFD int, name string) (*os.File, bool, error) {
	if err := validateSingleSegment(name); err != nil {
		return nil, false, err
	}
	f, st, err := openDirAt(parentFD, name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return nil, false, fmt.Errorf("%w: directory %s must not be a symlink: %v", ErrInsecurePermissions, name, err)
		}
		return nil, false, fmt.Errorf("open dir %s: %w", name, err)
	}
	if err := verifyExactDirPerm(st, name); err != nil {
		_ = f.Close()
		return nil, false, err
	}
	return f, true, nil
}

// EnsureTaskDirAt creates (if needed) and opens <topName>/<projectID>/<taskID> (0700) under an open scopeDir.
func EnsureTaskDirAt(scopeDir *os.File, topName, projectID, taskID string) (*os.File, func(), error) {
	topDir, err := EnsurePrivateDirAt(int(scopeDir.Fd()), topName)
	if err != nil {
		return nil, nil, err
	}
	projDir, err := EnsurePrivateDirAt(int(topDir.Fd()), projectID)
	if err != nil {
		_ = topDir.Close()
		return nil, nil, err
	}
	taskDir, err := EnsurePrivateDirAt(int(projDir.Fd()), taskID)
	if err != nil {
		_ = projDir.Close()
		_ = topDir.Close()
		return nil, nil, err
	}
	return taskDir, func() {
		_ = taskDir.Close()
		_ = projDir.Close()
		_ = topDir.Close()
	}, nil
}

// OpenTaskDirAtReadOnly opens an existing 0700 <topName>/<projectID>/<taskID> directory under scopeDir without mutating disk.
func OpenTaskDirAtReadOnly(scopeDir *os.File, topName, projectID, taskID string) (*os.File, bool, error) {
	topDir, exists, err := OpenDirAtReadOnly(int(scopeDir.Fd()), topName)
	if err != nil || !exists {
		return nil, exists, err
	}
	defer topDir.Close()
	projDir, exists, err := OpenDirAtReadOnly(int(topDir.Fd()), projectID)
	if err != nil || !exists {
		return nil, exists, err
	}
	defer projDir.Close()
	taskDir, exists, err := OpenDirAtReadOnly(int(projDir.Fd()), taskID)
	if err != nil || !exists {
		return nil, exists, err
	}
	return taskDir, true, nil
}

func ensureAndOpenDirAt(parentFD int, name string) (*os.File, error) {
	if err := syscall.Mkdirat(parentFD, name, uint32(dirPerm)); err != nil && !errors.Is(err, os.ErrExist) && !errors.Is(err, syscall.EEXIST) {
		return nil, fmt.Errorf("mkdirat %s: %w", name, err)
	}
	f, _, err := openDirAt(parentFD, name)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return nil, fmt.Errorf("%w: directory %s must not be a symlink: %v", ErrInsecurePermissions, name, err)
		}
		return nil, fmt.Errorf("openat dir %s: %w", name, err)
	}
	if err := f.Chmod(dirPerm); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: chmod %s: %v", ErrInsecurePermissions, name, err)
	}
	return f, nil
}

func verifyExactDirPerm(st syscall.Stat_t, label string) error {
	mode := st.Mode & 0o7777
	if mode != uint32(dirPerm) {
		return fmt.Errorf("%w: %s has mode %04o, want %04o", ErrInsecurePermissions, label, mode, dirPerm)
	}
	return nil
}

func verifyExactFilePerm(st syscall.Stat_t, label string) error {
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return fmt.Errorf("%w: %s must be a regular file", ErrInsecurePermissions, label)
	}
	mode := st.Mode & 0o7777
	if mode != uint32(filePerm) {
		return fmt.Errorf("%w: %s has mode %04o, want %04o", ErrInsecurePermissions, label, mode, filePerm)
	}
	return nil
}

func flockRetry(f *os.File, how int, pathLabel string) error {
	for {
		err := syscall.Flock(int(f.Fd()), how)
		if err == nil {
			return nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return fmt.Errorf("flock %s: %w", pathLabel, err)
	}
}

func lockScope(stateDir string, scope Scope) (*scopeLock, error) {
	if !ValidScope(scope) {
		return nil, fmt.Errorf("%w: invalid scope %q", ErrInvalidInput, scope)
	}
	stateF, err := ensureAndOpenDir(stateDir)
	if err != nil {
		return nil, err
	}
	lk, err := lockScopeFromStateFD(int(stateF.Fd()), scope, nil)
	if err != nil {
		_ = stateF.Close()
		return nil, err
	}
	lk.stateDir = stateF
	return lk, nil
}

func lockScopeFromStateFD(stateFD int, scope Scope, forbidDevIno *[2]uint64) (*scopeLock, error) {
	if !ValidScope(scope) {
		return nil, fmt.Errorf("%w: invalid scope %q", ErrInvalidInput, scope)
	}
	scopeF, err := ensureAndOpenDirAt(stateFD, string(scope))
	if err != nil {
		return nil, err
	}
	lockF, err := openOrInitLockFile(scopeF, scope)
	if err != nil {
		_ = scopeF.Close()
		return nil, err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(int(lockF.Fd()), &st); err != nil {
		_ = lockF.Close()
		_ = scopeF.Close()
		return nil, fmt.Errorf("fstat lock file: %w", err)
	}
	if err := verifyExactFilePerm(st, ".lock"); err != nil {
		_ = lockF.Close()
		_ = scopeF.Close()
		return nil, err
	}
	if forbidDevIno != nil && uint64(st.Dev) == forbidDevIno[0] && uint64(st.Ino) == forbidDevIno[1] {
		_ = lockF.Close()
		_ = scopeF.Close()
		return nil, fmt.Errorf("%w: personal and work lock files must be distinct", ErrInsecurePermissions)
	}
	if err := flockRetry(lockF, syscall.LOCK_EX, filepath.Join(string(scope), ".lock")); err != nil {
		_ = lockF.Close()
		_ = scopeF.Close()
		return nil, err
	}
	regF, err := ensureAndOpenDirAt(int(scopeF.Fd()), registryDirName)
	if err != nil {
		_ = lockF.Close()
		_ = scopeF.Close()
		return nil, err
	}
	return &scopeLock{
		scopeDir: scopeF,
		regDir:   regF,
		lockFile: lockF,
		lockDev:  uint64(st.Dev),
		lockIno:  uint64(st.Ino),
	}, nil
}

// openOrInitLockFile opens an existing .lock without creating it. A missing .lock is only
// created (O_EXCL) when no store partition holds data; otherwise it fails closed so a
// replacement inode can never break mutual exclusion with a holder of the old inode.
func openOrInitLockFile(scopeF *os.File, scope Scope) (*os.File, error) {
	const base = syscall.O_RDWR | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	for attempt := 0; attempt < 2; attempt++ {
		fd, err := syscall.Openat(int(scopeF.Fd()), ".lock", base, 0)
		if err == nil {
			return os.NewFile(uintptr(fd), ".lock"), nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: lock file must not be a symlink", ErrInsecurePermissions)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("open lock file %s/.lock: %w", scope, err)
		}
		if err := checkPopulatedWithoutLock(scopeF, scope); err != nil {
			return nil, err
		}
		fd, err = syscall.Openat(int(scopeF.Fd()), ".lock", base|syscall.O_CREAT|syscall.O_EXCL, uint32(filePerm))
		if err == nil {
			lockF := os.NewFile(uintptr(fd), ".lock")
			if cerr := lockF.Chmod(filePerm); cerr != nil {
				_ = lockF.Close()
				return nil, fmt.Errorf("%w: chmod lock file: %v", ErrInsecurePermissions, cerr)
			}
			return lockF, nil
		}
		if !errors.Is(err, syscall.EEXIST) {
			return nil, fmt.Errorf("create lock file %s/.lock: %w", scope, err)
		}
	}
	return nil, fmt.Errorf("%w: lock file for %s changed during initialization", ErrInsecurePermissions, scope)
}

// checkPopulatedWithoutLock fails closed when any store partition under scopeF holds entries.
func checkPopulatedWithoutLock(scopeF *os.File, scope Scope) error {
	for _, subDir := range []string{registryDirName, "checkpoints", "handoffs", "redactions", "exports", "snapshots", "restores", "cache"} {
		subF, subSt, subErr := openDirAt(int(scopeF.Fd()), subDir)
		if subErr != nil {
			if errors.Is(subErr, os.ErrNotExist) {
				continue
			}
			if errors.Is(subErr, syscall.ELOOP) || errors.Is(subErr, syscall.ENOTDIR) {
				return fmt.Errorf("%w: %s dir must not be a symlink: %v", ErrInsecurePermissions, subDir, subErr)
			}
			return fmt.Errorf("open %s dir: %w", subDir, subErr)
		}
		if permErr := verifyExactDirPerm(subSt, subDir); permErr != nil {
			_ = subF.Close()
			return permErr
		}
		names, readErr := subF.Readdirnames(1)
		_ = subF.Close()
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return fmt.Errorf("read %s dir: %w", subDir, readErr)
		}
		if len(names) > 0 {
			return fmt.Errorf("%w: populated %s scope (%s) is missing .lock file", ErrInsecurePermissions, scope, subDir)
		}
	}
	return nil
}

// lockBothScopes opens stateDir once and acquires personal then work lock from that descriptor.
func lockBothScopes(stateDir string) (map[Scope]*scopeLock, func(), error) {
	stateF, err := ensureAndOpenDir(stateDir)
	if err != nil {
		return nil, nil, err
	}
	personalLock, err := lockScopeFromStateFD(int(stateF.Fd()), ScopePersonal, nil)
	if err != nil {
		_ = stateF.Close()
		return nil, nil, err
	}
	forbid := [2]uint64{personalLock.lockDev, personalLock.lockIno}
	workLock, err := lockScopeFromStateFD(int(stateF.Fd()), ScopeWork, &forbid)
	if err != nil {
		personalLock.release()
		_ = stateF.Close()
		return nil, nil, err
	}
	locks := map[Scope]*scopeLock{
		ScopePersonal: personalLock,
		ScopeWork:     workLock,
	}
	return locks, func() {
		workLock.release()
		personalLock.release()
		_ = stateF.Close()
	}, nil
}

func lockScopeReadOnly(stateDir string, scope Scope) (*scopeLock, bool, error) {
	if !ValidScope(scope) {
		return nil, false, fmt.Errorf("%w: invalid scope %q", ErrInvalidInput, scope)
	}
	stateF, stateSt, err := openDirNoFollow(stateDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return nil, false, fmt.Errorf("%w: %s must not be a symlink: %v", ErrInsecurePermissions, stateDir, err)
		}
		return nil, false, fmt.Errorf("open dir %s: %w", stateDir, err)
	}
	if err := verifyExactDirPerm(stateSt, stateDir); err != nil {
		_ = stateF.Close()
		return nil, false, err
	}
	lk, exists, err := lockScopeReadOnlyFromStateFD(int(stateF.Fd()), scope)
	if err != nil || !exists {
		_ = stateF.Close()
		return nil, exists, err
	}
	lk.stateDir = stateF
	return lk, true, nil
}

func lockScopeReadOnlyFromStateFD(stateFD int, scope Scope) (*scopeLock, bool, error) {
	if !ValidScope(scope) {
		return nil, false, fmt.Errorf("%w: invalid scope %q", ErrInvalidInput, scope)
	}
	scopeF, scopeSt, err := openDirAt(stateFD, string(scope))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return nil, false, fmt.Errorf("%w: scope %s must not be a symlink: %v", ErrInsecurePermissions, scope, err)
		}
		return nil, false, fmt.Errorf("open scope %s: %w", scope, err)
	}
	if err := verifyExactDirPerm(scopeSt, string(scope)); err != nil {
		_ = scopeF.Close()
		return nil, false, err
	}

	fd, err := syscall.Openat(int(scopeF.Fd()), ".lock", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Treat an uninitialized/empty scope as empty; fail closed if any store partition has files.
			perr := checkPopulatedWithoutLock(scopeF, scope)
			_ = scopeF.Close()
			return nil, false, perr
		}
		_ = scopeF.Close()
		if errors.Is(err, syscall.ELOOP) {
			return nil, false, fmt.Errorf("%w: lock file must not be a symlink", ErrInsecurePermissions)
		}
		return nil, false, fmt.Errorf("open lock file: %w", err)
	}

	lockF := os.NewFile(uintptr(fd), ".lock")
	var lockSt syscall.Stat_t
	if err := syscall.Fstat(int(lockF.Fd()), &lockSt); err != nil {
		_ = lockF.Close()
		_ = scopeF.Close()
		return nil, false, fmt.Errorf("fstat lock file: %w", err)
	}
	if err := verifyExactFilePerm(lockSt, ".lock"); err != nil {
		_ = lockF.Close()
		_ = scopeF.Close()
		return nil, false, err
	}
	if err := flockRetry(lockF, syscall.LOCK_SH, filepath.Join(string(scope), ".lock")); err != nil {
		_ = lockF.Close()
		_ = scopeF.Close()
		return nil, false, err
	}

	regF, regSt, regErr := openDirAt(int(scopeF.Fd()), registryDirName)
	if regErr != nil {
		if !errors.Is(regErr, os.ErrNotExist) {
			_ = lockF.Close()
			_ = scopeF.Close()
			if errors.Is(regErr, syscall.ELOOP) || errors.Is(regErr, syscall.ENOTDIR) {
				return nil, false, fmt.Errorf("%w: registry dir must not be a symlink: %v", ErrInsecurePermissions, regErr)
			}
			return nil, false, fmt.Errorf("open registry dir: %w", regErr)
		}
		regF = nil
	} else if permErr := verifyExactDirPerm(regSt, registryDirName); permErr != nil {
		_ = regF.Close()
		_ = lockF.Close()
		_ = scopeF.Close()
		return nil, false, permErr
	}

	return &scopeLock{
		scopeDir: scopeF,
		regDir:   regF,
		lockFile: lockF,
		lockDev:  uint64(lockSt.Dev),
		lockIno:  uint64(lockSt.Ino),
	}, true, nil
}

func lockSelectedScopesReadOnly(stateDir string, selected []Scope) (map[Scope]*scopeLock, func(), error) {
	stateF, stateSt, err := openDirNoFollow(stateDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[Scope]*scopeLock{}, func() {}, nil
		}
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return nil, nil, fmt.Errorf("%w: %s must not be a symlink: %v", ErrInsecurePermissions, stateDir, err)
		}
		return nil, nil, fmt.Errorf("open dir %s: %w", stateDir, err)
	}
	if err := verifyExactDirPerm(stateSt, stateDir); err != nil {
		_ = stateF.Close()
		return nil, nil, err
	}

	locksMap := make(map[Scope]*scopeLock, len(selected))
	var ordered []*scopeLock
	releaseAll := func() {
		for i := len(ordered) - 1; i >= 0; i-- {
			ordered[i].release()
		}
		_ = stateF.Close()
	}
	for _, sc := range selected {
		lk, exists, err := lockScopeReadOnlyFromStateFD(int(stateF.Fd()), sc)
		if err != nil {
			releaseAll()
			return nil, nil, err
		}
		if exists && lk != nil {
			locksMap[sc] = lk
			ordered = append(ordered, lk)
		}
	}
	if pLk, pOK := locksMap[ScopePersonal]; pOK {
		if wLk, wOK := locksMap[ScopeWork]; wOK {
			if pLk.lockDev == wLk.lockDev && pLk.lockIno == wLk.lockIno {
				releaseAll()
				return nil, nil, fmt.Errorf("%w: personal and work lock files must be distinct", ErrInsecurePermissions)
			}
		}
	}
	return locksMap, releaseAll, nil
}

type schemaHeader struct {
	SchemaVersion int `json:"schema_version"`
}

// ReadJSONFileAt reads and validates a schema-versioned 0600 JSON file from an open 0700 directory fd.
func ReadJSONFileAt[T any](regDir *os.File, fileName string, defaultVal T, validateRecords func(T) error) (T, error) {
	if err := validateSingleSegment(fileName); err != nil {
		return defaultVal, err
	}
	return readJSONFileAt(regDir, fileName, defaultVal, validateRecords)
}

func readJSONFileAt[T any](regDir *os.File, fileName string, defaultVal T, validateRecords func(T) error) (T, error) {
	if regDir == nil {
		return defaultVal, nil
	}
	fd, err := syscall.Openat(int(regDir.Fd()), fileName, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return defaultVal, nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return defaultVal, fmt.Errorf("%w: store file %s must not be a symlink", ErrInsecurePermissions, fileName)
		}
		return defaultVal, fmt.Errorf("open %s: %w", fileName, err)
	}
	f := os.NewFile(uintptr(fd), fileName)
	defer f.Close()

	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		return defaultVal, fmt.Errorf("fstat %s: %w", fileName, err)
	}
	if err := verifyExactFilePerm(st, fileName); err != nil {
		return defaultVal, err
	}

	data, err := io.ReadAll(io.LimitReader(f, maxStoreJSONBytes+1))
	if err != nil {
		return defaultVal, fmt.Errorf("read %s: %w", fileName, err)
	}
	if len(data) > maxStoreJSONBytes {
		return defaultVal, fmt.Errorf("%w: store file %s exceeds %d bytes", ErrUnsupportedSchema, fileName, maxStoreJSONBytes)
	}
	if len(data) == 0 {
		return defaultVal, fmt.Errorf("%w: empty store file %s", ErrUnsupportedSchema, fileName)
	}

	var hdr schemaHeader
	if err := json.Unmarshal(data, &hdr); err != nil {
		return defaultVal, fmt.Errorf("%w: decode schema header in %s: %v", ErrUnsupportedSchema, fileName, err)
	}
	if hdr.SchemaVersion != SchemaVersion {
		return defaultVal, fmt.Errorf("%w: got schema_version=%d in %s, want %d", ErrUnsupportedSchema, hdr.SchemaVersion, fileName, SchemaVersion)
	}

	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		return defaultVal, fmt.Errorf("decode %s: %w", fileName, err)
	}
	if validateRecords != nil {
		if err := validateRecords(out); err != nil {
			return defaultVal, err
		}
	}
	return out, nil
}

// WriteJSONAtomicAt writes a 0600 JSON file atomically via Openat + Renameat + dir.Sync on regDir.
func WriteJSONAtomicAt(regDir *os.File, fileName string, v any) error {
	if err := validateSingleSegment(fileName); err != nil {
		return err
	}
	return writeJSONAtomicAt(regDir, fileName, v)
}

func writeJSONAtomicAt(regDir *os.File, fileName string, v any) error {
	payload, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", fileName, err)
	}
	payload = append(payload, '\n')
	if len(payload) > maxStoreJSONBytes {
		return fmt.Errorf("%w: serialized %s exceeds %d bytes", ErrInvalidInput, fileName, maxStoreJSONBytes)
	}
	return writeBytesAtomicAt(regDir, fileName, payload)
}

// WriteBytesAtomicAt writes raw bytes as a 0600 regular file atomically via Openat + Renameat + dir.Sync.
func WriteBytesAtomicAt(dir *os.File, fileName string, payload []byte) error {
	if err := validateSingleSegment(fileName); err != nil {
		return err
	}
	return writeBytesAtomicAt(dir, fileName, payload)
}

func writeBytesAtomicAt(regDir *os.File, fileName string, payload []byte) error {
	if regDir == nil {
		return fmt.Errorf("registry directory descriptor is nil")
	}

	var randBytes [8]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		return fmt.Errorf("generate temp name: %w", err)
	}
	tmpName := ".tmp-" + hex.EncodeToString(randBytes[:])
	regFD := int(regDir.Fd())

	fd, err := syscall.Openat(regFD, tmpName, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, uint32(filePerm))
	if err != nil {
		return fmt.Errorf("create temp file %s: %w", tmpName, err)
	}
	tmp := os.NewFile(uintptr(fd), tmpName)
	cleanup := true
	defer func() {
		if cleanup {
			_ = syscall.Unlinkat(regFD, tmpName)
		}
	}()

	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := syscall.Renameat(regFD, tmpName, regFD, fileName); err != nil {
		return fmt.Errorf("rename %s: %w", fileName, err)
	}
	cleanup = false

	if err := regDir.Sync(); err != nil {
		return fmt.Errorf("%w: %s renamed, inspect revision before retrying: %v", ErrDurabilityUncertain, fileName, err)
	}
	return nil
}

// OpenAbsDirChainNoFollow pins an absolute directory without following symlinks in its ancestors.
func OpenAbsDirChainNoFollow(absDir string) (*os.File, error) {
	cleaned := filepath.Clean(absDir)
	if !filepath.IsAbs(cleaned) {
		return nil, fmt.Errorf("directory %q is not absolute", absDir)
	}
	curFD, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	cur := os.NewFile(uintptr(curFD), "/")
	trimmed := strings.TrimPrefix(cleaned, string(filepath.Separator))
	if trimmed == "" {
		return cur, nil
	}
	for _, seg := range strings.Split(trimmed, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		nextFD, err := syscall.Openat(int(cur.Fd()), seg, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		_ = cur.Close()
		if err != nil {
			if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
				return nil, fmt.Errorf("%w: symlinked or non-directory component %q: %w", ErrInsecurePermissions, seg, err)
			}
			return nil, err
		}
		var st syscall.Stat_t
		if err := syscall.Fstat(nextFD, &st); err != nil {
			_ = syscall.Close(nextFD)
			return nil, err
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			_ = syscall.Close(nextFD)
			return nil, fmt.Errorf("%w: non-directory component %q: %w", ErrInsecurePermissions, seg, syscall.ENOTDIR)
		}
		cur = os.NewFile(uintptr(nextFD), seg)
	}
	return cur, nil
}
