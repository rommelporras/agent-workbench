package project

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const (
	dirPerm  os.FileMode = 0o700
	filePerm os.FileMode = 0o600
)

type scopeLock struct {
	file *os.File
}

func (l *scopeLock) release() {
	if l == nil || l.file == nil {
		return
	}
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	_ = l.file.Close()
	l.file = nil
}

func openDirNoFollow(dir string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !info.IsDir() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: %s is not a directory", ErrInsecurePermissions, dir)
	}
	return f, info, nil
}

func ensurePrivateDir(dir string) error {
	f, _, err := openDirNoFollow(dir)
	if err == nil {
		defer f.Close()
		if err := f.Chmod(dirPerm); err != nil {
			return fmt.Errorf("%w: chmod %s: %v", ErrInsecurePermissions, dir, err)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return fmt.Errorf("%w: directory %s must not be a symlink: %v", ErrInsecurePermissions, dir, err)
		}
		return fmt.Errorf("open dir %s: %w", dir, err)
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("create dir %s: %w", dir, err)
	}
	f, _, err = openDirNoFollow(dir)
	if err != nil {
		return fmt.Errorf("%w: reopen dir %s: %v", ErrInsecurePermissions, dir, err)
	}
	defer f.Close()
	if err := f.Chmod(dirPerm); err != nil {
		return fmt.Errorf("%w: chmod %s: %v", ErrInsecurePermissions, dir, err)
	}
	return nil
}

func verifyPrivateDirReadOnly(dir string) (bool, error) {
	f, info, err := openDirNoFollow(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return false, fmt.Errorf("%w: %s must not be a symlink: %v", ErrInsecurePermissions, dir, err)
		}
		return false, fmt.Errorf("open dir %s: %w", dir, err)
	}
	_ = f.Close()
	if info.Mode().Perm()&0o077 != 0 {
		return false, fmt.Errorf("%w: %s has mode %o", ErrInsecurePermissions, dir, info.Mode().Perm())
	}
	return true, nil
}

func ensureScopeDirs(stateDir string, scope Scope) (string, string, error) {
	if !ValidScope(scope) {
		return "", "", fmt.Errorf("%w: invalid scope %q", ErrInvalidInput, scope)
	}
	if err := ensurePrivateDir(stateDir); err != nil {
		return "", "", err
	}
	scopeDir := filepath.Join(stateDir, string(scope))
	if err := ensurePrivateDir(scopeDir); err != nil {
		return "", "", err
	}
	registryDir := filepath.Join(scopeDir, registryDirName)
	if err := ensurePrivateDir(registryDir); err != nil {
		return "", "", err
	}
	return scopeDir, registryDir, nil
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
	scopeDir, _, err := ensureScopeDirs(stateDir, scope)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(scopeDir)
	if err != nil {
		return nil, fmt.Errorf("open scope root %s: %w", scopeDir, err)
	}
	defer root.Close()

	f, err := root.OpenFile(".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, filePerm)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s/.lock: %w", scopeDir, err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat lock file: %w", err)
	}
	if !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: lock file must be a regular file", ErrInsecurePermissions)
	}
	if err := f.Chmod(filePerm); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: chmod lock file: %v", ErrInsecurePermissions, err)
	}
	if err := flockRetry(f, syscall.LOCK_EX, filepath.Join(scopeDir, ".lock")); err != nil {
		_ = f.Close()
		return nil, err
	}
	return &scopeLock{file: f}, nil
}

// lockBothScopes acquires personal then work lock in canonical order to avoid AB-BA deadlocks.
func lockBothScopes(stateDir string) (func(), error) {
	personalLock, err := lockScope(stateDir, ScopePersonal)
	if err != nil {
		return nil, err
	}
	workLock, err := lockScope(stateDir, ScopeWork)
	if err != nil {
		personalLock.release()
		return nil, err
	}
	return func() {
		workLock.release()
		personalLock.release()
	}, nil
}

func lockScopeReadOnly(stateDir string, scope Scope) (*scopeLock, bool, error) {
	if !ValidScope(scope) {
		return nil, false, fmt.Errorf("%w: invalid scope %q", ErrInvalidInput, scope)
	}
	stateExists, err := verifyPrivateDirReadOnly(stateDir)
	if err != nil || !stateExists {
		return nil, false, err
	}
	scopeDir := filepath.Join(stateDir, string(scope))
	scopeExists, err := verifyPrivateDirReadOnly(scopeDir)
	if err != nil || !scopeExists {
		return nil, false, err
	}
	root, err := os.OpenRoot(scopeDir)
	if err != nil {
		return nil, false, fmt.Errorf("open scope root %s: %w", scopeDir, err)
	}
	defer root.Close()

	f, err := root.OpenFile(".lock", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, true, nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return nil, false, fmt.Errorf("%w: lock file must not be a symlink", ErrInsecurePermissions)
		}
		return nil, false, fmt.Errorf("open lock file: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, false, fmt.Errorf("stat lock file: %w", err)
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
		_ = f.Close()
		return nil, false, fmt.Errorf("%w: lock file has insecure type or mode %o", ErrInsecurePermissions, st.Mode().Perm())
	}
	if err := flockRetry(f, syscall.LOCK_SH, filepath.Join(scopeDir, ".lock")); err != nil {
		_ = f.Close()
		return nil, false, err
	}
	return &scopeLock{file: f}, true, nil
}

func lockSelectedScopesReadOnly(stateDir string, selected []Scope) (func(), map[Scope]bool, error) {
	existsMap := make(map[Scope]bool, len(selected))
	var locks []*scopeLock
	releaseAll := func() {
		for i := len(locks) - 1; i >= 0; i-- {
			locks[i].release()
		}
	}
	for _, sc := range selected {
		lk, exists, err := lockScopeReadOnly(stateDir, sc)
		if err != nil {
			releaseAll()
			return nil, nil, err
		}
		existsMap[sc] = exists
		if lk != nil {
			locks = append(locks, lk)
		}
	}
	return releaseAll, existsMap, nil
}

type schemaHeader struct {
	SchemaVersion int `json:"schema_version"`
}

func readJSONFile[T any](path string, defaultVal T, validateRecords func(T) error) (T, error) {
	dir := filepath.Dir(path)
	base := filepath.Base(path)

	dirExists, err := verifyPrivateDirReadOnly(dir)
	if err != nil {
		return defaultVal, err
	}
	if !dirExists {
		return defaultVal, nil
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return defaultVal, fmt.Errorf("open dir %s: %w", dir, err)
	}
	defer root.Close()

	f, err := root.OpenFile(base, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return defaultVal, nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return defaultVal, fmt.Errorf("%w: store file %s must not be a symlink", ErrInsecurePermissions, base)
		}
		return defaultVal, fmt.Errorf("open %s: %w", base, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return defaultVal, fmt.Errorf("stat %s: %w", base, err)
	}
	if !info.Mode().IsRegular() {
		return defaultVal, fmt.Errorf("%w: store file %s must be a regular file", ErrInsecurePermissions, base)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return defaultVal, fmt.Errorf("%w: store file %s has permissive mode %o", ErrInsecurePermissions, base, info.Mode().Perm())
	}

	data, err := io.ReadAll(f)
	if err != nil {
		return defaultVal, fmt.Errorf("read %s: %w", base, err)
	}
	if len(data) == 0 {
		return defaultVal, fmt.Errorf("%w: empty store file %s", ErrUnsupportedSchema, base)
	}

	var hdr schemaHeader
	if err := json.Unmarshal(data, &hdr); err != nil {
		return defaultVal, fmt.Errorf("%w: decode schema header in %s: %v", ErrUnsupportedSchema, base, err)
	}
	if hdr.SchemaVersion != SchemaVersion {
		return defaultVal, fmt.Errorf("%w: got schema_version=%d in %s, want %d", ErrUnsupportedSchema, hdr.SchemaVersion, base, SchemaVersion)
	}

	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		return defaultVal, fmt.Errorf("decode %s: %w", base, err)
	}
	if validateRecords != nil {
		if err := validateRecords(out); err != nil {
			return defaultVal, err
		}
	}
	return out, nil
}

func writeJSONAtomic(path string, v any) error {
	dir := filepath.Dir(path)
	if err := ensurePrivateDir(dir); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", filepath.Base(path), err)
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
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
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename %s: %w", filepath.Base(path), err)
	}
	cleanup = false

	d, _, err := openDirNoFollow(dir)
	if err != nil {
		return fmt.Errorf("%w: %s renamed, inspect revision before retrying: %v", ErrDurabilityUncertain, filepath.Base(path), err)
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return fmt.Errorf("%w: %s renamed, inspect revision before retrying: %v", ErrDurabilityUncertain, filepath.Base(path), err)
	}
	if err := d.Close(); err != nil {
		return fmt.Errorf("%w: %s renamed, inspect revision before retrying: %v", ErrDurabilityUncertain, filepath.Base(path), err)
	}
	return nil
}
