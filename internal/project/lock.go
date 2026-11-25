package project

import (
	"encoding/json"
	"errors"
	"fmt"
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

func ensurePrivateDir(dir string) error {
	info, err := os.Lstat(dir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: directory %s must not be a symlink", ErrInsecurePermissions, dir)
		}
		if !info.IsDir() {
			return fmt.Errorf("%w: %s is not a directory", ErrInsecurePermissions, dir)
		}
		if err := os.Chmod(dir, dirPerm); err != nil {
			return fmt.Errorf("%w: chmod %s: %v", ErrInsecurePermissions, dir, err)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("lstat %s: %w", dir, err)
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("create dir %s: %w", dir, err)
	}
	if err := os.Chmod(dir, dirPerm); err != nil {
		return fmt.Errorf("%w: chmod %s: %v", ErrInsecurePermissions, dir, err)
	}
	return nil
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

func lockScope(stateDir string, scope Scope) (*scopeLock, error) {
	scopeDir, _, err := ensureScopeDirs(stateDir, scope)
	if err != nil {
		return nil, err
	}
	lockPath := filepath.Join(scopeDir, ".lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, filePerm)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", lockPath, err)
	}
	if err := os.Chmod(lockPath, filePerm); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: chmod lock file %s: %v", ErrInsecurePermissions, lockPath, err)
	}
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err == nil {
			break
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		_ = f.Close()
		return nil, fmt.Errorf("flock %s: %w", lockPath, err)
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

type schemaHeader struct {
	SchemaVersion int `json:"schema_version"`
}

func readJSONFile[T any](path string, defaultVal T, validateRecords func(T) error) (T, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return defaultVal, nil
		}
		return defaultVal, fmt.Errorf("stat %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return defaultVal, fmt.Errorf("%w: store file %s must not be a symlink", ErrInsecurePermissions, filepath.Base(path))
	}
	if !info.Mode().IsRegular() {
		return defaultVal, fmt.Errorf("%w: store file %s must be a regular file", ErrInsecurePermissions, filepath.Base(path))
	}
	if info.Mode().Perm()&0o077 != 0 {
		return defaultVal, fmt.Errorf("%w: store file %s has permissive mode %o", ErrInsecurePermissions, filepath.Base(path), info.Mode().Perm())
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return defaultVal, fmt.Errorf("read %s: %w", path, err)
	}
	if len(data) == 0 {
		return defaultVal, fmt.Errorf("%w: empty store file %s", ErrUnsupportedSchema, filepath.Base(path))
	}

	var hdr schemaHeader
	if err := json.Unmarshal(data, &hdr); err != nil {
		return defaultVal, fmt.Errorf("%w: decode schema header in %s: %v", ErrUnsupportedSchema, filepath.Base(path), err)
	}
	if hdr.SchemaVersion != SchemaVersion {
		return defaultVal, fmt.Errorf("%w: got schema_version=%d in %s, want %d", ErrUnsupportedSchema, hdr.SchemaVersion, filepath.Base(path), SchemaVersion)
	}

	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		return defaultVal, fmt.Errorf("decode %s: %w", filepath.Base(path), err)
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

	// Sync parent directory to persist the directory entry rename.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
