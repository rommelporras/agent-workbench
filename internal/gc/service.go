package gc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/executil"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

const (
	maxPreviewBytes = 16 << 20
	gitGCTimeout    = 60 * time.Second
)

var protectedDirs = []string{"registry", "checkpoints", "handoffs", "exports"}

// Service executes CLI-only, dry-run-by-default retention cleanup for one scope.
type Service struct {
	store *project.Store
	now   func() time.Time
}

// NewService constructs a GC Service over the project store.
func NewService(store *project.Store) (*Service, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: store is required", project.ErrInvalidInput)
	}
	return &Service{
		store: store,
		now:   func() time.Time { return time.Now().UTC() },
	}, nil
}

type previewExpiry struct {
	ExpiresAt time.Time `json:"expires_at"`
}

type pendingUnlink struct {
	dir     *os.File
	name    string
	target  string
	relPath string
	reason  string
	size    int64
}

// Run inspects (and when opts.Apply is true, deletes) eligible disposable artifacts in opts.Scope.
// Authoritative directories (registry/, checkpoints/, handoffs/, exports/) are never modified.
func (s *Service) Run(ctx context.Context, opts Options) (Report, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !project.ValidScope(opts.Scope) {
		return Report{}, fmt.Errorf("%w: invalid scope %q", project.ErrInvalidInput, opts.Scope)
	}
	maxAge := opts.MaxAgeDays
	if maxAge == 0 {
		maxAge = DefaultMaxAgeDays
	}
	if maxAge < 1 || maxAge > MaxMaxAgeDays {
		return Report{}, fmt.Errorf("%w: max-age-days must be between 1 and %d", project.ErrInvalidInput, MaxMaxAgeDays)
	}

	now := s.now().UTC()
	cutoff := now.Add(-time.Duration(maxAge) * 24 * time.Hour)
	rep := Report{
		GeneratedAt:    now,
		Scope:          opts.Scope,
		DryRun:         !opts.Apply,
		MaxAgeDays:     maxAge,
		PruneSnapshots: opts.PruneSnapshots,
		Candidates:     []Candidate{},
		ProtectedDirs:  append([]string(nil), protectedDirs...),
	}

	var runErr error
	if opts.Apply {
		runErr = s.store.WithScopeWriteLockFD(opts.Scope, func(scopeDir, lockFile *os.File) error {
			return s.processScope(ctx, scopeDir, lockFile, opts, now, cutoff, &rep)
		})
	} else {
		runErr = s.store.WithScopeReadLock(opts.Scope, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				return nil
			}
			return s.processScope(ctx, scopeDir, nil, opts, now, cutoff, &rep)
		})
	}
	if runErr != nil {
		sort.Slice(rep.Candidates, func(i, j int) bool {
			if rep.Candidates[i].Target != rep.Candidates[j].Target {
				return rep.Candidates[i].Target < rep.Candidates[j].Target
			}
			return rep.Candidates[i].RelPath < rep.Candidates[j].RelPath
		})
		return rep, runErr
	}

	sort.Slice(rep.Candidates, func(i, j int) bool {
		if rep.Candidates[i].Target != rep.Candidates[j].Target {
			return rep.Candidates[i].Target < rep.Candidates[j].Target
		}
		return rep.Candidates[i].RelPath < rep.Candidates[j].RelPath
	})
	return rep, nil
}

func (s *Service) processScope(ctx context.Context, scopeDir, lockFile *os.File, opts Options, now, cutoff time.Time, rep *Report) error {
	var openDirs []*os.File
	defer func() {
		for i := len(openDirs) - 1; i >= 0; i-- {
			_ = openDirs[i].Close()
		}
	}()

	var unlinks []pendingUnlink
	if err := s.collectRestorePreviewCandidates(scopeDir, now, cutoff, &openDirs, &unlinks); err != nil {
		return err
	}
	if err := s.collectCacheCandidates(scopeDir, &openDirs, &unlinks); err != nil {
		return err
	}

	var gitDirF *os.File
	if opts.PruneSnapshots {
		var err error
		gitDirF, err = s.preflightSnapshotsGit(scopeDir, &openDirs)
		if err != nil {
			return err
		}
	}

	// Execute mutations only after all directories and entries have passed confinement checks.
	for _, u := range unlinks {
		action := "would_delete"
		if opts.Apply {
			if err := syscall.Unlinkat(int(u.dir.Fd()), u.name); err != nil {
				return fmt.Errorf("unlink %s: %w", u.relPath, err)
			}
			action = "delete"
			rep.DeletedCount++
			rep.ReclaimedBytes += u.size
		}
		rep.Candidates = append(rep.Candidates, Candidate{
			Target:    u.target,
			RelPath:   u.relPath,
			Action:    action,
			Reason:    u.reason,
			SizeBytes: u.size,
		})
	}

	if opts.PruneSnapshots && gitDirF != nil {
		if !opts.Apply {
			rep.Candidates = append(rep.Candidates, Candidate{
				Target:  "snapshots_git",
				RelPath: "snapshots/configs.git",
				Action:  "would_prune",
				Reason:  "git_gc_prune_now",
			})
			return nil
		}

		// Always tighten permissions in configs.git even if git gc fails partway.
		var gcErr error
		func() {
			defer func() {
				if tErr := verifyPrivateTreeAt(gitDirF, true); tErr != nil && gcErr == nil {
					gcErr = tErr
				}
			}()
			gcErr = runBoundedGitGC(ctx, gitDirF, lockFile)
		}()
		if gcErr != nil {
			return gcErr
		}

		rep.SnapshotsPruned = true
		rep.Candidates = append(rep.Candidates, Candidate{
			Target:  "snapshots_git",
			RelPath: "snapshots/configs.git",
			Action:  "prune",
			Reason:  "git_gc_prune_now",
		})
	}
	return nil
}

func (s *Service) collectRestorePreviewCandidates(scopeDir *os.File, now, cutoff time.Time, openDirs *[]*os.File, out *[]pendingUnlink) error {
	restoresDir, exists, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), "restores")
	if err != nil || !exists || restoresDir == nil {
		return err
	}
	defer restoresDir.Close()

	previewsDir, exists, err := project.OpenDirAtReadOnly(int(restoresDir.Fd()), "previews")
	if err != nil || !exists || previewsDir == nil {
		return err
	}
	*openDirs = append(*openDirs, previewsDir)

	entries, err := previewsDir.ReadDir(-1)
	if err != nil {
		return fmt.Errorf("read restores/previews: %w", err)
	}
	parentFD := int(previewsDir.Fd())
	for _, ent := range entries {
		name := ent.Name()
		if ent.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink %q is not permitted in restores/previews", project.ErrInsecurePermissions, name)
		}
		if ent.IsDir() {
			return fmt.Errorf("%w: unexpected directory %q in restores/previews", project.ErrInsecurePermissions, name)
		}

		f, st, err := openRegularNoFollowAt(parentFD, name, "restores/previews", true)
		if err != nil {
			return err
		}
		reason, eligible := inspectPreviewCandidate(f, st, name, now, cutoff)
		_ = f.Close()
		if !eligible {
			continue
		}
		*out = append(*out, pendingUnlink{
			dir:     previewsDir,
			name:    name,
			target:  "restore_preview",
			relPath: "restores/previews/" + name,
			reason:  reason,
			size:    st.Size,
		})
	}
	return nil
}

func inspectPreviewCandidate(f *os.File, st syscall.Stat_t, name string, now, cutoff time.Time) (string, bool) {
	mtime := time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UTC()
	if strings.HasPrefix(name, ".tmp-") {
		return "stale_temp", true
	}
	if !strings.HasSuffix(name, ".json") {
		return "", false
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxPreviewBytes+1))
	if err == nil && len(raw) > 0 && len(raw) <= maxPreviewBytes {
		var p previewExpiry
		if json.Unmarshal(raw, &p) == nil && !p.ExpiresAt.IsZero() {
			if p.ExpiresAt.Before(now) {
				return "expired", true
			}
			if mtime.Before(cutoff) {
				return "older_than_max_age", true
			}
			return "", false
		}
	}
	if mtime.Before(cutoff) {
		return "older_than_max_age", true
	}
	return "", false
}

func (s *Service) collectCacheCandidates(scopeDir *os.File, openDirs *[]*os.File, out *[]pendingUnlink) error {
	cacheDir, exists, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), "cache")
	if err != nil || !exists || cacheDir == nil {
		return err
	}
	*openDirs = append(*openDirs, cacheDir)

	entries, err := cacheDir.ReadDir(-1)
	if err != nil {
		return fmt.Errorf("read cache: %w", err)
	}
	parentFD := int(cacheDir.Fd())
	for _, ent := range entries {
		name := ent.Name()
		if ent.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink %q is not permitted in cache", project.ErrInsecurePermissions, name)
		}
		if ent.IsDir() {
			return fmt.Errorf("%w: unexpected directory %q in cache", project.ErrInsecurePermissions, name)
		}

		f, st, err := openRegularNoFollowAt(parentFD, name, "cache", true)
		if err != nil {
			return err
		}
		_ = f.Close()

		reason := ""
		switch {
		case name == "search-index.json":
			reason = "disposable_search_cache"
		case strings.HasPrefix(name, ".tmp-"):
			reason = "stale_temp"
		default:
			continue
		}
		*out = append(*out, pendingUnlink{
			dir:     cacheDir,
			name:    name,
			target:  "cache",
			relPath: "cache/" + name,
			reason:  reason,
			size:    st.Size,
		})
	}
	return nil
}

func (s *Service) preflightSnapshotsGit(scopeDir *os.File, openDirs *[]*os.File) (*os.File, error) {
	snapshotsDir, exists, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), "snapshots")
	if err != nil || !exists || snapshotsDir == nil {
		return nil, err
	}
	defer snapshotsDir.Close()

	gitDirF, exists, err := project.OpenDirAtReadOnly(int(snapshotsDir.Fd()), "configs.git")
	if err != nil || !exists || gitDirF == nil {
		return nil, err
	}
	*openDirs = append(*openDirs, gitDirF)

	// Preflight-validate the entire tree read-only before any unlink or chmod.
	if err := verifyPrivateTreeAt(gitDirF, false); err != nil {
		return nil, err
	}
	if err := validateStandaloneBareGitRepo(gitDirF); err != nil {
		return nil, err
	}
	return gitDirF, nil
}

func validateStandaloneBareGitRepo(gitDirF *os.File) error {
	gitFD := int(gitDirF.Fd())
	for _, forbidden := range []string{"commondir", "gitdir"} {
		if fd, err := syscall.Openat(gitFD, forbidden, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0); err == nil || !errors.Is(err, os.ErrNotExist) {
			if err == nil {
				_ = syscall.Close(fd)
			}
			return fmt.Errorf("%w: forbidden redirect file %q in configs.git", project.ErrInsecurePermissions, forbidden)
		}
	}

	headF, _, err := openRegularNoFollowAt(gitFD, "HEAD", "configs.git", true)
	if err != nil {
		return fmt.Errorf("%w: configs.git missing valid HEAD: %v", project.ErrInsecurePermissions, err)
	}
	_ = headF.Close()

	cfgF, _, err := openRegularNoFollowAt(gitFD, "config", "configs.git", true)
	if err != nil {
		return fmt.Errorf("%w: configs.git missing valid config: %v", project.ErrInsecurePermissions, err)
	}
	defer cfgF.Close()
	if err := validateConfigsGitConfig(cfgF); err != nil {
		return err
	}

	for _, reqDir := range []string{"objects", "refs"} {
		subF, exists, dErr := project.OpenDirAtReadOnly(gitFD, reqDir)
		if dErr != nil {
			return dErr
		}
		if !exists || subF == nil {
			return fmt.Errorf("%w: configs.git missing required directory %q", project.ErrInsecurePermissions, reqDir)
		}
		if reqDir == "objects" {
			infoF, infoExists, infoErr := project.OpenDirAtReadOnly(int(subF.Fd()), "info")
			if infoErr != nil {
				_ = subF.Close()
				return infoErr
			}
			if infoExists && infoF != nil {
				for _, alt := range []string{"alternates", "http-alternates"} {
					if fd, aErr := syscall.Openat(int(infoF.Fd()), alt, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0); aErr == nil || !errors.Is(aErr, os.ErrNotExist) {
						if aErr == nil {
							_ = syscall.Close(fd)
						}
						_ = infoF.Close()
						_ = subF.Close()
						return fmt.Errorf("%w: forbidden alternates file %q in configs.git/objects/info", project.ErrInsecurePermissions, alt)
					}
				}
				_ = infoF.Close()
			}
		}
		_ = subF.Close()
	}
	return nil
}

func validateConfigsGitConfig(cfgF *os.File) error {
	raw, err := io.ReadAll(io.LimitReader(cfgF, 64*1024+1))
	if err != nil {
		return fmt.Errorf("read configs.git/config: %w", err)
	}
	if len(raw) > 64*1024 {
		return fmt.Errorf("%w: configs.git/config exceeds 64 KiB", project.ErrInsecurePermissions)
	}

	section := ""
	hasBareTrue := false
	hasFormatZero := false
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") {
			if !strings.HasSuffix(trimmed, "]") {
				return fmt.Errorf("%w: malformed section header in configs.git/config", project.ErrInsecurePermissions)
			}
			secName := strings.ToLower(strings.TrimSpace(trimmed[1 : len(trimmed)-1]))
			if secName != "core" && secName != "receive" {
				return fmt.Errorf("%w: disallowed git config section [%s] in configs.git/config", project.ErrInsecurePermissions, secName)
			}
			section = secName
			continue
		}
		if section == "" {
			return fmt.Errorf("%w: git config entry outside section in configs.git/config", project.ErrInsecurePermissions)
		}
		eq := strings.IndexByte(trimmed, '=')
		if eq < 0 {
			return fmt.Errorf("%w: disallowed valueless key in configs.git/config", project.ErrInsecurePermissions)
		}
		key := strings.ToLower(strings.TrimSpace(trimmed[:eq]))
		val := strings.TrimSpace(trimmed[eq+1:])
		if idx := strings.IndexAny(val, "#;"); idx >= 0 {
			val = strings.TrimSpace(val[:idx])
		}
		switch section {
		case "core":
			switch key {
			case "repositoryformatversion":
				if val != "0" {
					return fmt.Errorf("%w: unsupported core.repositoryformatversion=%q in configs.git/config", project.ErrInsecurePermissions, val)
				}
				hasFormatZero = true
			case "bare":
				if !strings.EqualFold(val, "true") {
					return fmt.Errorf("%w: configs.git/config must set core.bare=true", project.ErrInsecurePermissions)
				}
				hasBareTrue = true
			case "filemode", "sharedrepository", "logallrefupdates", "ignorecase", "precomposeunicode":
				// Safe bare-repo core keys emitted by git init --bare --shared=0600.
			default:
				return fmt.Errorf("%w: disallowed git config key core.%s in configs.git/config", project.ErrInsecurePermissions, key)
			}
		case "receive":
			if key != "denynonfastforwards" || !strings.EqualFold(val, "true") {
				return fmt.Errorf("%w: disallowed git config key receive.%s=%q in configs.git/config", project.ErrInsecurePermissions, key, val)
			}
		}
	}
	if !hasFormatZero || !hasBareTrue {
		return fmt.Errorf("%w: configs.git/config missing core.repositoryformatversion=0 or core.bare=true", project.ErrInsecurePermissions)
	}
	return nil
}

func openRegularNoFollowAt(parentFD int, name, dirLabel string, requireExactMode bool) (*os.File, syscall.Stat_t, error) {
	var st syscall.Stat_t
	fd, err := syscall.Openat(parentFD, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENXIO) {
			return nil, st, fmt.Errorf("%w: unsafe entry %q in %s: %v", project.ErrInsecurePermissions, name, dirLabel, err)
		}
		return nil, st, fmt.Errorf("open %s/%s: %w", dirLabel, name, err)
	}
	f := os.NewFile(uintptr(fd), name)
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = f.Close()
		return nil, st, fmt.Errorf("fstat %s/%s: %w", dirLabel, name, err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		_ = f.Close()
		return nil, st, fmt.Errorf("%w: %s/%s must be a regular file", project.ErrInsecurePermissions, dirLabel, name)
	}
	if st.Nlink != 1 {
		_ = f.Close()
		return nil, st, fmt.Errorf("%w: %s/%s must not be hard-linked (nlink=%d)", project.ErrInsecurePermissions, dirLabel, name, st.Nlink)
	}
	if requireExactMode {
		if mode := st.Mode & 0o7777; mode != 0o600 {
			_ = f.Close()
			return nil, st, fmt.Errorf("%w: %s/%s has mode %04o, want 0600", project.ErrInsecurePermissions, dirLabel, name, mode)
		}
	}
	return f, st, nil
}

func verifyPrivateTreeAt(dirF *os.File, tighten bool) error {
	if tighten {
		if err := dirF.Chmod(0o700); err != nil {
			return err
		}
	}
	if _, err := dirF.Seek(0, 0); err != nil {
		return err
	}
	entries, err := dirF.ReadDir(-1)
	if err != nil {
		return err
	}
	parentFD := int(dirF.Fd())
	for _, ent := range entries {
		name := ent.Name()
		if ent.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink %q is not permitted in configs.git", project.ErrInsecurePermissions, name)
		}
		if ent.IsDir() {
			subFD, openErr := syscall.Openat(parentFD, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if openErr != nil {
				if errors.Is(openErr, syscall.ELOOP) || errors.Is(openErr, syscall.ENOTDIR) || errors.Is(openErr, syscall.ENXIO) {
					return fmt.Errorf("%w: %q in configs.git must be a directory: %v", project.ErrInsecurePermissions, name, openErr)
				}
				return openErr
			}
			subF := os.NewFile(uintptr(subFD), name)
			subErr := verifyPrivateTreeAt(subF, tighten)
			_ = subF.Close()
			if subErr != nil {
				return subErr
			}
			continue
		}
		// In preflight (tighten=false), require exact 0600 mode; in post-Git cleanup (tighten=true),
		// verify regular type and single link before normalizing read-only pack files to 0600.
		f, _, openErr := openRegularNoFollowAt(parentFD, name, "configs.git", !tighten)
		if openErr != nil {
			return openErr
		}
		if tighten {
			if chmodErr := f.Chmod(0o600); chmodErr != nil {
				_ = f.Close()
				return chmodErr
			}
		}
		_ = f.Close()
	}
	return nil
}

func runBoundedGitGC(ctx context.Context, gitDirF, lockFile *os.File) error {
	gitPath, err := exec.LookPath("git")
	if err != nil {
		return fmt.Errorf("locate git binary: %w", err)
	}
	runCtx, cancel := context.WithTimeout(ctx, gitGCTimeout)
	defer cancel()

	shArgs := []string{
		"-c", `umask 077 && exec "$@"`, "agw-git", gitPath,
		"--git-dir=/proc/self/fd/3",
		"--no-optional-locks",
		"-c", "core.sharedRepository=0600",
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.autocrlf=false",
		"-c", "core.quotePath=false",
		"-c", "core.sshCommand=/bin/false",
		"-c", "credential.helper=",
		"gc", "--prune=now",
	}
	cmd := exec.CommandContext(runCtx, "/bin/sh", shArgs...)
	cmd.Dir = "/"
	cmd.Env = executil.SanitizedGitEnv()
	if lockFile != nil {
		cmd.ExtraFiles = []*os.File{gitDirF, lockFile}
	} else {
		cmd.ExtraFiles = []*os.File{gitDirF}
	}
	executil.ConfigureProcessGroup(cmd, 0)
	outBuf := &executil.BoundedBuffer{Limit: 64 << 10, OnTruncate: cancel}
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("git gc --prune=now failed: %w (%s)", err, strings.TrimSpace(outBuf.String()))
	}
	if outBuf.Truncated() {
		return fmt.Errorf("git gc --prune=now output exceeded buffer limit")
	}
	return nil
}
