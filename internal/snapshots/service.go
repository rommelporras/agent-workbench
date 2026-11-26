package snapshots

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/configstudio"
	"github.com/agent-workbench/agent-workbench/internal/project"
	"github.com/agent-workbench/agent-workbench/internal/redaction"
)

const snapshotGitTimeout = 10 * time.Second

// Service manages Milestone 6 allowlisted ConfigSnapshots in per-scope configs.git stores.
type Service struct {
	store                     *project.Store
	cs                        *configstudio.Service
	afterScanBeforeWriteHook  func() error
	beforeManifestPublishHook func() error
}

// NewService constructs a snapshot Service backed by store and configstudio cs.
func NewService(store *project.Store, cs *configstudio.Service) (*Service, error) {
	if store == nil || cs == nil {
		return nil, fmt.Errorf("%w: store and configstudio service are required", ErrInvalidInput)
	}
	return &Service{
		store: store,
		cs:    cs,
	}, nil
}

// CreateSnapshot collects bounded ext4 file buffers, secret-scans each exact buffer before
// Git object creation, writes blobs/trees/commits into per-scope configs.git under the scope lock,
// and publishes an atomic manifest with crash-recovery reconciliation.
func (s *Service) CreateSnapshot(input CreateSnapshotInput, allowedScopes ...project.Scope) (ConfigSnapshot, error) {
	if !project.IsValidConfigRootID(input.RootID) {
		return ConfigSnapshot{}, fmt.Errorf("%w: invalid config_root_id %q", ErrInvalidInput, input.RootID)
	}
	reason, err := validateReason(input.Reason)
	if err != nil {
		return ConfigSnapshot{}, err
	}

	coll, err := s.cs.CollectSnapshotBuffers(input.RootID, configstudio.MaxSnapshotFileBytes, configstudio.MaxSnapshotTotalBytes, allowedScopes...)
	if err != nil {
		return ConfigSnapshot{}, mapConfigStudioErr(err)
	}

	warnings := append([]string{}, coll.Warnings...)
	manifestComplete := coll.ManifestComplete
	clean := make([]configstudio.SnapshotCandidate, 0, len(coll.Candidates))
	for _, cand := range coll.Candidates {
		findings := append(
			redaction.ScanText("relative_path", cand.RelativePath),
			redaction.ScanText("file_content", string(cand.Bytes))...,
		)
		if len(findings) > 0 {
			manifestComplete = false
			ruleSet := make(map[string]struct{})
			for _, f := range findings {
				ruleSet[f.RuleID] = struct{}{}
			}
			rules := make([]string, 0, len(ruleSet))
			for r := range ruleSet {
				rules = append(rules, r)
			}
			sort.Strings(rules)
			warnings = append(warnings, fmt.Sprintf("excluded %s: secret scanner matched [%s]", cand.RelativePath, strings.Join(rules, ", ")))
			continue
		}
		clean = append(clean, cand)
	}

	if len(clean) == 0 {
		return ConfigSnapshot{}, fmt.Errorf("%w: zero eligible files remained after policy and secret scanning", ErrNoEligibleFiles)
	}

	if s.afterScanBeforeWriteHook != nil {
		if err := s.afterScanBeforeWriteHook(); err != nil {
			return ConfigSnapshot{}, err
		}
	}

	snapID := newSnapshotID()
	createdAt := time.Now().UTC()
	var published ConfigSnapshot

	lockErr := s.store.WithScopeWriteLock(coll.Root.Scope, func(scopeDir *os.File) error {
		scopeRoot := filepath.Join(s.store.StateDir(), string(coll.Root.Scope))
		gitDir := filepath.Join(scopeRoot, "snapshots", "configs.git")

		snapshotsDir, err := project.EnsurePrivateDirAt(int(scopeDir.Fd()), "snapshots")
		if err != nil {
			return err
		}
		defer snapshotsDir.Close()

		gitDirF, err := project.EnsurePrivateDirAt(int(snapshotsDir.Fd()), "configs.git")
		if err != nil {
			return err
		}
		defer gitDirF.Close()

		manifestsDir, err := project.EnsurePrivateDirAt(int(snapshotsDir.Fd()), "manifests")
		if err != nil {
			return err
		}
		defer manifestsDir.Close()

		rootManifestDir, err := project.EnsurePrivateDirAt(int(manifestsDir.Fd()), coll.Root.ID)
		if err != nil {
			return err
		}
		defer rootManifestDir.Close()

		if err := reconcileScopeLocked(coll.Root.Scope, gitDir, manifestsDir); err != nil {
			return err
		}

		// Re-verify registered ConfigRoot under lock using O_NOFOLLOW + 0700/0600 checks.
		lockedRoot, err := readLockedConfigRoot(scopeDir, coll.Root.ID)
		if err != nil {
			return err
		}
		if lockedRoot.RegistrationRevision != coll.Root.RegistrationRevision ||
			lockedRoot.ExpectedResolvedPath != coll.Root.ExpectedResolvedPath {
			return fmt.Errorf("%w: config root registration changed during snapshot", ErrConflict)
		}

		if err := ensureBareGitRepo(gitDir, gitDirF); err != nil {
			return err
		}

		treeLeaves := make([]treeLeaf, 0, len(clean))
		fileManifest := make([]SnapshotFileEntry, 0, len(clean))
		for _, c := range clean {
			blobSHA, err := writeGitBlobFromBytes(gitDir, c.Bytes)
			if err != nil {
				return err
			}
			gitMode := "100644"
			if c.Mode&0o111 != 0 {
				gitMode = "100755"
			}
			treeLeaves = append(treeLeaves, treeLeaf{
				relPath: c.RelativePath,
				mode:    gitMode,
				sha:     blobSHA,
			})
			fileManifest = append(fileManifest, SnapshotFileEntry{
				RelativePath: c.RelativePath,
				SHA256:       c.SHA256,
				Mode:         fmt.Sprintf("%04o", c.Mode.Perm()),
				SizeBytes:    c.SizeBytes,
			})
		}

		rootTreeSHA, err := buildGitTree(gitDir, treeLeaves)
		if err != nil {
			return err
		}

		rootBranchRef := "refs/heads/roots/" + coll.Root.ID
		oldHead, err := resolveGitRef(gitDir, rootBranchRef)
		if err != nil {
			return err
		}
		if oldHead == "" {
			oldHead = strings.Repeat("0", 40)
		}

		commitMsg := fmt.Sprintf("agw snapshot %s for %s", snapID, coll.Root.ID)
		commitSHA, err := createGitCommit(gitDir, rootTreeSHA, oldHead, createdAt, commitMsg)
		if err != nil {
			return err
		}

		snap := ConfigSnapshot{
			SchemaVersion:         SchemaVersion,
			ID:                    snapID,
			Scope:                 coll.Root.Scope,
			RootID:                coll.Root.ID,
			RegistrationRevision:  coll.Root.RegistrationRevision,
			ImmutableCommitSHA:    commitSHA,
			CapturePolicyRevision: fmt.Sprintf("reg:%d|scanner:%d", coll.Root.RegistrationRevision, redaction.DefaultScannerRevision),
			CreatedAt:             createdAt,
			Reason:                reason,
			ManifestComplete:      manifestComplete,
			CaptureWarnings:       warnings,
			FileManifest:          fileManifest,
		}
		normalizeSnapshotSlices(&snap)

		pendingName := ".pending-" + snapID + ".json"
		finalName := snapID + ".json"
		if err := project.WriteJSONAtomicAt(rootManifestDir, pendingName, snap); err != nil {
			return err
		}

		snapRef := "refs/agw/snapshots/" + coll.Root.ID + "/" + snapID
		refUpdates := fmt.Sprintf("create %s %s\nupdate %s %s %s\n", snapRef, commitSHA, rootBranchRef, commitSHA, oldHead)
		if _, err := runSnapshotGit(gitDir, strings.NewReader(refUpdates), nil, "update-ref", "--stdin"); err != nil {
			_ = syscall.Unlinkat(int(rootManifestDir.Fd()), pendingName)
			_ = rootManifestDir.Sync()
			return fmt.Errorf("publish snapshot refs: %w", err)
		}

		if s.beforeManifestPublishHook != nil {
			if err := s.beforeManifestPublishHook(); err != nil {
				return err
			}
		}

		if err := project.WriteJSONAtomicAt(rootManifestDir, finalName, snap); err != nil {
			return err
		}
		if err := syscall.Unlinkat(int(rootManifestDir.Fd()), pendingName); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		_ = rootManifestDir.Sync()
		published = snap
		return nil
	})
	if lockErr != nil {
		return ConfigSnapshot{}, lockErr
	}
	return published, nil
}

// ListSnapshots returns published ConfigSnapshots for rootID (newest first), automatically
// reconciling any interrupted pending manifests before reading.
func (s *Service) ListSnapshots(rootID string, allowedScopes ...project.Scope) ([]ConfigSnapshot, error) {
	if !project.IsValidConfigRootID(rootID) {
		return nil, fmt.Errorf("%w: invalid config_root_id %q", ErrInvalidInput, rootID)
	}
	cfgRoot, err := s.lookupConfigRoot(rootID, allowedScopes...)
	if err != nil {
		return nil, err
	}

	gitDir := filepath.Join(s.store.StateDir(), string(cfgRoot.Scope), "snapshots", "configs.git")

	needsReconcile := false
	if err := s.store.WithScopeReadLock(cfgRoot.Scope, func(scopeDir *os.File, exists bool) error {
		if !exists || scopeDir == nil {
			return nil
		}
		snapshotsDir, ok, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), "snapshots")
		if err != nil || !ok {
			return err
		}
		defer snapshotsDir.Close()

		manifestsDir, ok, err := project.OpenDirAtReadOnly(int(snapshotsDir.Fd()), "manifests")
		if err != nil || !ok {
			return err
		}
		defer manifestsDir.Close()

		rootManifestDir, ok, err := project.OpenDirAtReadOnly(int(manifestsDir.Fd()), cfgRoot.ID)
		if err != nil || !ok {
			return err
		}
		defer rootManifestDir.Close()

		ents, readErr := rootManifestDir.ReadDir(-1)
		if readErr != nil {
			return readErr
		}
		for _, ent := range ents {
			if strings.HasPrefix(ent.Name(), ".pending-") && strings.HasSuffix(ent.Name(), ".json") {
				needsReconcile = true
				break
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}

	if needsReconcile {
		if err := s.store.WithScopeWriteLock(cfgRoot.Scope, func(scopeDir *os.File) error {
			snapshotsDir, err := project.EnsurePrivateDirAt(int(scopeDir.Fd()), "snapshots")
			if err != nil {
				return err
			}
			defer snapshotsDir.Close()
			manifestsDir, err := project.EnsurePrivateDirAt(int(snapshotsDir.Fd()), "manifests")
			if err != nil {
				return err
			}
			defer manifestsDir.Close()
			return reconcileScopeLocked(cfgRoot.Scope, gitDir, manifestsDir)
		}); err != nil {
			return nil, err
		}
	}

	out := []ConfigSnapshot{}
	if err := s.store.WithScopeReadLock(cfgRoot.Scope, func(scopeDir *os.File, exists bool) error {
		if !exists || scopeDir == nil {
			return nil
		}
		snapshotsDir, ok, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), "snapshots")
		if err != nil || !ok {
			return err
		}
		defer snapshotsDir.Close()

		gitDirF, gitOK, err := project.OpenDirAtReadOnly(int(snapshotsDir.Fd()), "configs.git")
		if err != nil {
			return err
		}
		if gitOK {
			_ = gitDirF.Close()
		}

		manifestsDir, ok, err := project.OpenDirAtReadOnly(int(snapshotsDir.Fd()), "manifests")
		if err != nil || !ok {
			return err
		}
		defer manifestsDir.Close()

		rootManifestDir, ok, err := project.OpenDirAtReadOnly(int(manifestsDir.Fd()), cfgRoot.ID)
		if err != nil || !ok {
			return err
		}
		defer rootManifestDir.Close()

		ents, readErr := rootManifestDir.ReadDir(-1)
		if readErr != nil {
			return readErr
		}
		for _, ent := range ents {
			name := ent.Name()
			if ent.IsDir() || !strings.HasPrefix(name, "snap_") || !strings.HasSuffix(name, ".json") {
				continue
			}
			snap, err := readSnapshotManifestAt(rootManifestDir, name)
			if err != nil {
				return err
			}
			if snap.RootID != cfgRoot.ID || snap.Scope != cfgRoot.Scope {
				return fmt.Errorf("%w: snapshot manifest %s scope/root mismatch", ErrConflict, name)
			}
			if !gitOK {
				return fmt.Errorf("%w: configs.git missing for published snapshot %s", ErrConflict, snap.ID)
			}
			resolved, err := resolveGitRef(gitDir, "refs/agw/snapshots/"+cfgRoot.ID+"/"+snap.ID)
			if err != nil {
				return err
			}
			if resolved != snap.ImmutableCommitSHA {
				return fmt.Errorf("%w: snapshot %s commit %s does not match git ref %q", ErrConflict, snap.ID, snap.ImmutableCommitSHA, resolved)
			}
			out = append(out, snap)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID > out[j].ID
	})
	return out, nil
}

// ReadSnapshotBlob reads one immutable file blob from configs.git under the scope read lock and verifies its SHA-256.
func (s *Service) ReadSnapshotBlob(rootID, snapshotID, relPath string, allowedScopes ...project.Scope) ([]byte, error) {
	if !project.IsValidConfigRootID(rootID) || !IsValidSnapshotID(snapshotID) {
		return nil, fmt.Errorf("%w: invalid root_id or snapshot_id", ErrInvalidInput)
	}
	cleanRel := path.Clean(strings.TrimPrefix(relPath, "./"))
	if cleanRel == "." || cleanRel == ".." || cleanRel == "" || strings.HasPrefix(cleanRel, "../") || path.IsAbs(cleanRel) {
		return nil, fmt.Errorf("%w: invalid relative path %q", ErrInvalidInput, relPath)
	}

	snaps, err := s.ListSnapshots(rootID, allowedScopes...)
	if err != nil {
		return nil, err
	}
	var target *ConfigSnapshot
	for i := range snaps {
		if snaps[i].ID == snapshotID {
			target = &snaps[i]
			break
		}
	}
	if target == nil {
		return nil, fmt.Errorf("%w: snapshot %s not found", ErrNotFound, snapshotID)
	}
	var entry *SnapshotFileEntry
	for i := range target.FileManifest {
		if target.FileManifest[i].RelativePath == cleanRel {
			entry = &target.FileManifest[i]
			break
		}
	}
	if entry == nil {
		return nil, fmt.Errorf("%w: %s not in snapshot %s", ErrNotFound, cleanRel, snapshotID)
	}

	var data []byte
	lockErr := s.store.WithScopeReadLock(target.Scope, func(scopeDir *os.File, exists bool) error {
		if !exists || scopeDir == nil {
			return fmt.Errorf("%w: snapshot scope missing", ErrNotFound)
		}
		snapshotsDir, ok, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), "snapshots")
		if err != nil || !ok {
			if err != nil {
				return err
			}
			return fmt.Errorf("%w: snapshots dir missing", ErrNotFound)
		}
		defer snapshotsDir.Close()

		gitDirF, ok, err := project.OpenDirAtReadOnly(int(snapshotsDir.Fd()), "configs.git")
		if err != nil || !ok {
			if err != nil {
				return err
			}
			return fmt.Errorf("%w: configs.git missing", ErrNotFound)
		}
		_ = gitDirF.Close()

		gitDir := filepath.Join(s.store.StateDir(), string(target.Scope), "snapshots", "configs.git")
		blob, err := runSnapshotGitBounded(gitDir, configstudio.MaxSnapshotFileBytes+1, "cat-file", "blob", target.ImmutableCommitSHA+":"+cleanRel)
		if err != nil {
			return fmt.Errorf("read snapshot blob: %w", err)
		}
		data = blob
		return nil
	})
	if lockErr != nil {
		return nil, lockErr
	}
	if len(data) > configstudio.MaxSnapshotFileBytes {
		return nil, fmt.Errorf("%w: snapshot blob exceeds %d bytes", ErrInvalidInput, configstudio.MaxSnapshotFileBytes)
	}
	sum := sha256.Sum256(data)
	gotSHA := "sha256:" + hex.EncodeToString(sum[:])
	if gotSHA != entry.SHA256 {
		return nil, fmt.Errorf("%w: snapshot blob sha256 mismatch", ErrConflict)
	}
	return data, nil
}

func (s *Service) lookupConfigRoot(rootID string, allowedScopes ...project.Scope) (project.ConfigRoot, error) {
	roots, err := s.store.ListConfigRoots(allowedScopes...)
	if err != nil {
		return project.ConfigRoot{}, mapProjectErr(err)
	}
	for _, r := range roots {
		if r.ID == rootID {
			return r, nil
		}
	}
	return project.ConfigRoot{}, fmt.Errorf("%w: config root %s not found", ErrNotFound, rootID)
}

func reconcileScopeLocked(scope project.Scope, gitDir string, manifestsDir *os.File) error {
	rootDirs, err := manifestsDir.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, rd := range rootDirs {
		if !rd.IsDir() || !project.IsValidConfigRootID(rd.Name()) {
			continue
		}
		rootDirF, ok, err := project.OpenDirAtReadOnly(int(manifestsDir.Fd()), rd.Name())
		if err != nil || !ok {
			if err != nil {
				return err
			}
			continue
		}
		entries, readErr := rootDirF.ReadDir(-1)
		if readErr != nil {
			_ = rootDirF.Close()
			return readErr
		}
		for _, ent := range entries {
			name := ent.Name()
			if ent.IsDir() || !strings.HasPrefix(name, ".pending-") || !strings.HasSuffix(name, ".json") {
				continue
			}
			snap, err := readSnapshotManifestAt(rootDirF, name)
			if err != nil || snap.RootID != rd.Name() || snap.Scope != scope {
				// Corrupt or mismatched pending manifest is rolled back.
				_ = syscall.Unlinkat(int(rootDirF.Fd()), name)
				_ = rootDirF.Sync()
				continue
			}
			ref := "refs/agw/snapshots/" + snap.RootID + "/" + snap.ID
			resolved, err := resolveGitRef(gitDir, ref)
			if err != nil {
				_ = rootDirF.Close()
				return err
			}
			if resolved == snap.ImmutableCommitSHA && resolved != "" {
				// Ref was published before crash: roll forward by publishing final manifest.
				finalName := snap.ID + ".json"
				if err := project.WriteJSONAtomicAt(rootDirF, finalName, snap); err != nil {
					_ = rootDirF.Close()
					return err
				}
			}
			if err := syscall.Unlinkat(int(rootDirF.Fd()), name); err != nil && !errors.Is(err, os.ErrNotExist) {
				_ = rootDirF.Close()
				return err
			}
			_ = rootDirF.Sync()
		}
		_ = rootDirF.Close()
	}
	return nil
}

func readLockedConfigRoot(scopeDir *os.File, rootID string) (project.ConfigRoot, error) {
	regDir, exists, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), "registry")
	if err != nil {
		return project.ConfigRoot{}, err
	}
	if !exists || regDir == nil {
		return project.ConfigRoot{}, fmt.Errorf("%w: config root %s not found", ErrNotFound, rootID)
	}
	defer regDir.Close()

	store, err := project.ReadJSONFileAt[project.ConfigRootStore](regDir, "config-roots.json", project.ConfigRootStore{}, nil)
	if err != nil {
		if errors.Is(err, project.ErrUnsupportedSchema) {
			return project.ConfigRoot{}, fmt.Errorf("%w: %v", ErrUnsupportedSchema, err)
		}
		return project.ConfigRoot{}, err
	}
	for _, r := range store.ConfigRoots {
		if r.ID == rootID {
			return r, nil
		}
	}
	return project.ConfigRoot{}, fmt.Errorf("%w: config root %s not found", ErrNotFound, rootID)
}

func readSnapshotManifestAt(dir *os.File, fileName string) (ConfigSnapshot, error) {
	snap, err := project.ReadJSONFileAt[ConfigSnapshot](dir, fileName, ConfigSnapshot{}, nil)
	if err != nil {
		if errors.Is(err, project.ErrUnsupportedSchema) {
			return ConfigSnapshot{}, fmt.Errorf("%w: %v", ErrUnsupportedSchema, err)
		}
		return ConfigSnapshot{}, err
	}
	if snap.SchemaVersion != SchemaVersion {
		return ConfigSnapshot{}, fmt.Errorf("%w: unsupported snapshot schema_version %d", ErrUnsupportedSchema, snap.SchemaVersion)
	}
	if !IsValidSnapshotID(snap.ID) || !project.IsValidConfigRootID(snap.RootID) {
		return ConfigSnapshot{}, fmt.Errorf("%w: invalid snapshot manifest identifiers", ErrUnsupportedSchema)
	}
	normalizeSnapshotSlices(&snap)
	return snap, nil
}

func normalizeSnapshotSlices(snap *ConfigSnapshot) {
	if snap.CaptureWarnings == nil {
		snap.CaptureWarnings = []string{}
	}
	if snap.FileManifest == nil {
		snap.FileManifest = []SnapshotFileEntry{}
	}
}

func ensureBareGitRepo(gitDir string, gitDirF *os.File) error {
	fd, err := syscall.Openat(int(gitDirF.Fd()), "HEAD", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err == nil {
		_ = syscall.Close(fd)
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("check configs.git HEAD: %w", err)
	}
	if _, err := runSnapshotGit(gitDir, nil, nil, "init", "--bare", "--initial-branch=main"); err != nil {
		return err
	}
	return filepath.WalkDir(gitDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			return os.Chmod(p, 0o700)
		}
		return os.Chmod(p, 0o600)
	})
}

func writeGitBlobFromBytes(gitDir string, data []byte) (string, error) {
	out, err := runSnapshotGit(gitDir, bytes.NewReader(data), nil, "hash-object", "-w", "--stdin")
	if err != nil {
		return "", fmt.Errorf("git hash-object: %w", err)
	}
	sha := strings.TrimSpace(string(out))
	if len(sha) != 40 {
		return "", fmt.Errorf("unexpected blob sha %q", sha)
	}
	return sha, nil
}

type treeLeaf struct {
	relPath string
	mode    string
	sha     string
}

func buildGitTree(gitDir string, leaves []treeLeaf) (string, error) {
	direct := make([]treeLeaf, 0)
	subdirs := make(map[string][]treeLeaf)
	for _, l := range leaves {
		slash := strings.IndexByte(l.relPath, '/')
		if slash < 0 {
			direct = append(direct, l)
			continue
		}
		dir := l.relPath[:slash]
		rest := l.relPath[slash+1:]
		subdirs[dir] = append(subdirs[dir], treeLeaf{
			relPath: rest,
			mode:    l.mode,
			sha:     l.sha,
		})
	}

	type rawEntry struct {
		name string
		line string
	}
	var entries []rawEntry
	for _, l := range direct {
		entries = append(entries, rawEntry{
			name: l.relPath,
			line: fmt.Sprintf("%s blob %s\t%s\x00", l.mode, l.sha, l.relPath),
		})
	}
	for dir, subLeaves := range subdirs {
		subSHA, err := buildGitTree(gitDir, subLeaves)
		if err != nil {
			return "", err
		}
		entries = append(entries, rawEntry{
			name: dir,
			line: fmt.Sprintf("040000 tree %s\t%s\x00", subSHA, dir),
		})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })

	var buf bytes.Buffer
	for _, e := range entries {
		buf.WriteString(e.line)
	}
	out, err := runSnapshotGit(gitDir, &buf, nil, "mktree", "-z")
	if err != nil {
		return "", fmt.Errorf("git mktree: %w", err)
	}
	sha := strings.TrimSpace(string(out))
	if len(sha) != 40 {
		return "", fmt.Errorf("unexpected tree sha %q", sha)
	}
	return sha, nil
}

func resolveGitRef(gitDir, ref string) (string, error) {
	if _, err := os.Stat(filepath.Join(gitDir, "HEAD")); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	out, err := runSnapshotGit(gitDir, nil, nil, "rev-parse", "--verify", "--quiet", ref)
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return "", nil
		}
		return "", fmt.Errorf("git rev-parse %s: %w", ref, err)
	}
	return strings.TrimSpace(string(out)), nil
}

func createGitCommit(gitDir, treeSHA, parentSHA string, createdAt time.Time, message string) (string, error) {
	ts := createdAt.UTC().Format(time.RFC3339)
	extraEnv := []string{
		"GIT_AUTHOR_NAME=Agent Workbench",
		"GIT_AUTHOR_EMAIL=agw@localhost",
		"GIT_AUTHOR_DATE=" + ts,
		"GIT_COMMITTER_NAME=Agent Workbench",
		"GIT_COMMITTER_EMAIL=agw@localhost",
		"GIT_COMMITTER_DATE=" + ts,
	}
	args := []string{"commit-tree", treeSHA}
	if parentSHA != "" && parentSHA != strings.Repeat("0", 40) {
		args = append(args, "-p", parentSHA)
	}
	args = append(args, "-m", message)
	out, err := runSnapshotGit(gitDir, nil, extraEnv, args...)
	if err != nil {
		return "", fmt.Errorf("git commit-tree: %w", err)
	}
	sha := strings.TrimSpace(string(out))
	if len(sha) != 40 {
		return "", fmt.Errorf("unexpected commit sha %q", sha)
	}
	return sha, nil
}

func runSnapshotGit(gitDir string, stdin io.Reader, extraEnv []string, args ...string) ([]byte, error) {
	return runSnapshotGitWithIO(gitDir, stdin, extraEnv, 64<<10, args...)
}

func runSnapshotGitWithIO(gitDir string, stdin io.Reader, extraEnv []string, maxOutBytes int, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), snapshotGitTimeout)
	defer cancel()

	fullArgs := []string{
		"--git-dir", gitDir,
		"--no-optional-locks",
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.autocrlf=false",
		"-c", "core.quotePath=false",
		"-c", "core.sshCommand=/bin/false",
		"-c", "credential.helper=",
	}
	fullArgs = append(fullArgs, args...)

	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Dir = "/"
	cmd.Stdin = stdin
	cmd.Env = append(sanitizedSnapshotGitEnv(), extraEnv...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &limitedWriter{buf: &stdout, limit: maxOutBytes + 1}
	cmd.Stderr = &limitedWriter{buf: &stderr, limit: 8192}
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	if stdout.Len() > maxOutBytes {
		return nil, fmt.Errorf("git output exceeded %d bytes", maxOutBytes)
	}
	return stdout.Bytes(), nil
}

func runSnapshotGitBounded(gitDir string, maxOutBytes int, args ...string) ([]byte, error) {
	return runSnapshotGitWithIO(gitDir, nil, nil, maxOutBytes, args...)
}

type limitedWriter struct {
	buf   *bytes.Buffer
	limit int
}

func (lw *limitedWriter) Write(p []byte) (int, error) {
	rem := lw.limit - lw.buf.Len()
	if rem > 0 {
		n := len(p)
		if n > rem {
			n = rem
		}
		lw.buf.Write(p[:n])
	}
	return len(p), nil
}

func sanitizedSnapshotGitEnv() []string {
	var env []string
	for _, key := range []string{"PATH", "LANG", "LC_ALL", "TMPDIR"} {
		if val, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+val)
		}
	}
	return append(env,
		"HOME=/nonexistent",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_ALLOW_PROTOCOL=",
		"GIT_LITERAL_PATHSPECS=1",
	)
}

func validateReason(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) > MaxReasonBytes {
		return "", fmt.Errorf("%w: reason exceeds %d bytes", ErrInvalidInput, MaxReasonBytes)
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: reason contains control characters", ErrInvalidInput)
		}
	}
	return trimmed, nil
}

func newSnapshotID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("snap_%016x", time.Now().UnixNano())
	}
	return "snap_" + hex.EncodeToString(b[:])
}

func mapConfigStudioErr(err error) error {
	switch {
	case errors.Is(err, configstudio.ErrInvalidInput), errors.Is(err, configstudio.ErrLimitExceeded):
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	case errors.Is(err, configstudio.ErrNotFound):
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	case errors.Is(err, configstudio.ErrRootDrift):
		return fmt.Errorf("%w: %v", ErrRootDrift, err)
	case errors.Is(err, configstudio.ErrUnsupportedFS):
		return fmt.Errorf("%w: %v", ErrUnsupportedFS, err)
	case errors.Is(err, configstudio.ErrExcluded), errors.Is(err, configstudio.ErrPathEscape), errors.Is(err, configstudio.ErrUnsupportedFile):
		return fmt.Errorf("%w: %v", ErrPolicyDenied, err)
	default:
		return err
	}
}

func mapProjectErr(err error) error {
	switch {
	case errors.Is(err, project.ErrNotFound):
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	case errors.Is(err, project.ErrInvalidInput):
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	case errors.Is(err, project.ErrUnsupportedSchema):
		return fmt.Errorf("%w: %v", ErrUnsupportedSchema, err)
	default:
		return err
	}
}
