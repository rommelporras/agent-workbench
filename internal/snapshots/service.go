package snapshots

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/agent-workbench/agent-workbench/internal/configstudio"
	"github.com/agent-workbench/agent-workbench/internal/executil"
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
	if len(redaction.ScanText("reason", reason)) > 0 {
		return ConfigSnapshot{}, fmt.Errorf("%w: snapshot reason matched secret rule", ErrPolicyDenied)
	}

	coll, err := s.cs.CollectSnapshotBuffers(input.RootID, configstudio.MaxSnapshotFileBytes, configstudio.MaxSnapshotTotalBytes, allowedScopes...)
	if err != nil {
		return ConfigSnapshot{}, mapConfigStudioErr(err)
	}

	warnings := make([]string, 0, len(coll.Warnings))
	for _, w := range coll.Warnings {
		warnings = append(warnings, redaction.RedactText(w))
	}
	manifestComplete := coll.ManifestComplete
	clean := make([]configstudio.SnapshotCandidate, 0, len(coll.Candidates))
	for _, cand := range coll.Candidates {
		if !utf8.ValidString(cand.RelativePath) {
			manifestComplete = false
			warnings = append(warnings, "excluded non-UTF-8 path: manifest requires valid UTF-8")
			continue
		}
		pathFindings := redaction.ScanText("relative_path", cand.RelativePath)
		contentFindings := redaction.ScanText("file_content", string(cand.Bytes))
		if len(pathFindings) > 0 || len(contentFindings) > 0 {
			manifestComplete = false
			ruleSet := make(map[string]struct{})
			for _, f := range pathFindings {
				ruleSet[f.RuleID] = struct{}{}
			}
			for _, f := range contentFindings {
				ruleSet[f.RuleID] = struct{}{}
			}
			rules := make([]string, 0, len(ruleSet))
			for r := range ruleSet {
				rules = append(rules, r)
			}
			sort.Strings(rules)
			displayPath := cand.RelativePath
			if len(pathFindings) > 0 {
				displayPath = "[REDACTED_PATH]"
			} else {
				displayPath = redaction.RedactText(displayPath)
			}
			warnings = append(warnings, fmt.Sprintf("excluded %s: secret scanner matched [%s]", displayPath, strings.Join(rules, ", ")))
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

	return s.commitCandidates(coll.Root, clean, reason, manifestComplete, warnings)
}

// GetSnapshot returns a single ConfigSnapshot for rootID.
func (s *Service) GetSnapshot(rootID, snapshotID string, allowedScopes ...project.Scope) (ConfigSnapshot, error) {
	if !IsValidSnapshotID(snapshotID) {
		return ConfigSnapshot{}, fmt.Errorf("%w: invalid snapshot_id %q", ErrInvalidInput, snapshotID)
	}
	snaps, err := s.ListSnapshots(rootID, allowedScopes...)
	if err != nil {
		return ConfigSnapshot{}, err
	}
	for _, snap := range snaps {
		if snap.ID == snapshotID {
			return snap, nil
		}
	}
	return ConfigSnapshot{}, fmt.Errorf("%w: snapshot %s not found", ErrNotFound, snapshotID)
}

// BackupSingleFileBuffer secret-scans the exact preimage buffer and commits it to configs.git
// under the scope write lock without re-reading from disk.
func (s *Service) BackupSingleFileBuffer(cfgRoot project.ConfigRoot, relPath string, mode os.FileMode, buf []byte, reason string) (ConfigSnapshot, error) {
	if !project.IsValidConfigRootID(cfgRoot.ID) {
		return ConfigSnapshot{}, fmt.Errorf("%w: invalid config_root_id %q", ErrInvalidInput, cfgRoot.ID)
	}
	cleanRel, err := configstudio.ValidateRelativeFileID(relPath)
	if err != nil {
		return ConfigSnapshot{}, mapConfigStudioErr(err)
	}
	if len(buf) > configstudio.MaxSnapshotFileBytes {
		return ConfigSnapshot{}, fmt.Errorf("%w: backup buffer exceeds %d bytes", ErrInvalidInput, configstudio.MaxSnapshotFileBytes)
	}
	validReason, err := validateReason(reason)
	if err != nil {
		return ConfigSnapshot{}, err
	}
	if len(redaction.ScanText("reason", validReason)) > 0 {
		return ConfigSnapshot{}, fmt.Errorf("%w: backup reason matched secret rule", ErrPolicyDenied)
	}
	if len(redaction.ScanText("relative_path", cleanRel)) > 0 || len(redaction.ScanText("file_content", string(buf))) > 0 {
		return ConfigSnapshot{}, fmt.Errorf("%w: pre-restore backup aborted because target file matched secret rule", ErrPolicyDenied)
	}
	sum := sha256.Sum256(buf)
	cand := configstudio.SnapshotCandidate{
		RelativePath: cleanRel,
		Mode:         mode.Perm(),
		SizeBytes:    int64(len(buf)),
		SHA256:       "sha256:" + hex.EncodeToString(sum[:]),
		Bytes:        buf,
	}
	return s.commitCandidates(cfgRoot, []configstudio.SnapshotCandidate{cand}, validReason, true, []string{})
}

type restoreSnapshotAdapter struct {
	svc *Service
}

// AsRestoreSnapshotStore returns a configstudio.SnapshotStore backed by s.
func (s *Service) AsRestoreSnapshotStore() configstudio.SnapshotStore {
	return &restoreSnapshotAdapter{svc: s}
}

func (a *restoreSnapshotAdapter) GetSnapshot(rootID, snapshotID string, allowedScopes ...project.Scope) (configstudio.SnapshotRecord, error) {
	snap, err := a.svc.GetSnapshot(rootID, snapshotID, allowedScopes...)
	if err != nil {
		return configstudio.SnapshotRecord{}, mapSnapshotErrToConfigStudio(err)
	}
	return configstudio.SnapshotRecord{
		ID:                 snap.ID,
		ImmutableCommitSHA: snap.ImmutableCommitSHA,
		CreatedAt:          snap.CreatedAt,
	}, nil
}

func (a *restoreSnapshotAdapter) ReadSnapshotBlob(rootID, snapshotID, relPath string, allowedScopes ...project.Scope) ([]byte, error) {
	data, err := a.svc.ReadSnapshotBlob(rootID, snapshotID, relPath, allowedScopes...)
	if err != nil {
		return nil, mapSnapshotErrToConfigStudio(err)
	}
	return data, nil
}

func (a *restoreSnapshotAdapter) ReadSnapshotBlobAtCommit(rootID, snapshotID, expectedCommitSHA, relPath string, allowedScopes ...project.Scope) ([]byte, error) {
	data, err := a.svc.ReadSnapshotBlobAtCommit(rootID, snapshotID, expectedCommitSHA, relPath, allowedScopes...)
	if err != nil {
		return nil, mapSnapshotErrToConfigStudio(err)
	}
	return data, nil
}

func (a *restoreSnapshotAdapter) BackupSingleFileBuffer(cfgRoot project.ConfigRoot, relPath string, mode os.FileMode, buf []byte, reason string) (configstudio.SnapshotRecord, error) {
	snap, err := a.svc.BackupSingleFileBuffer(cfgRoot, relPath, mode, buf, reason)
	if err != nil {
		return configstudio.SnapshotRecord{}, mapSnapshotErrToConfigStudio(err)
	}
	return configstudio.SnapshotRecord{
		ID:                 snap.ID,
		ImmutableCommitSHA: snap.ImmutableCommitSHA,
		CreatedAt:          snap.CreatedAt,
	}, nil
}

func mapSnapshotErrToConfigStudio(err error) error {
	switch {
	case errors.Is(err, ErrInvalidInput):
		return fmt.Errorf("%w: %v", configstudio.ErrInvalidInput, err)
	case errors.Is(err, ErrNotFound):
		return fmt.Errorf("%w: %v", configstudio.ErrNotFound, err)
	case errors.Is(err, ErrConflict):
		return fmt.Errorf("%w: %v", configstudio.ErrConflict, err)
	case errors.Is(err, ErrPolicyDenied), errors.Is(err, ErrNoEligibleFiles):
		return fmt.Errorf("%w: %v", configstudio.ErrPolicyDenied, err)
	case errors.Is(err, ErrUnsupportedSchema):
		return fmt.Errorf("%w: %v", configstudio.ErrUnsupportedSchema, err)
	case errors.Is(err, ErrRootDrift):
		return fmt.Errorf("%w: %v", configstudio.ErrRootDrift, err)
	case errors.Is(err, ErrUnsupportedFS):
		return fmt.Errorf("%w: %v", configstudio.ErrUnsupportedFS, err)
	default:
		return err
	}
}

func (s *Service) commitCandidates(cfgRoot project.ConfigRoot, clean []configstudio.SnapshotCandidate, reason string, manifestComplete bool, warnings []string) (ConfigSnapshot, error) {
	snapID, err := project.NewOpaqueID("snap_")
	if err != nil {
		return ConfigSnapshot{}, err
	}
	createdAt := time.Now().UTC()
	var published ConfigSnapshot

	lockErr := s.store.WithScopeWriteLockFD(cfgRoot.Scope, func(scopeDir, lockFile *os.File) (retErr error) {
		// Re-verify registered ConfigRoot under lock before creating or mutating any snapshot state.
		lockedRoot, err := readLockedConfigRoot(scopeDir, cfgRoot.ID)
		if err != nil {
			return err
		}
		if lockedRoot.RegistrationRevision != cfgRoot.RegistrationRevision ||
			lockedRoot.ExpectedResolvedPath != cfgRoot.ExpectedResolvedPath {
			return fmt.Errorf("%w: config root registration changed during snapshot", ErrConflict)
		}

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

		rootManifestDir, err := project.EnsurePrivateDirAt(int(manifestsDir.Fd()), cfgRoot.ID)
		if err != nil {
			return err
		}
		defer rootManifestDir.Close()

		if err := reconcileScopeLocked(cfgRoot.Scope, gitDirF, lockFile, manifestsDir); err != nil {
			return err
		}

		if err := ensureBareGitRepo(gitDirF, lockFile); err != nil {
			return err
		}
		// Always normalize permissions inside configs.git even if a later step returns an error,
		// and propagate any normalization or symlink violation back to the caller.
		defer func() {
			if tErr := tightenPrivateTreeAt(gitDirF); tErr != nil {
				if retErr == nil {
					retErr = tErr
				} else if errors.Is(tErr, project.ErrInsecurePermissions) {
					retErr = errors.Join(retErr, tErr)
				}
			}
		}()

		treeLeaves := make([]treeLeaf, 0, len(clean))
		fileManifest := make([]SnapshotFileEntry, 0, len(clean))
		for _, c := range clean {
			blobSHA, err := writeGitBlobFromBytes(gitDirF, c.Bytes)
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

		rootTreeSHA, err := buildGitTree(gitDirF, treeLeaves)
		if err != nil {
			return err
		}

		rootBranchRef := "refs/heads/roots/" + cfgRoot.ID
		oldHead, err := resolveGitRef(gitDirF, lockFile, rootBranchRef)
		if err != nil {
			return err
		}
		if oldHead == "" {
			oldHead = strings.Repeat("0", 40)
		}

		commitMsg := fmt.Sprintf("agw snapshot %s for %s", snapID, cfgRoot.ID)
		commitSHA, err := createGitCommit(gitDirF, rootTreeSHA, oldHead, createdAt, commitMsg)
		if err != nil {
			return err
		}

		snap := ConfigSnapshot{
			SchemaVersion:         SchemaVersion,
			ID:                    snapID,
			Scope:                 cfgRoot.Scope,
			RootID:                cfgRoot.ID,
			RegistrationRevision:  cfgRoot.RegistrationRevision,
			ImmutableCommitSHA:    commitSHA,
			CapturePolicyRevision: fmt.Sprintf("reg:%d|scanner:%d", cfgRoot.RegistrationRevision, redaction.DefaultScannerRevision),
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

		snapRef := "refs/agw/snapshots/" + cfgRoot.ID + "/" + snapID
		refUpdates := fmt.Sprintf("create %s %s\nupdate %s %s %s\n", snapRef, commitSHA, rootBranchRef, commitSHA, oldHead)
		if _, updateErr := runSnapshotGitLocked(gitDirF, lockFile, strings.NewReader(refUpdates), nil, "update-ref", "--stdin"); updateErr != nil {
			_ = cleanStaleGitRefLocksAt(gitDirF)
			// Only remove pending manifest if we can confirm the ref did not land.
			if resolved, checkErr := resolveGitRef(gitDirF, lockFile, snapRef); checkErr == nil && resolved == "" {
				_ = syscall.Unlinkat(int(rootManifestDir.Fd()), pendingName)
				_ = rootManifestDir.Sync()
			}
			_ = tightenPrivateTreeAt(gitDirF)
			return fmt.Errorf("publish snapshot refs: %w", updateErr)
		}

		if err := tightenPrivateTreeAt(gitDirF); err != nil {
			return err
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

// ReconcileScope explicitly reconciles any pending snapshot manifests for scope under the write lock.
func (s *Service) ReconcileScope(scope project.Scope) error {
	if !project.ValidScope(scope) {
		return fmt.Errorf("%w: invalid scope %q", ErrInvalidInput, scope)
	}
	return s.store.WithScopeWriteLockFD(scope, func(scopeDir, lockFile *os.File) error {
		snapshotsDir, ok, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), "snapshots")
		if err != nil || !ok {
			return err
		}
		defer snapshotsDir.Close()

		gitDirF, gitOK, err := project.OpenDirAtReadOnly(int(snapshotsDir.Fd()), "configs.git")
		if err != nil || !gitOK {
			return err
		}
		defer gitDirF.Close()

		manifestsDir, mOK, err := project.OpenDirAtReadOnly(int(snapshotsDir.Fd()), "manifests")
		if err != nil {
			return err
		}
		if !mOK {
			empty, err := validateConfigsGitHead(gitDirF)
			if err != nil || empty {
				return err
			}
			if err := tightenPrivateTreeAt(gitDirF); err != nil {
				return err
			}
			return cleanStaleGitRefLocksAt(gitDirF)
		}
		defer manifestsDir.Close()

		return reconcileScopeLocked(scope, gitDirF, lockFile, manifestsDir)
	})
}

// ListSnapshots returns published ConfigSnapshots for rootID (newest first) strictly read-only.
// Pending manifests whose immutable ref already landed are surfaced without mutating disk state.
func (s *Service) ListSnapshots(rootID string, allowedScopes ...project.Scope) ([]ConfigSnapshot, error) {
	if !project.IsValidConfigRootID(rootID) {
		return nil, fmt.Errorf("%w: invalid config_root_id %q", ErrInvalidInput, rootID)
	}
	cfgRoot, err := s.lookupConfigRoot(rootID, allowedScopes...)
	if err != nil {
		return nil, err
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
			defer gitDirF.Close()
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
		seenIDs := make(map[string]bool)
		pending := make([]ConfigSnapshot, 0)
		for _, ent := range ents {
			name := ent.Name()
			if ent.IsDir() {
				continue
			}
			if strings.HasPrefix(name, "snap_") && strings.HasSuffix(name, ".json") {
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
				resolved, err := resolveGitRef(gitDirF, nil, "refs/agw/snapshots/"+cfgRoot.ID+"/"+snap.ID)
				if err != nil {
					return err
				}
				if resolved != snap.ImmutableCommitSHA {
					return fmt.Errorf("%w: snapshot %s commit %s does not match git ref %q", ErrConflict, snap.ID, snap.ImmutableCommitSHA, resolved)
				}
				seenIDs[snap.ID] = true
				out = append(out, snap)
				continue
			}
			if strings.HasPrefix(name, ".pending-") && strings.HasSuffix(name, ".json") {
				snap, err := readSnapshotManifestAt(rootManifestDir, name)
				if err != nil {
					return err
				}
				if snap.RootID != cfgRoot.ID || snap.Scope != cfgRoot.Scope {
					return fmt.Errorf("%w: pending snapshot %s scope/root mismatch", ErrConflict, name)
				}
				if !gitOK {
					continue
				}
				resolved, err := resolveGitRef(gitDirF, nil, "refs/agw/snapshots/"+cfgRoot.ID+"/"+snap.ID)
				if err != nil {
					return err
				}
				if resolved == snap.ImmutableCommitSHA && resolved != "" {
					pending = append(pending, snap)
				}
			}
		}
		for _, snap := range pending {
			if !seenIDs[snap.ID] {
				out = append(out, snap)
			}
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
	return s.readSnapshotBlob(rootID, snapshotID, "", relPath, allowedScopes...)
}

// ReadSnapshotBlobAtCommit reads one immutable file blob from configs.git under a single scope read lock,
// verifying that the persisted manifest and Git ref both match expectedCommitSHA.
func (s *Service) ReadSnapshotBlobAtCommit(rootID, snapshotID, expectedCommitSHA, relPath string, allowedScopes ...project.Scope) ([]byte, error) {
	if len(expectedCommitSHA) != 40 {
		return nil, fmt.Errorf("%w: expected_commit_sha must be a 40-char commit SHA", ErrInvalidInput)
	}
	return s.readSnapshotBlob(rootID, snapshotID, expectedCommitSHA, relPath, allowedScopes...)
}

func (s *Service) readSnapshotBlob(rootID, snapshotID, expectedCommitSHA, relPath string, allowedScopes ...project.Scope) ([]byte, error) {
	if !project.IsValidConfigRootID(rootID) || !IsValidSnapshotID(snapshotID) {
		return nil, fmt.Errorf("%w: invalid root_id or snapshot_id", ErrInvalidInput)
	}
	cleanRel, err := configstudio.ValidateRelativeFileID(relPath)
	if err != nil {
		return nil, mapConfigStudioErr(err)
	}
	cfgRoot, err := s.lookupConfigRoot(rootID, allowedScopes...)
	if err != nil {
		return nil, err
	}

	var data []byte
	var expectedEntrySHA string
	lockErr := s.store.WithScopeReadLock(cfgRoot.Scope, func(scopeDir *os.File, exists bool) error {
		if !exists || scopeDir == nil {
			return fmt.Errorf("%w: snapshot %s not found", ErrNotFound, snapshotID)
		}
		snapshotsDir, ok, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), "snapshots")
		if err != nil || !ok {
			if err != nil {
				return err
			}
			return fmt.Errorf("%w: snapshot %s not found", ErrNotFound, snapshotID)
		}
		defer snapshotsDir.Close()

		gitDirF, gitOK, err := project.OpenDirAtReadOnly(int(snapshotsDir.Fd()), "configs.git")
		if err != nil || !gitOK {
			if err != nil {
				return err
			}
			return fmt.Errorf("%w: configs.git missing", ErrNotFound)
		}
		defer gitDirF.Close()

		manifestsDir, mOK, err := project.OpenDirAtReadOnly(int(snapshotsDir.Fd()), "manifests")
		if err != nil || !mOK {
			if err != nil {
				return err
			}
			return fmt.Errorf("%w: snapshot %s not found", ErrNotFound, snapshotID)
		}
		defer manifestsDir.Close()

		rootManifestDir, rOK, err := project.OpenDirAtReadOnly(int(manifestsDir.Fd()), cfgRoot.ID)
		if err != nil || !rOK {
			if err != nil {
				return err
			}
			return fmt.Errorf("%w: snapshot %s not found", ErrNotFound, snapshotID)
		}
		defer rootManifestDir.Close()

		var target *ConfigSnapshot
		for _, candName := range []string{snapshotID + ".json", ".pending-" + snapshotID + ".json"} {
			snap, readErr := readSnapshotManifestAt(rootManifestDir, candName)
			if readErr != nil {
				return readErr
			}
			if snap.ID != "" {
				if snap.ID != snapshotID || snap.RootID != cfgRoot.ID || snap.Scope != cfgRoot.Scope {
					return fmt.Errorf("%w: snapshot manifest %s identity/scope/root mismatch", ErrConflict, candName)
				}
				target = &snap
				break
			}
		}
		if target == nil {
			return fmt.Errorf("%w: snapshot %s not found", ErrNotFound, snapshotID)
		}
		if expectedCommitSHA != "" && target.ImmutableCommitSHA != expectedCommitSHA {
			return fmt.Errorf("%w: snapshot %s commit %s != expected %s", ErrConflict, target.ID, target.ImmutableCommitSHA, expectedCommitSHA)
		}
		resolved, err := resolveGitRef(gitDirF, nil, "refs/agw/snapshots/"+cfgRoot.ID+"/"+target.ID)
		if err != nil {
			return err
		}
		if resolved != target.ImmutableCommitSHA {
			return fmt.Errorf("%w: snapshot %s commit %s does not match git ref %q", ErrConflict, target.ID, target.ImmutableCommitSHA, resolved)
		}

		var entry *SnapshotFileEntry
		for i := range target.FileManifest {
			if target.FileManifest[i].RelativePath == cleanRel {
				entry = &target.FileManifest[i]
				break
			}
		}
		if entry == nil {
			return fmt.Errorf("%w: %s not in snapshot %s", ErrNotFound, cleanRel, snapshotID)
		}
		expectedEntrySHA = entry.SHA256

		blob, err := runSnapshotGitBounded(gitDirF, configstudio.MaxSnapshotFileBytes+1, "cat-file", "blob", target.ImmutableCommitSHA+":"+cleanRel)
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
	if gotSHA != expectedEntrySHA {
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

func reconcileScopeLocked(scope project.Scope, gitDirF, lockFile, manifestsDir *os.File) error {
	empty, err := validateConfigsGitHead(gitDirF)
	if err != nil {
		return err
	}
	if !empty {
		if err := tightenPrivateTreeAt(gitDirF); err != nil {
			return err
		}
		if err := cleanStaleGitRefLocksAt(gitDirF); err != nil {
			return err
		}
	}
	defer func() {
		_, _ = reconcileErrOrTighten(gitDirF)
	}()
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
			if err != nil {
				_ = rootDirF.Close()
				return fmt.Errorf("reconcile pending manifest %s: %w", name, err)
			}
			if snap.RootID != rd.Name() || snap.Scope != scope {
				_ = rootDirF.Close()
				return fmt.Errorf("%w: pending manifest %s root/scope mismatch", ErrConflict, name)
			}
			ref := "refs/agw/snapshots/" + snap.RootID + "/" + snap.ID
			resolved, err := resolveGitRef(gitDirF, lockFile, ref)
			if err != nil {
				_ = rootDirF.Close()
				return err
			}
			switch {
			case resolved == snap.ImmutableCommitSHA && resolved != "":
				// Ref was published before crash: roll forward by publishing final manifest.
				finalName := snap.ID + ".json"
				if err := project.WriteJSONAtomicAt(rootDirF, finalName, snap); err != nil {
					_ = rootDirF.Close()
					return err
				}
				if err := syscall.Unlinkat(int(rootDirF.Fd()), name); err != nil && !errors.Is(err, os.ErrNotExist) {
					_ = rootDirF.Close()
					return err
				}
				_ = rootDirF.Sync()
			case resolved == "":
				// Confirmed absent in configs.git: roll back by removing pending manifest.
				if err := syscall.Unlinkat(int(rootDirF.Fd()), name); err != nil && !errors.Is(err, os.ErrNotExist) {
					_ = rootDirF.Close()
					return err
				}
				_ = rootDirF.Sync()
			default:
				_ = rootDirF.Close()
				return fmt.Errorf("%w: pending manifest %s conflicts with git ref %s", ErrConflict, name, resolved)
			}
		}
		_ = rootDirF.Close()
	}
	if _, err := reconcileErrOrTighten(gitDirF); err != nil {
		return err
	}
	return nil
}

func reconcileErrOrTighten(gitDirF *os.File) (bool, error) {
	empty, err := isDirEmpty(gitDirF)
	if err != nil || empty {
		return empty, err
	}
	return false, tightenPrivateTreeAt(gitDirF)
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
	snap, err := project.ReadJSONFileAt[ConfigSnapshot](dir, fileName, ConfigSnapshot{}, func(s ConfigSnapshot) error {
		if s.SchemaVersion != SchemaVersion {
			return fmt.Errorf("%w: unsupported snapshot schema_version %d", ErrUnsupportedSchema, s.SchemaVersion)
		}
		if !IsValidSnapshotID(s.ID) || !project.IsValidConfigRootID(s.RootID) {
			return fmt.Errorf("%w: invalid snapshot manifest identifiers", ErrUnsupportedSchema)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, project.ErrUnsupportedSchema) {
			return ConfigSnapshot{}, fmt.Errorf("%w: %v", ErrUnsupportedSchema, err)
		}
		return ConfigSnapshot{}, err
	}
	if snap.ID == "" {
		return ConfigSnapshot{}, nil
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

func validateConfigsGitHead(gitDirF *os.File) (bool, error) {
	fd, err := syscall.Openat(int(gitDirF.Fd()), "HEAD", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err == nil {
		var st syscall.Stat_t
		statErr := syscall.Fstat(fd, &st)
		_ = syscall.Close(fd)
		if statErr != nil {
			return false, fmt.Errorf("fstat configs.git HEAD: %w", statErr)
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			return false, fmt.Errorf("%w: configs.git HEAD must be a regular file", project.ErrInsecurePermissions)
		}
		return false, nil
	}
	if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENXIO) {
		return false, fmt.Errorf("%w: unsafe configs.git HEAD (%v)", project.ErrInsecurePermissions, err)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("check configs.git HEAD: %w", err)
	}
	empty, emptyErr := isDirEmpty(gitDirF)
	if emptyErr != nil {
		return false, fmt.Errorf("check configs.git emptiness: %w", emptyErr)
	}
	if !empty {
		return false, fmt.Errorf("%w: configs.git is missing HEAD in populated repository", ErrConflict)
	}
	return true, nil
}

func ensureBareGitRepo(gitDirF, lockFile *os.File) error {
	empty, err := validateConfigsGitHead(gitDirF)
	if err != nil {
		return err
	}
	if !empty {
		return nil
	}
	defer func() {
		_, _ = reconcileErrOrTighten(gitDirF)
	}()
	if _, err := runSnapshotGitLocked(gitDirF, lockFile, nil, nil, "init", "--bare", "--initial-branch=main", "--shared=0600", "--template="); err != nil {
		return err
	}
	return tightenPrivateTreeAt(gitDirF)
}

func isDirEmpty(dirF *os.File) (bool, error) {
	if _, err := dirF.Seek(0, 0); err != nil {
		return false, err
	}
	names, err := dirF.Readdirnames(1)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	return len(names) == 0, nil
}

func tightenPrivateTreeAt(dirF *os.File) error {
	if err := dirF.Chmod(0o700); err != nil {
		return err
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
			return fmt.Errorf("%w: symlink %q is not permitted in snapshot store", project.ErrInsecurePermissions, name)
		}
		if ent.IsDir() {
			subFD, openErr := syscall.Openat(parentFD, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if openErr != nil {
				if errors.Is(openErr, syscall.ELOOP) || errors.Is(openErr, syscall.ENOTDIR) || errors.Is(openErr, syscall.ENXIO) {
					return fmt.Errorf("%w: %q in snapshot store must be a directory: %v", project.ErrInsecurePermissions, name, openErr)
				}
				return openErr
			}
			subF := os.NewFile(uintptr(subFD), name)
			subErr := tightenPrivateTreeAt(subF)
			_ = subF.Close()
			if subErr != nil {
				return subErr
			}
			continue
		}
		fd, openErr := syscall.Openat(parentFD, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if openErr != nil {
			if errors.Is(openErr, os.ErrNotExist) {
				continue
			}
			if errors.Is(openErr, syscall.ELOOP) || errors.Is(openErr, syscall.ENXIO) {
				return fmt.Errorf("%w: unsafe entry %q is not permitted in snapshot store: %v", project.ErrInsecurePermissions, name, openErr)
			}
			return openErr
		}
		f := os.NewFile(uintptr(fd), name)
		var st syscall.Stat_t
		if statErr := syscall.Fstat(fd, &st); statErr != nil {
			_ = f.Close()
			return fmt.Errorf("fstat snapshot store entry %q: %w", name, statErr)
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			_ = f.Close()
			return fmt.Errorf("%w: snapshot store entry %q must be a regular file", project.ErrInsecurePermissions, name)
		}
		if chmodErr := f.Chmod(0o600); chmodErr != nil {
			_ = f.Close()
			return chmodErr
		}
		_ = f.Close()
	}
	return nil
}

// cleanStaleGitRefLocksAt removes leftover Git .lock files from interrupted updates while holding the scope write lock.
func cleanStaleGitRefLocksAt(gitDirF *os.File) error {
	rootRemoved := false
	for _, lockName := range []string{"HEAD.lock", "packed-refs.lock"} {
		unlinked, err := unlinkRegularLockAt(int(gitDirF.Fd()), lockName)
		if err != nil {
			return err
		}
		if unlinked {
			rootRemoved = true
		}
	}
	if rootRemoved {
		if err := gitDirF.Sync(); err != nil {
			return err
		}
	}

	refsFD, err := syscall.Openat(int(gitDirF.Fd()), "refs", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return fmt.Errorf("%w: configs.git refs must be a directory: %v", project.ErrInsecurePermissions, err)
		}
		return fmt.Errorf("open configs.git refs: %w", err)
	}
	refsF := os.NewFile(uintptr(refsFD), "refs")
	defer refsF.Close()

	return cleanStaleLocksInDirAt(refsF)
}

func cleanStaleLocksInDirAt(dirF *os.File) error {
	if _, err := dirF.Seek(0, 0); err != nil {
		return err
	}
	entries, err := dirF.ReadDir(-1)
	if err != nil {
		return err
	}
	parentFD := int(dirF.Fd())
	removed := false
	for _, ent := range entries {
		name := ent.Name()
		if ent.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink %q is not permitted in snapshot refs", project.ErrInsecurePermissions, name)
		}
		if ent.IsDir() {
			subFD, openErr := syscall.Openat(parentFD, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if openErr != nil {
				if errors.Is(openErr, syscall.ELOOP) || errors.Is(openErr, syscall.ENOTDIR) {
					return fmt.Errorf("%w: %q in snapshot refs must be a directory: %v", project.ErrInsecurePermissions, name, openErr)
				}
				return openErr
			}
			subF := os.NewFile(uintptr(subFD), name)
			subErr := cleanStaleLocksInDirAt(subF)
			_ = subF.Close()
			if subErr != nil {
				return subErr
			}
			continue
		}
		if strings.HasSuffix(name, ".lock") {
			unlinked, err := unlinkRegularLockAt(parentFD, name)
			if err != nil {
				return err
			}
			if unlinked {
				removed = true
			}
		}
	}
	if removed {
		return dirF.Sync()
	}
	return nil
}

func unlinkRegularLockAt(parentFD int, name string) (bool, error) {
	fd, err := syscall.Openat(parentFD, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return false, fmt.Errorf("%w: lock %q must not be a symlink", project.ErrInsecurePermissions, name)
		}
		return false, fmt.Errorf("open lock %q: %w", name, err)
	}
	var st syscall.Stat_t
	statErr := syscall.Fstat(fd, &st)
	_ = syscall.Close(fd)
	if statErr != nil {
		return false, fmt.Errorf("fstat lock %q: %w", name, statErr)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return false, fmt.Errorf("%w: lock %q must be a regular file", project.ErrInsecurePermissions, name)
	}
	if err := syscall.Unlinkat(parentFD, name); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("unlink stale lock %q: %w", name, err)
	}
	return true, nil
}

// writeLooseGitObjectAt writes an unpacked Git loose object directly into configs.git/objects
// using Git's required SHA-1 object format, verifying content integrity before reusing an existing
// object file and enforcing 0600 permissions under the scope write lock.
func writeLooseGitObjectAt(gitDirF *os.File, objType string, payload []byte) (string, error) {
	header := fmt.Sprintf("%s %d\x00", objType, len(payload))
	raw := make([]byte, 0, len(header)+len(payload))
	raw = append(raw, header...)
	raw = append(raw, payload...)

	// SHA-1 is required here because Git loose object paths and pack/tree headers use SHA-1 object IDs.
	sum := sha1.Sum(raw)
	sha := hex.EncodeToString(sum[:])

	var zbuf bytes.Buffer
	zw, err := zlib.NewWriterLevel(&zbuf, zlib.DefaultCompression)
	if err != nil {
		return "", fmt.Errorf("zlib writer: %w", err)
	}
	if _, err := zw.Write(raw); err != nil {
		_ = zw.Close()
		return "", fmt.Errorf("zlib write: %w", err)
	}
	if err := zw.Close(); err != nil {
		return "", fmt.Errorf("zlib close: %w", err)
	}

	objectsDir, err := project.EnsurePrivateDirAt(int(gitDirF.Fd()), "objects")
	if err != nil {
		return "", err
	}
	defer objectsDir.Close()

	fanoutDir, err := project.EnsurePrivateDirAt(int(objectsDir.Fd()), sha[:2])
	if err != nil {
		return "", err
	}
	defer fanoutDir.Close()

	objName := sha[2:]
	fd, openErr := syscall.Openat(int(fanoutDir.Fd()), objName, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if openErr == nil {
		existing := os.NewFile(uintptr(fd), objName)
		var st syscall.Stat_t
		if statErr := syscall.Fstat(fd, &st); statErr != nil {
			_ = existing.Close()
			return "", fmt.Errorf("fstat loose object %s: %w", sha, statErr)
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			_ = existing.Close()
			return "", fmt.Errorf("%w: loose object %s must be a regular file", project.ErrInsecurePermissions, sha)
		}
		const maxCompressedLooseObjectBytes = 64 * 1024 * 1024
		if st.Size < 0 || st.Size > maxCompressedLooseObjectBytes {
			_ = existing.Close()
			return "", fmt.Errorf("%w: existing loose object %s exceeds bounded size", ErrConflict, sha)
		}
		compBytes, readFileErr := io.ReadAll(io.LimitReader(existing, maxCompressedLooseObjectBytes+1))
		if readFileErr != nil || int64(len(compBytes)) > maxCompressedLooseObjectBytes {
			_ = existing.Close()
			return "", fmt.Errorf("%w: existing loose object %s unreadable or exceeds bounded size", ErrConflict, sha)
		}
		br := bytes.NewReader(compBytes)
		zr, zErr := zlib.NewReader(br)
		if zErr != nil {
			_ = existing.Close()
			return "", fmt.Errorf("%w: existing loose object %s is corrupt: %v", ErrConflict, sha, zErr)
		}
		decoded, readErr := io.ReadAll(io.LimitReader(zr, int64(len(raw))+1))
		closeZErr := zr.Close()
		if readErr != nil || closeZErr != nil || br.Len() != 0 || !bytes.Equal(decoded, raw) {
			_ = existing.Close()
			return "", fmt.Errorf("%w: existing loose object %s content mismatch, trailing data, or corrupt", ErrConflict, sha)
		}
		if chmodErr := existing.Chmod(0o600); chmodErr != nil {
			_ = existing.Close()
			return "", fmt.Errorf("%w: chmod loose object %s: %v", project.ErrInsecurePermissions, sha, chmodErr)
		}
		if closeErr := existing.Close(); closeErr != nil {
			return "", fmt.Errorf("close loose object %s: %w", sha, closeErr)
		}
		return sha, nil
	}
	if errors.Is(openErr, syscall.ELOOP) || errors.Is(openErr, syscall.ENXIO) {
		return "", fmt.Errorf("%w: unsafe loose object %s: %v", project.ErrInsecurePermissions, sha, openErr)
	}
	if !errors.Is(openErr, os.ErrNotExist) {
		return "", fmt.Errorf("check loose object %s: %w", sha, openErr)
	}

	if err := project.WriteBytesAtomicAt(fanoutDir, objName, zbuf.Bytes()); err != nil {
		return "", fmt.Errorf("write loose object %s: %w", sha, err)
	}
	return sha, nil
}

func writeGitBlobFromBytes(gitDirF *os.File, data []byte) (string, error) {
	return writeLooseGitObjectAt(gitDirF, "blob", data)
}

type treeLeaf struct {
	relPath string
	mode    string
	sha     string
}

func buildGitTree(gitDirF *os.File, leaves []treeLeaf) (string, error) {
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

	type rawTreeEntry struct {
		sortKey string
		mode    string
		name    string
		shaHex  string
	}
	var entries []rawTreeEntry
	for _, l := range direct {
		entries = append(entries, rawTreeEntry{
			sortKey: l.relPath,
			mode:    l.mode,
			name:    l.relPath,
			shaHex:  l.sha,
		})
	}
	for dir, subLeaves := range subdirs {
		subSHA, err := buildGitTree(gitDirF, subLeaves)
		if err != nil {
			return "", err
		}
		entries = append(entries, rawTreeEntry{
			sortKey: dir + "/",
			mode:    "40000",
			name:    dir,
			shaHex:  subSHA,
		})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].sortKey < entries[j].sortKey })

	var buf bytes.Buffer
	for _, e := range entries {
		shaBytes, err := hex.DecodeString(e.shaHex)
		if err != nil || len(shaBytes) != 20 {
			return "", fmt.Errorf("invalid tree entry sha %q", e.shaHex)
		}
		fmt.Fprintf(&buf, "%s %s\x00", e.mode, e.name)
		buf.Write(shaBytes)
	}
	return writeLooseGitObjectAt(gitDirF, "tree", buf.Bytes())
}

func resolveGitRef(gitDirF, lockFile *os.File, ref string) (string, error) {
	empty, err := validateConfigsGitHead(gitDirF)
	if err != nil {
		return "", err
	}
	if empty {
		return "", nil
	}

	out, err := runSnapshotGitLocked(gitDirF, lockFile, nil, nil, "rev-parse", "--verify", "--quiet", ref)
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return "", nil
		}
		return "", fmt.Errorf("git rev-parse %s: %w", ref, err)
	}
	return strings.TrimSpace(string(out)), nil
}

func createGitCommit(gitDirF *os.File, treeSHA, parentSHA string, createdAt time.Time, message string) (string, error) {
	unixTS := fmt.Sprintf("%d +0000", createdAt.UTC().Unix())
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "tree %s\n", treeSHA)
	if parentSHA != "" && parentSHA != strings.Repeat("0", 40) {
		fmt.Fprintf(&buf, "parent %s\n", parentSHA)
	}
	fmt.Fprintf(&buf, "author Agent Workbench <agw@localhost> %s\n", unixTS)
	fmt.Fprintf(&buf, "committer Agent Workbench <agw@localhost> %s\n\n", unixTS)
	buf.WriteString(strings.TrimRight(message, "\n"))
	buf.WriteByte('\n')
	return writeLooseGitObjectAt(gitDirF, "commit", buf.Bytes())
}

func runSnapshotGit(gitDirF *os.File, stdin io.Reader, extraEnv []string, args ...string) ([]byte, error) {
	return runSnapshotGitWithIO(gitDirF, nil, stdin, extraEnv, 64<<10, args...)
}

func runSnapshotGitLocked(gitDirF, lockFile *os.File, stdin io.Reader, extraEnv []string, args ...string) ([]byte, error) {
	return runSnapshotGitWithIO(gitDirF, lockFile, stdin, extraEnv, 64<<10, args...)
}

func runSnapshotGitWithIO(gitDirF, lockFile *os.File, stdin io.Reader, extraEnv []string, maxOutBytes int, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), snapshotGitTimeout)
	defer cancel()

	fullArgs := []string{
		"--git-dir=/proc/self/fd/3",
		"--no-optional-locks",
		"-c", "core.sharedRepository=0600",
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.autocrlf=false",
		"-c", "core.quotePath=false",
		"-c", "core.sshCommand=/bin/false",
		"-c", "credential.helper=",
	}
	fullArgs = append(fullArgs, args...)

	gitPath, err := exec.LookPath("git")
	if err != nil {
		return nil, fmt.Errorf("locate git: %w", err)
	}
	shArgs := make([]string, 0, len(fullArgs)+4)
	shArgs = append(shArgs, "-c", `umask 077 && exec "$@"`, "agw-git", gitPath)
	shArgs = append(shArgs, fullArgs...)
	cmd := exec.CommandContext(ctx, "/bin/sh", shArgs...)
	cmd.Dir = "/"
	extraFiles := []*os.File{gitDirF}
	if lockFile != nil {
		// Pass the locked .lock open file description on fd 4 so the kernel preserves LOCK_EX until child exit.
		extraFiles = append(extraFiles, lockFile)
	}
	cmd.ExtraFiles = extraFiles
	cmd.Stdin = stdin
	cmd.Env = executil.SanitizedGitEnv(append([]string{"GIT_LITERAL_PATHSPECS=1"}, extraEnv...)...)
	executil.ConfigureProcessGroup(cmd, 0)

	stdout := &executil.BoundedBuffer{Limit: maxOutBytes, OnTruncate: cancel}
	stderr := &executil.BoundedBuffer{Limit: 8192, OnTruncate: cancel}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	runErr := cmd.Run()
	if stdout.Truncated() {
		return nil, fmt.Errorf("git output exceeded %d bytes", maxOutBytes)
	}
	if stderr.Truncated() {
		return nil, fmt.Errorf("git stderr exceeded 8192 bytes")
	}
	if runErr != nil {
		return nil, fmt.Errorf("%w (%s)", runErr, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func runSnapshotGitBounded(gitDirF *os.File, maxOutBytes int, args ...string) ([]byte, error) {
	return runSnapshotGitWithIO(gitDirF, nil, nil, nil, maxOutBytes, args...)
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
