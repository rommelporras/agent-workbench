package configstudio

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/project"
	"github.com/agent-workbench/agent-workbench/internal/redaction"
)

// RestoreService implements Milestone 7 single-file conservative restore preview and CLI execution.
type RestoreService struct {
	store              *project.Store
	cs                 *Service
	snaps              SnapshotStore
	nowFn              func() time.Time
	lockScopeForRename func(project.Scope, func(*os.File, bool) error) error
	beforeRenameHook   func() error
	afterRenameHook    func() error
}

// NewRestoreService constructs a RestoreService backed by store, configstudio cs, and SnapshotStore snaps.
func NewRestoreService(store *project.Store, cs *Service, snaps SnapshotStore) (*RestoreService, error) {
	if store == nil || cs == nil || snaps == nil {
		return nil, fmt.Errorf("%w: store, configstudio service, and snapshot store are required", ErrInvalidInput)
	}
	return &RestoreService{
		store:              store,
		cs:                 cs,
		snaps:              snaps,
		nowFn:              func() time.Time { return time.Now().UTC() },
		lockScopeForRename: store.WithScopeReadLock,
	}, nil
}

// CreateRestorePreview validates target eligibility, reads bounded current and replacement bytes,
// computes the unified diff, and persists a single-use RestorePreview under the scope write lock.
func (rs *RestoreService) CreateRestorePreview(input CreateRestorePreviewInput, allowedScopes ...project.Scope) (RestorePreview, error) {
	if !project.IsValidConfigRootID(input.RootID) {
		return RestorePreview{}, fmt.Errorf("%w: invalid config_root_id %q", ErrInvalidInput, input.RootID)
	}
	cleanID, err := ValidateRelativeFileID(input.FileID)
	if err != nil {
		return RestorePreview{}, err
	}
	if input.SourceStore != SourceStorePrivateConfigsGit && input.SourceStore != SourceStoreNativeRepoGit {
		return RestorePreview{}, fmt.Errorf("%w: invalid source_store %q", ErrInvalidInput, input.SourceStore)
	}

	cfgRoot, err := rs.cs.lookupConfigRoot(input.RootID, allowedScopes...)
	if err != nil {
		return RestorePreview{}, err
	}
	_, _, missingOptional, isRegularRoot, driftErr := rs.cs.inspectRootTopology(cfgRoot)
	if missingOptional {
		return RestorePreview{}, fmt.Errorf("%w: optional config root is not present on disk", ErrNotFound)
	}
	if driftErr != nil {
		return RestorePreview{}, fmt.Errorf("%w: %v", ErrRootDrift, driftErr)
	}

	parentDir, _, leafF, leafFSType, info, absTarget, browseAllowed, snapshotAllowed, own, err := rs.openAndInspectTarget(cfgRoot, cleanID, isRegularRoot)
	if err != nil {
		return RestorePreview{}, err
	}
	_ = parentDir.Close()

	if err := checkRestoreFileSafety(info, leafF, leafFSType, browseAllowed, snapshotAllowed, own); err != nil {
		_ = leafF.Close()
		return RestorePreview{}, err
	}
	currentBytes, currentSHA, err := readBoundedRegularFD(leafF, info, cleanID)
	_ = leafF.Close()
	if err != nil {
		return RestorePreview{}, err
	}

	if len(redaction.ScanText("relative_path", cleanID)) > 0 || len(redaction.ScanText("file_content", string(currentBytes))) > 0 {
		return RestorePreview{}, fmt.Errorf("%w: target file matched secret rule; restore preview blocked", ErrPolicyDenied)
	}

	sourceRepoOrRootID, sourceManifestEntry, commitSHA, replacementBytes, err := rs.loadReplacementBytes(cfgRoot, cleanID, absTarget, input, allowedScopes...)
	if err != nil {
		return RestorePreview{}, err
	}
	if len(redaction.ScanText("replacement_content", string(replacementBytes))) > 0 {
		return RestorePreview{}, fmt.Errorf("%w: replacement content matched secret rule; restore preview blocked", ErrPolicyDenied)
	}
	repSum := sha256.Sum256(replacementBytes)
	replacementSHA := "sha256:" + hex.EncodeToString(repSum[:])

	hasDiff := !bytes.Equal(currentBytes, replacementBytes)
	diffText := ""
	if hasDiff {
		var diffErr error
		diffText, diffErr = buildUnifiedDiffBounded(cleanID, currentBytes, replacementBytes, MaxBrowseFileBytes)
		if diffErr != nil {
			return RestorePreview{}, fmt.Errorf("%w: diff exceeds %d bytes", ErrLimitExceeded, MaxBrowseFileBytes)
		}
		if len(redaction.ScanText("diff", diffText)) > 0 {
			return RestorePreview{}, fmt.Errorf("%w: restore diff matched secret rule; restore preview blocked", ErrPolicyDenied)
		}
	}

	previewID, err := project.NewOpaqueID("rst_")
	if err != nil {
		return RestorePreview{}, err
	}
	now := rs.nowFn()
	preview := RestorePreview{
		SchemaVersion:         RestoreSchemaVersion,
		PreviewID:             previewID,
		Scope:                 cfgRoot.Scope,
		RootID:                cfgRoot.ID,
		RegistrationRevision:  cfgRoot.RegistrationRevision,
		FileID:                cleanID,
		Tool:                  cfgRoot.Tool,
		Surface:               cfgRoot.Surface,
		LogicalPath:           cfgRoot.LogicalPath,
		TargetResolvedPath:    absTarget,
		Ownership:             own,
		SourceStore:           input.SourceStore,
		SourceRepoOrRootID:    sourceRepoOrRootID,
		SourceManifestEntry:   sourceManifestEntry,
		SnapshotCommitSHA:     commitSHA,
		ExpectedCurrentSHA256: currentSHA,
		ReplacementSHA256:     replacementSHA,
		HasDiff:               hasDiff,
		Diff:                  diffText,
		CreatedAt:             now,
		ExpiresAt:             now.Add(DefaultRestorePreviewTTL),
	}

	if err := rs.store.WithScopeWriteLock(cfgRoot.Scope, func(scopeDir *os.File) error {
		liveRoot, err := rs.store.GetConfigRootInScopeLocked(scopeDir, cfgRoot.Scope, cfgRoot.ID)
		if err != nil {
			return mapProjectErr(err)
		}
		if liveRoot.RegistrationRevision != cfgRoot.RegistrationRevision {
			return fmt.Errorf("%w: config root registration_revision changed (%d != %d)", ErrRootDrift, liveRoot.RegistrationRevision, cfgRoot.RegistrationRevision)
		}
		restoresDir, err := project.EnsurePrivateDirAt(int(scopeDir.Fd()), "restores")
		if err != nil {
			return err
		}
		defer restoresDir.Close()
		previewsDir, err := project.EnsurePrivateDirAt(int(restoresDir.Fd()), "previews")
		if err != nil {
			return err
		}
		defer previewsDir.Close()
		return project.WriteJSONAtomicAt(previewsDir, preview.PreviewID+".json", preview)
	}); err != nil {
		return RestorePreview{}, err
	}
	return preview, nil
}

// ExecuteRestore runs the 6-step conservative single-file restore workflow:
// reject before backup on any safety/hash/secret failure, backup exact preimage buffer to configs.git,
// write sibling temp file, re-verify target preimage immediately before Renameat, and verify post-write SHA-256.
func (rs *RestoreService) ExecuteRestore(input ExecuteRestoreInput, allowedScopes ...project.Scope) (RestoreResult, error) {
	if !IsValidRestorePreviewID(input.PreviewID) {
		return RestoreResult{}, fmt.Errorf("%w: invalid preview_id %q", ErrInvalidInput, input.PreviewID)
	}
	if !input.ConfirmTargetAgentStopped {
		return RestoreResult{}, fmt.Errorf("%w: user must confirm target agent is stopped (--confirm-agent-stopped)", ErrPolicyDenied)
	}

	preview, err := rs.loadRestorePreview(input.PreviewID, allowedScopes...)
	if err != nil {
		return RestoreResult{}, err
	}
	releaseExecLock, err := rs.lockRestoreExecution(preview.Scope)
	if err != nil {
		return RestoreResult{}, err
	}
	defer releaseExecLock()

	// Re-load under exclusive restore execution lock so concurrent runs serialize before Step 4 backup.
	preview, err = rs.loadRestorePreview(input.PreviewID, preview.Scope)
	if err != nil {
		return RestoreResult{}, err
	}
	if preview.ConsumedAt != nil {
		return RestoreResult{}, fmt.Errorf("%w: preview %s was already executed", ErrPreviewConsumed, preview.PreviewID)
	}
	now := rs.nowFn()
	if now.After(preview.ExpiresAt) {
		return RestoreResult{}, fmt.Errorf("%w: preview %s expired at %s", ErrPreviewExpired, preview.PreviewID, preview.ExpiresAt.Format(time.RFC3339))
	}

	// Step 3a: Re-verify root registration & topology BEFORE any backup.
	cfgRoot, err := rs.cs.lookupConfigRoot(preview.RootID, preview.Scope)
	if err != nil {
		return RestoreResult{}, err
	}
	if cfgRoot.RegistrationRevision != preview.RegistrationRevision {
		return RestoreResult{}, fmt.Errorf("%w: config root registration_revision changed (%d != %d)", ErrRootDrift, cfgRoot.RegistrationRevision, preview.RegistrationRevision)
	}
	_, _, missingOptional, isRegularRoot, driftErr := rs.cs.inspectRootTopology(cfgRoot)
	if missingOptional {
		return RestoreResult{}, fmt.Errorf("%w: optional config root is missing", ErrNotFound)
	}
	if driftErr != nil {
		return RestoreResult{}, fmt.Errorf("%w: %v", ErrRootDrift, driftErr)
	}

	// Step 3b: Open parent + leaf no-follow and verify target eligibility & preimage hash BEFORE backup.
	parentDir, leafName, leafF, leafFSType, info, absTarget, browseAllowed, snapshotAllowed, own, err := rs.openAndInspectTarget(cfgRoot, preview.FileID, isRegularRoot)
	if err != nil {
		return RestoreResult{}, err
	}
	defer parentDir.Close()
	origParentInfo, err := parentDir.Stat()
	if err != nil {
		_ = leafF.Close()
		return RestoreResult{}, fmt.Errorf("%w: stat target parent: %v", ErrRootDrift, err)
	}

	if absTarget != preview.TargetResolvedPath {
		_ = leafF.Close()
		return RestoreResult{}, fmt.Errorf("%w: target path %q does not match preview %q", ErrRootDrift, absTarget, preview.TargetResolvedPath)
	}
	if err := checkRestoreFileSafety(info, leafF, leafFSType, browseAllowed, snapshotAllowed, own); err != nil {
		_ = leafF.Close()
		return RestoreResult{}, err
	}
	currentBuf, currentSHA, err := readBoundedRegularFD(leafF, info, preview.FileID)
	_ = leafF.Close()
	if err != nil {
		return RestoreResult{}, err
	}
	if currentSHA != preview.ExpectedCurrentSHA256 {
		return RestoreResult{}, fmt.Errorf("%w: current file sha256 %s != preview expected %s", ErrConflict, currentSHA, preview.ExpectedCurrentSHA256)
	}
	if len(redaction.ScanText("relative_path", preview.FileID)) > 0 || len(redaction.ScanText("file_content", string(currentBuf))) > 0 {
		return RestoreResult{}, fmt.Errorf("%w: current file failed pre-backup secret scan; aborted before writing to configs.git", ErrPolicyDenied)
	}

	// Step 3c: Extract replacement bytes from bound source_store and verify SHA-256 + secret scan BEFORE backup.
	replacementBuf, err := rs.readBoundReplacement(cfgRoot, preview)
	if err != nil {
		return RestoreResult{}, err
	}
	repSum := sha256.Sum256(replacementBuf)
	repSHA := "sha256:" + hex.EncodeToString(repSum[:])
	if repSHA != preview.ReplacementSHA256 {
		return RestoreResult{}, fmt.Errorf("%w: replacement sha256 %s != preview %s", ErrConflict, repSHA, preview.ReplacementSHA256)
	}
	if len(redaction.ScanText("replacement_content", string(replacementBuf))) > 0 {
		return RestoreResult{}, fmt.Errorf("%w: replacement content matched secret rule; aborted before backup", ErrPolicyDenied)
	}

	// Step 4: Backup exact scanned preimage buffer to configs.git (under scope write lock).
	backupSnap, err := rs.snaps.BackupSingleFileBuffer(cfgRoot, preview.FileID, info.Mode().Perm(), currentBuf, "pre-restore backup for "+preview.PreviewID)
	if err != nil {
		return RestoreResult{}, err
	}

	result := RestoreResult{
		PreviewID:          preview.PreviewID,
		RootID:             preview.RootID,
		FileID:             preview.FileID,
		TargetResolvedPath: absTarget,
		BackupSnapshotID:   backupSnap.ID,
		BackupCommitSHA:    backupSnap.ImmutableCommitSHA,
		ReplacementSHA256:  preview.ReplacementSHA256,
		ExecutedAt:         now,
	}

	// Step 5: Write sibling temp file in parentDir, re-verify target preimage immediately before Renameat.
	parentFD := int(parentDir.Fd())
	tmpName, err := writeSiblingTempFile(parentFD, replacementBuf, info.Mode().Perm())
	if err != nil {
		return result, err
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = syscall.Unlinkat(parentFD, tmpName)
		}
	}()

	if rs.beforeRenameHook != nil {
		if err := rs.beforeRenameHook(); err != nil {
			return result, err
		}
	}

	// Recheck live root registration, target parent/inode/hash, and execute final atomic
	// rename under scope read lock (canonical lock order: restores/.exec.lock -> <scope>/.lock).
	renameErr := rs.lockScopeForRename(preview.Scope, func(scopeDir *os.File, exists bool) error {
		if !exists || scopeDir == nil {
			return fmt.Errorf("%w: config root %s", ErrNotFound, preview.RootID)
		}
		liveRoot, err := rs.store.GetConfigRootInScopeLocked(scopeDir, preview.Scope, preview.RootID)
		if err != nil {
			return mapProjectErr(err)
		}
		if liveRoot.RegistrationRevision != preview.RegistrationRevision {
			return fmt.Errorf("%w: config root registration_revision changed (%d != %d)", ErrRootDrift, liveRoot.RegistrationRevision, preview.RegistrationRevision)
		}

		recheckParent, pErr := rs.openRegisteredParentNoFollow(cfgRoot, preview.FileID, isRegularRoot)
		if pErr != nil {
			return pErr
		}
		recheckParentInfo, statErr := recheckParent.Stat()
		_ = recheckParent.Close()
		if statErr != nil || !os.SameFile(origParentInfo, recheckParentInfo) {
			return fmt.Errorf("%w: target parent directory moved or changed before rename", ErrRootDrift)
		}

		recheckF, recheckInfo, err := openLeafRegularNoFollow(parentFD, leafName)
		if err != nil {
			return fmt.Errorf("%w: target disappeared or became symlink before rename: %v", ErrRootDrift, err)
		}
		recheckDev, recheckIno, ok1 := statDevIno(recheckInfo)
		origDev, origIno, ok2 := statDevIno(info)
		if !ok1 || !ok2 || recheckDev != origDev || recheckIno != origIno || statNlink(recheckInfo) != 1 || recheckInfo.Mode() != info.Mode() {
			_ = recheckF.Close()
			return fmt.Errorf("%w: target inode, mode, or link count changed before rename", ErrConflict)
		}
		_, recheckSHA, err := readBoundedRegularFD(recheckF, recheckInfo, preview.FileID)
		_ = recheckF.Close()
		if err != nil {
			return err
		}
		if recheckSHA != preview.ExpectedCurrentSHA256 {
			return fmt.Errorf("%w: target modified concurrently before rename (%s != %s)", ErrConflict, recheckSHA, preview.ExpectedCurrentSHA256)
		}

		if err := syscall.Renameat(parentFD, tmpName, parentFD, leafName); err != nil {
			return fmt.Errorf("atomic rename: %w", err)
		}
		return nil
	})
	if renameErr != nil {
		return result, renameErr
	}
	cleanupTmp = false
	result.Renamed = true

	if consumeErr := rs.markPreviewConsumed(preview); consumeErr != nil {
		result.OutcomeDetail = fmt.Sprintf("atomic rename succeeded, but marking preview consumed failed: %v", consumeErr)
		return result, fmt.Errorf("%w: %s", ErrPostWriteVerificationFailed, result.OutcomeDetail)
	}

	if err := parentDir.Sync(); err != nil {
		result.OutcomeDetail = fmt.Sprintf("atomic rename succeeded, but parent directory sync failed: %v", err)
		return result, fmt.Errorf("%w: %s", ErrPostWriteVerificationFailed, result.OutcomeDetail)
	}

	if rs.afterRenameHook != nil {
		if err := rs.afterRenameHook(); err != nil {
			result.OutcomeDetail = fmt.Sprintf("atomic rename succeeded, but post-write check failed: %v", err)
			return result, fmt.Errorf("%w: %s", ErrPostWriteVerificationFailed, result.OutcomeDetail)
		}
	}

	// Step 6: Post-write verification via re-opened registered parent directory.
	postParent, pErr := rs.openRegisteredParentNoFollow(cfgRoot, preview.FileID, isRegularRoot)
	if pErr != nil {
		result.OutcomeDetail = fmt.Sprintf("atomic rename succeeded, but reopening registered parent failed: %v", pErr)
		return result, fmt.Errorf("%w: %s", ErrPostWriteVerificationFailed, result.OutcomeDetail)
	}
	defer postParent.Close()
	postParentInfo, statErr := postParent.Stat()
	if statErr != nil || !os.SameFile(origParentInfo, postParentInfo) {
		result.OutcomeDetail = "atomic rename succeeded, but registered parent directory moved after rename"
		return result, fmt.Errorf("%w: %s", ErrPostWriteVerificationFailed, result.OutcomeDetail)
	}
	postF, postInfo, err := openLeafRegularNoFollow(int(postParent.Fd()), leafName)
	if err != nil {
		result.OutcomeDetail = fmt.Sprintf("atomic rename succeeded, but reopening target failed: %v", err)
		return result, fmt.Errorf("%w: %s", ErrPostWriteVerificationFailed, result.OutcomeDetail)
	}
	_, appliedSHA, err := readBoundedRegularFD(postF, postInfo, preview.FileID)
	_ = postF.Close()
	if err != nil {
		result.OutcomeDetail = fmt.Sprintf("atomic rename succeeded, but reading resulting target failed: %v", err)
		return result, fmt.Errorf("%w: %s", ErrPostWriteVerificationFailed, result.OutcomeDetail)
	}
	result.AppliedSHA256 = appliedSHA
	if appliedSHA != preview.ReplacementSHA256 {
		result.OutcomeDetail = fmt.Sprintf("atomic rename succeeded, but post-write sha256 %s != expected %s", appliedSHA, preview.ReplacementSHA256)
		return result, fmt.Errorf("%w: %s", ErrPostWriteVerificationFailed, result.OutcomeDetail)
	}

	result.PostWriteVerified = true
	result.OutcomeDetail = "atomic rename and post-write sha256 verification succeeded"
	return result, nil
}

func (rs *RestoreService) markPreviewConsumed(preview RestorePreview) error {
	consumedAt := rs.nowFn()
	return rs.store.WithScopeWriteLock(preview.Scope, func(scopeDir *os.File) error {
		restoresDir, err := project.EnsurePrivateDirAt(int(scopeDir.Fd()), "restores")
		if err != nil {
			return err
		}
		defer restoresDir.Close()
		previewsDir, err := project.EnsurePrivateDirAt(int(restoresDir.Fd()), "previews")
		if err != nil {
			return err
		}
		defer previewsDir.Close()
		preview.ConsumedAt = &consumedAt
		return project.WriteJSONAtomicAt(previewsDir, preview.PreviewID+".json", preview)
	})
}

func (rs *RestoreService) openAndInspectTarget(cfgRoot project.ConfigRoot, cleanID string, isRegularRoot bool) (
	parentDir *os.File,
	leafName string,
	leafF *os.File,
	leafFSType string,
	info os.FileInfo,
	absTarget string,
	browseAllowed bool,
	snapshotAllowed bool,
	own Ownership,
	err error,
) {
	if isRegularRoot {
		expectedBase := filepath.Base(cfgRoot.ExpectedResolvedPath)
		if cleanID != expectedBase {
			return nil, "", nil, "", nil, "", false, false, Ownership{}, fmt.Errorf("%w: file_id %q does not match regular-file root", ErrNotFound, cleanID)
		}
		var reason string
		browseAllowed, snapshotAllowed, reason = evaluateRegularRootEligibility(cfgRoot)
		_ = reason
		absTarget = cfgRoot.ExpectedResolvedPath
		parentPath := filepath.Dir(absTarget)
		leafName = filepath.Base(absTarget)
		parentDir, err = openDirNoFollowAbs(parentPath)
		if err != nil {
			return nil, "", nil, "", nil, "", false, false, Ownership{}, fmt.Errorf("%w: open target parent: %v", ErrRootDrift, err)
		}
		parentFSType := rs.cs.statFSFn(int(parentDir.Fd()))
		if IsWindowsMountFS(parentFSType) || !IsLocalExt4FS(parentFSType) {
			_ = parentDir.Close()
			return nil, "", nil, "", nil, "", false, false, Ownership{}, fmt.Errorf("%w: parent directory on %s is unsupported for restore", ErrUnsupportedFS, parentFSType)
		}
		leafF, info, err = openLeafRegularNoFollow(int(parentDir.Fd()), leafName)
		if err != nil {
			_ = parentDir.Close()
			return nil, "", nil, "", nil, "", false, false, Ownership{}, mapOpenTargetErr(err)
		}
		leafFSType = rs.cs.statFSFn(int(leafF.Fd()))
		snapshotAllowed, _ = applyFSSnapshotEligibility(browseAllowed, snapshotAllowed, "", leafFSType)
		gitTop, gitTracked, gitIgnored, gitErr := probeGitRepoState(parentPath)
		own = classifyRegularFile(cfgRoot, cleanID, absTarget, leafFSType, statNlink(info), browseAllowed, gitTop, gitTracked, gitIgnored, gitErr != nil)
		own = applyRegularRootLogicalPolicy(cfgRoot, true, own)
		return parentDir, leafName, leafF, leafFSType, info, absTarget, browseAllowed, snapshotAllowed, own, nil
	}

	var reason string
	browseAllowed, snapshotAllowed, reason = EvaluateEligibility(cfgRoot, cleanID)
	_ = reason
	rootDir, _, err := rs.cs.openApprovedDirRoot(cfgRoot)
	if err != nil {
		return nil, "", nil, "", nil, "", false, false, Ownership{}, err
	}
	parts := strings.Split(cleanID, "/")
	curDir := rootDir
	for i := 0; i < len(parts)-1; i++ {
		nextDir, subErr := openSubdirNoFollow(int(curDir.Fd()), parts[i])
		_ = curDir.Close()
		if subErr != nil {
			return nil, "", nil, "", nil, "", false, false, Ownership{}, mapOpenTargetErr(subErr)
		}
		curDir = nextDir
	}
	parentDir = curDir
	parentFSType := rs.cs.statFSFn(int(parentDir.Fd()))
	if IsWindowsMountFS(parentFSType) || !IsLocalExt4FS(parentFSType) {
		_ = parentDir.Close()
		return nil, "", nil, "", nil, "", false, false, Ownership{}, fmt.Errorf("%w: parent directory on %s is unsupported for restore", ErrUnsupportedFS, parentFSType)
	}
	leafName = parts[len(parts)-1]
	leafF, info, err = openLeafRegularNoFollow(int(parentDir.Fd()), leafName)
	if err != nil {
		_ = parentDir.Close()
		return nil, "", nil, "", nil, "", false, false, Ownership{}, mapOpenTargetErr(err)
	}
	absTarget = filepath.Join(cfgRoot.ExpectedResolvedPath, filepath.FromSlash(cleanID))
	leafFSType = rs.cs.statFSFn(int(leafF.Fd()))
	snapshotAllowed, _ = applyFSSnapshotEligibility(browseAllowed, snapshotAllowed, "", leafFSType)
	gitTop, gitTracked, gitIgnored, gitErr := probeGitRepoState(filepath.Dir(absTarget))
	own = classifyRegularFile(cfgRoot, cleanID, absTarget, leafFSType, statNlink(info), browseAllowed, gitTop, gitTracked, gitIgnored, gitErr != nil)
	return parentDir, leafName, leafF, leafFSType, info, absTarget, browseAllowed, snapshotAllowed, own, nil
}

func checkRestoreFileSafety(info os.FileInfo, leafF *os.File, leafFSType string, browseAllowed, snapshotAllowed bool, own Ownership) error {
	if IsWindowsMountFS(leafFSType) || !IsLocalExt4FS(leafFSType) {
		return fmt.Errorf("%w: restore only supported on WSL ext4 (got %s)", ErrUnsupportedFS, leafFSType)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: target is not a regular file", ErrUnsupportedFile)
	}
	if statNlink(info) != 1 {
		return fmt.Errorf("%w: hard-linked restore target (nlink=%d) is rejected", ErrRestoreIneligible, statNlink(info))
	}
	mode := info.Mode()
	if mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fmt.Errorf("%w: special mode bits are unsupported for restore", ErrRestoreIneligible)
	}
	perm := mode.Perm()
	if perm&0o002 != 0 || perm&0o600 != 0o600 {
		return fmt.Errorf("%w: file permission %04o is unsupported for restore", ErrRestoreIneligible, perm)
	}
	fdPath := fmt.Sprintf("/proc/self/fd/%d", leafF.Fd())
	xattrLen, xattrErr := syscall.Listxattr(fdPath, nil)
	if xattrErr == nil && xattrLen > 0 {
		return fmt.Errorf("%w: extended attributes on target file are unsupported for restore", ErrRestoreIneligible)
	}
	if xattrErr != nil && !errors.Is(xattrErr, syscall.ENOTSUP) && !errors.Is(xattrErr, syscall.EOPNOTSUPP) && !errors.Is(xattrErr, syscall.ENOSYS) {
		return fmt.Errorf("%w: inspect extended attributes: %v", ErrRestoreIneligible, xattrErr)
	}
	if !browseAllowed || !snapshotAllowed || own.WritePolicy != PolicyEligibleForRestore {
		return fmt.Errorf("%w: target write_policy=%s drift=%s config=%s git=%s",
			ErrRestoreIneligible, own.WritePolicy, own.DriftStatus, own.ConfigProvenance, own.GitProvenance)
	}
	return nil
}

func readBoundedRegularFD(f *os.File, info os.FileInfo, label string) ([]byte, string, error) {
	if info.Size() > MaxSnapshotFileBytes {
		return nil, "", fmt.Errorf("%w: %s exceeds %d bytes", ErrLimitExceeded, label, MaxSnapshotFileBytes)
	}
	buf, err := io.ReadAll(io.LimitReader(f, MaxSnapshotFileBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("read %s: %w", label, err)
	}
	if len(buf) > MaxSnapshotFileBytes {
		return nil, "", fmt.Errorf("%w: %s exceeds %d bytes", ErrLimitExceeded, label, MaxSnapshotFileBytes)
	}
	sum := sha256.Sum256(buf)
	return buf, "sha256:" + hex.EncodeToString(sum[:]), nil
}

func (rs *RestoreService) loadReplacementBytes(cfgRoot project.ConfigRoot, cleanID, absTarget string, input CreateRestorePreviewInput, allowedScopes ...project.Scope) (
	sourceRepoOrRootID string,
	sourceManifestEntry string,
	commitSHA string,
	replacementBytes []byte,
	err error,
) {
	if input.SourceStore == SourceStorePrivateConfigsGit {
		if strings.TrimSpace(input.SnapshotID) == "" {
			return "", "", "", nil, fmt.Errorf("%w: snapshot_id is required for private_configs_git", ErrInvalidInput)
		}
		snap, err := rs.snaps.GetSnapshot(cfgRoot.ID, input.SnapshotID, allowedScopes...)
		if err != nil {
			return "", "", "", nil, err
		}
		data, err := rs.snaps.ReadSnapshotBlobAtCommit(cfgRoot.ID, snap.ID, snap.ImmutableCommitSHA, cleanID, allowedScopes...)
		if err != nil {
			return "", "", "", nil, err
		}
		return cfgRoot.ID, snap.ID + ":" + cleanID, snap.ImmutableCommitSHA, data, nil
	}

	ref := strings.TrimSpace(input.CommitSHA)
	if ref == "" {
		ref = "HEAD"
	}
	if strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, " \t\n\r\x00") {
		return "", "", "", nil, fmt.Errorf("%w: invalid commit_sha %q", ErrInvalidInput, ref)
	}
	gitTop, _, _, gitErr := probeGitRepoState(filepath.Dir(absTarget))
	if gitErr != nil || gitTop == "" {
		return "", "", "", nil, fmt.Errorf("%w: target is not inside a valid Git repository", ErrRestoreIneligible)
	}
	relGit, err := filepath.Rel(gitTop, absTarget)
	if err != nil || strings.HasPrefix(relGit, "..") {
		return "", "", "", nil, fmt.Errorf("%w: target outside resolved Git repository", ErrRestoreIneligible)
	}
	relSlash := filepath.ToSlash(relGit)

	repo, err := openDiffRepository(gitTop)
	if err != nil {
		return "", "", "", nil, fmt.Errorf("%w: %v", ErrRootDrift, err)
	}
	defer repo.close()

	commitOut, err := runGitReadOnlyBounded("/", []*os.File{repo.top, repo.metadata, repo.index}, nil, MaxSnapshotFileBytes,
		"--git-dir=/proc/self/fd/4", "rev-parse", "--verify", ref+"^{commit}")
	if err != nil {
		return "", "", "", nil, fmt.Errorf("%w: resolve commit %q: %v", ErrNotFound, ref, err)
	}
	commitSHA = strings.TrimSpace(string(commitOut))

	lsOut, err := runGitReadOnlyBounded("/", []*os.File{repo.top, repo.metadata, repo.index}, nil, MaxSnapshotFileBytes,
		"--git-dir=/proc/self/fd/4", "ls-tree", "-z", commitSHA, "--", relSlash)
	if err != nil {
		return "", "", "", nil, fmt.Errorf("%w: inspect tree entry %s:%s: %v", ErrNotFound, commitSHA, relSlash, err)
	}
	lsLine := string(lsOut)
	if !strings.HasPrefix(lsLine, "100644 ") && !strings.HasPrefix(lsLine, "100755 ") {
		return "", "", "", nil, fmt.Errorf("%w: commit entry %s:%s is not a regular file", ErrRestoreIneligible, commitSHA, relSlash)
	}

	blob, err := runGitReadOnlyBounded("/", []*os.File{repo.top, repo.metadata, repo.index}, nil, MaxSnapshotFileBytes,
		"--git-dir=/proc/self/fd/4", "cat-file", "blob", commitSHA+":"+relSlash)
	if err != nil {
		return "", "", "", nil, fmt.Errorf("%w: read commit blob %s:%s: %v", ErrNotFound, commitSHA, relSlash, err)
	}
	if len(blob) > MaxSnapshotFileBytes {
		return "", "", "", nil, fmt.Errorf("%w: replacement blob exceeds %d bytes", ErrLimitExceeded, MaxSnapshotFileBytes)
	}
	if err := repo.verify(); err != nil {
		return "", "", "", nil, fmt.Errorf("%w: %v", ErrRootDrift, err)
	}
	return gitTop, relSlash, commitSHA, blob, nil
}

func (rs *RestoreService) readBoundReplacement(cfgRoot project.ConfigRoot, preview RestorePreview) ([]byte, error) {
	if preview.SourceStore == SourceStorePrivateConfigsGit {
		parts := strings.SplitN(preview.SourceManifestEntry, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("%w: invalid source_manifest_entry %q", ErrInvalidInput, preview.SourceManifestEntry)
		}
		return rs.snaps.ReadSnapshotBlobAtCommit(preview.SourceRepoOrRootID, parts[0], preview.SnapshotCommitSHA, parts[1], cfgRoot.Scope)
	}
	repo, err := openDiffRepository(preview.SourceRepoOrRootID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRootDrift, err)
	}
	defer repo.close()

	lsOut, err := runGitReadOnlyBounded("/", []*os.File{repo.top, repo.metadata, repo.index}, nil, MaxSnapshotFileBytes,
		"--git-dir=/proc/self/fd/4", "ls-tree", "-z", preview.SnapshotCommitSHA, "--", preview.SourceManifestEntry)
	if err != nil {
		return nil, fmt.Errorf("%w: inspect bound tree entry: %v", ErrNotFound, err)
	}
	lsLine := string(lsOut)
	if !strings.HasPrefix(lsLine, "100644 ") && !strings.HasPrefix(lsLine, "100755 ") {
		return nil, fmt.Errorf("%w: bound commit entry is not a regular file", ErrRestoreIneligible)
	}

	blob, err := runGitReadOnlyBounded("/", []*os.File{repo.top, repo.metadata, repo.index}, nil, MaxSnapshotFileBytes,
		"--git-dir=/proc/self/fd/4", "cat-file", "blob", preview.SnapshotCommitSHA+":"+preview.SourceManifestEntry)
	if err != nil {
		return nil, fmt.Errorf("%w: read bound replacement blob: %v", ErrNotFound, err)
	}
	if len(blob) > MaxSnapshotFileBytes {
		return nil, fmt.Errorf("%w: replacement blob exceeds %d bytes", ErrLimitExceeded, MaxSnapshotFileBytes)
	}
	if err := repo.verify(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRootDrift, err)
	}
	return blob, nil
}

func (rs *RestoreService) loadRestorePreview(previewID string, allowedScopes ...project.Scope) (RestorePreview, error) {
	scopes := allowedScopes
	if len(scopes) == 0 {
		scopes = []project.Scope{project.ScopePersonal, project.ScopeWork}
	}
	for _, sc := range scopes {
		if !project.ValidScope(sc) {
			return RestorePreview{}, fmt.Errorf("%w: invalid scope %q", ErrInvalidInput, sc)
		}
		var found *RestorePreview
		err := rs.store.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				return nil
			}
			restoresDir, ok, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), "restores")
			if err != nil || !ok {
				return err
			}
			defer restoresDir.Close()
			previewsDir, ok, err := project.OpenDirAtReadOnly(int(restoresDir.Fd()), "previews")
			if err != nil || !ok {
				return err
			}
			defer previewsDir.Close()

			p, readErr := project.ReadJSONFileAt[RestorePreview](previewsDir, previewID+".json", RestorePreview{}, nil)
			if readErr != nil {
				if errors.Is(readErr, project.ErrUnsupportedSchema) {
					return fmt.Errorf("%w: %v", ErrUnsupportedSchema, readErr)
				}
				return readErr
			}
			if p.PreviewID == "" {
				return nil
			}
			if p.SchemaVersion != RestoreSchemaVersion {
				return fmt.Errorf("%w: unsupported restore preview schema_version %d", ErrUnsupportedSchema, p.SchemaVersion)
			}
			if p.Scope != sc {
				return fmt.Errorf("%w: restore preview scope mismatch", ErrConflict)
			}
			found = &p
			return nil
		})
		if err != nil {
			return RestorePreview{}, err
		}
		if found != nil {
			return *found, nil
		}
	}
	return RestorePreview{}, fmt.Errorf("%w: restore preview %s not found", ErrNotFound, previewID)
}

func (rs *RestoreService) lockRestoreExecution(scope project.Scope) (func(), error) {
	var lockF *os.File
	if err := rs.store.WithScopeWriteLock(scope, func(scopeDir *os.File) error {
		restoresDir, err := project.EnsurePrivateDirAt(int(scopeDir.Fd()), "restores")
		if err != nil {
			return err
		}
		defer restoresDir.Close()
		const baseFlags = syscall.O_RDWR | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
		var f *os.File
		for attempt := 0; attempt < 2; attempt++ {
			fd, openErr := syscall.Openat(int(restoresDir.Fd()), ".exec.lock", baseFlags, 0)
			if openErr == nil {
				f = os.NewFile(uintptr(fd), ".exec.lock")
				break
			}
			if errors.Is(openErr, syscall.ELOOP) {
				return fmt.Errorf("%w: restore lock file must not be a symlink", project.ErrInsecurePermissions)
			}
			if !errors.Is(openErr, os.ErrNotExist) {
				return fmt.Errorf("open restore exec lock: %w", openErr)
			}
			fd, creatErr := syscall.Openat(int(restoresDir.Fd()), ".exec.lock", baseFlags|syscall.O_CREAT|syscall.O_EXCL, 0o600)
			if creatErr == nil {
				f = os.NewFile(uintptr(fd), ".exec.lock")
				if cerr := f.Chmod(0o600); cerr != nil {
					_ = f.Close()
					return fmt.Errorf("%w: chmod restore exec lock: %v", project.ErrInsecurePermissions, cerr)
				}
				break
			}
			if !errors.Is(creatErr, syscall.EEXIST) {
				return fmt.Errorf("create restore exec lock: %w", creatErr)
			}
		}
		if f == nil {
			return fmt.Errorf("%w: restore exec lock changed during initialization", project.ErrInsecurePermissions)
		}
		var st syscall.Stat_t
		if serr := syscall.Fstat(int(f.Fd()), &st); serr != nil {
			_ = f.Close()
			return fmt.Errorf("fstat restore exec lock: %w", serr)
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Mode&0o7777 != 0o600 {
			_ = f.Close()
			return fmt.Errorf("%w: restore exec lock must be a 0600 regular file", project.ErrInsecurePermissions)
		}
		lockF = f
		return nil
	}); err != nil {
		return nil, err
	}
	for {
		err := syscall.Flock(int(lockF.Fd()), syscall.LOCK_EX)
		if err == nil {
			break
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		_ = lockF.Close()
		return nil, fmt.Errorf("flock restore exec lock: %w", err)
	}
	return func() {
		_ = syscall.Flock(int(lockF.Fd()), syscall.LOCK_UN)
		_ = lockF.Close()
	}, nil
}

func (rs *RestoreService) openRegisteredParentNoFollow(cfgRoot project.ConfigRoot, cleanID string, isRegularRoot bool) (*os.File, error) {
	_, _, missingOptional, observedRegular, driftErr := rs.cs.inspectRootTopology(cfgRoot)
	if missingOptional || driftErr != nil || observedRegular != isRegularRoot {
		return nil, fmt.Errorf("%w: registered root topology changed during restore", ErrRootDrift)
	}
	if isRegularRoot {
		return openDirNoFollowAbs(filepath.Dir(cfgRoot.ExpectedResolvedPath))
	}
	rootDir, _, err := rs.cs.openApprovedDirRoot(cfgRoot)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(cleanID, "/")
	curDir := rootDir
	for i := 0; i < len(parts)-1; i++ {
		nextDir, subErr := openSubdirNoFollow(int(curDir.Fd()), parts[i])
		_ = curDir.Close()
		if subErr != nil {
			return nil, mapOpenTargetErr(subErr)
		}
		curDir = nextDir
	}
	return curDir, nil
}

func writeSiblingTempFile(parentFD int, payload []byte, perm os.FileMode) (string, error) {
	var randBytes [8]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		return "", fmt.Errorf("generate temp name: %w", err)
	}
	tmpName := ".agw-restore-" + hex.EncodeToString(randBytes[:])
	fd, err := syscall.Openat(parentFD, tmpName, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, uint32(perm))
	if err != nil {
		return "", fmt.Errorf("create sibling temp file: %w", err)
	}
	f := os.NewFile(uintptr(fd), tmpName)
	cleanup := true
	defer func() {
		if cleanup {
			_ = syscall.Unlinkat(parentFD, tmpName)
		}
	}()
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("chmod sibling temp file: %w", err)
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("write sibling temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("sync sibling temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close sibling temp file: %w", err)
	}
	cleanup = false
	return tmpName, nil
}

func mapOpenTargetErr(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: target file does not exist", ErrNotFound)
	}
	if errors.Is(err, syscall.ELOOP) {
		return fmt.Errorf("%w: target path contains a symlink", ErrPathEscape)
	}
	return err
}
