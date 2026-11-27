package configstudio

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/agent-workbench/agent-workbench/internal/executil"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

const gitCmdTimeout = 5 * time.Second

// Service provides Milestone 5 read-only Config Studio inspection, file browsing, and diffs.
type Service struct {
	store    *project.Store
	statFSFn func(fd int) string
}

// NewService constructs a read-only Config Studio Service backed by store.
func NewService(store *project.Store) (*Service, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: store is required", ErrInvalidInput)
	}
	return &Service{
		store:    store,
		statFSFn: StatFSType,
	}, nil
}

// WithStatFS returns a shallow copy using a custom filesystem detector (for tests).
func (s *Service) WithStatFS(fn func(fd int) string) *Service {
	cp := *s
	if fn != nil {
		cp.statFSFn = fn
	}
	return &cp
}

// InspectRoot dynamically inspects a registered ConfigRoot (by opaque cfg_... ID),
// checking topology drift, filesystem type, mandatory exclusions, and 6-dimension ownership.
func (s *Service) InspectRoot(rootID string, allowedScopes ...project.Scope) (RootInspection, error) {
	cfgRoot, err := s.lookupConfigRoot(rootID, allowedScopes...)
	if err != nil {
		return RootInspection{}, err
	}

	out := RootInspection{
		Root:     cfgRoot,
		FSType:   "unknown",
		Files:    []FileEntry{},
		Warnings: []string{},
	}

	rootOwn, observedResolved, missingOptional, isRegularRoot, driftErr := s.inspectRootTopology(cfgRoot)
	out.RootOwnership = rootOwn
	out.Root.ObservedResolvedPath = observedResolved
	out.Root.ObservedAt = time.Now().UTC()
	if missingOptional {
		out.Warnings = append(out.Warnings, "optional config root is not present on disk")
		return out, nil
	}
	if driftErr != nil {
		out.Warnings = append(out.Warnings, driftErr.Error())
		return out, nil
	}

	if isRegularRoot {
		return s.inspectRegularRoot(cfgRoot, &out)
	}

	rootDir, fsType, err := s.openApprovedDirRoot(cfgRoot)
	if err != nil {
		return RootInspection{}, err
	}
	defer rootDir.Close()
	out.FSType = fsType

	if IsWindowsMountFS(fsType) {
		out.Warnings = append(out.Warnings, fmt.Sprintf("root resides on %s (Windows-mounted filesystem): browse read-only, snapshots/restore unsupported", fsType))
	}

	gitTop, gitTracked, gitIgnored, gitErr := probeGitRepoState(cfgRoot.ExpectedResolvedPath)
	out.GitRepoRoot = gitTop
	if gitErr != nil {
		out.Warnings = append(out.Warnings, fmt.Sprintf("git provenance unavailable (fail-closed blocked): %v", gitErr))
		out.RootOwnership.GitProvenance = GitUnknown
		out.RootOwnership.WritePolicy = PolicyBlocked
		out.RootOwnership.UIBadge = BadgeBlocked
	} else {
		out.RootOwnership.GitProvenance = classifyDirGitProvenance(cfgRoot.ExpectedResolvedPath, gitTop)
	}
	if cfgRoot.ExpectedKind == "symlink" && out.RootOwnership.GitProvenance == GitTracked {
		out.RootOwnership.ConfigProvenance = ConfigManagedSource
		out.RootOwnership.UIBadge = BadgeSymlinkToTracked
	}

	if err := s.walkDirNoFollow(rootDir, cfgRoot, fsType, gitTop, gitTracked, gitIgnored, gitErr != nil, &out); err != nil {
		return RootInspection{}, err
	}
	if out.FilesTruncated {
		out.Warnings = append(out.Warnings, fmt.Sprintf("file listing truncated to %d of %d entries", len(out.Files), out.FilesTotal))
	}
	return out, nil
}

func (s *Service) inspectRegularRoot(cfgRoot project.ConfigRoot, out *RootInspection) (RootInspection, error) {
	f, fileFSType, info, err := s.openRegularRootFile(cfgRoot)
	if err != nil {
		return RootInspection{}, err
	}
	defer f.Close()
	out.FSType = fileFSType

	if IsWindowsMountFS(fileFSType) {
		out.Warnings = append(out.Warnings, fmt.Sprintf("root resides on %s (Windows-mounted filesystem): browse read-only, snapshots/restore unsupported", fileFSType))
	}

	fileID := filepath.Base(cfgRoot.ExpectedResolvedPath)
	gitTop, gitTracked, gitIgnored, gitErr := probeGitRepoState(filepath.Dir(cfgRoot.ExpectedResolvedPath))
	out.GitRepoRoot = gitTop
	if gitErr != nil {
		out.Warnings = append(out.Warnings, fmt.Sprintf("git provenance unavailable (fail-closed blocked): %v", gitErr))
		out.RootOwnership.GitProvenance = GitUnknown
	}

	browseAllowed, snapshotAllowed, reason := evaluateRegularRootEligibility(cfgRoot)
	snapshotAllowed, reason = applyFSSnapshotEligibility(browseAllowed, snapshotAllowed, reason, fileFSType)
	nlink := statNlink(info)
	own := classifyRegularFile(cfgRoot, fileID, cfgRoot.ExpectedResolvedPath, fileFSType, nlink, browseAllowed, gitTop, gitTracked, gitIgnored, gitErr != nil)
	own = applyRegularRootLogicalPolicy(cfgRoot, true, own)
	if gitErr == nil {
		out.RootOwnership.GitProvenance = own.GitProvenance
	}
	out.RootOwnership.ConfigProvenance = own.ConfigProvenance
	out.RootOwnership.WritePolicy = own.WritePolicy
	out.RootOwnership.UIBadge = own.UIBadge

	out.FilesTotal = 1
	out.Files = append(out.Files, FileEntry{
		FileID:          fileID,
		SizeBytes:       info.Size(),
		Mode:            fmt.Sprintf("%04o", info.Mode().Perm()),
		Nlink:           nlink,
		FSType:          fileFSType,
		BrowseAllowed:   browseAllowed,
		SnapshotAllowed: snapshotAllowed,
		ExcludeReason:   reason,
		Ownership:       own,
	})
	return *out, nil
}

// ReadFile reads a single bounded, root-confined, non-excluded regular file from a ConfigRoot.
func (s *Service) ReadFile(rootID, fileID string, allowedScopes ...project.Scope) (FileContent, error) {
	cfgRoot, err := s.lookupConfigRoot(rootID, allowedScopes...)
	if err != nil {
		return FileContent{}, err
	}
	cleanID, err := validateRelFileID(fileID)
	if err != nil {
		return FileContent{}, err
	}
	_, missingOptional, isRegularRoot, driftErr := s.topologyReadyForFile(cfgRoot)
	if missingOptional {
		return FileContent{}, fmt.Errorf("%w: optional config root %s is absent", ErrNotFound, cfgRoot.ID)
	}
	if driftErr != nil {
		return FileContent{}, driftErr
	}

	if err := checkTargetEligibility(cfgRoot, cleanID, isRegularRoot); err != nil {
		return FileContent{}, err
	}

	f, fileFSType, info, absTarget, err := s.openTargetFileNoFollow(cfgRoot, cleanID, isRegularRoot)
	if err != nil {
		return FileContent{}, err
	}
	defer f.Close()

	if info.Size() > MaxBrowseFileBytes {
		return FileContent{}, fmt.Errorf("%w: %s exceeds %d bytes", ErrLimitExceeded, cleanID, MaxBrowseFileBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxBrowseFileBytes+1))
	if err != nil {
		return FileContent{}, fmt.Errorf("read %s: %w", cleanID, err)
	}
	if len(data) > MaxBrowseFileBytes {
		return FileContent{}, fmt.Errorf("%w: %s exceeds %d bytes", ErrLimitExceeded, cleanID, MaxBrowseFileBytes)
	}

	nlink := statNlink(info)
	gitTop, gitTracked, gitIgnored, gitErr := probeGitRepoState(filepath.Dir(absTarget))
	own := classifyRegularFile(cfgRoot, cleanID, absTarget, fileFSType, nlink, true, gitTop, gitTracked, gitIgnored, gitErr != nil)
	own = applyRegularRootLogicalPolicy(cfgRoot, isRegularRoot, own)

	return FileContent{
		RootID:    cfgRoot.ID,
		FileID:    cleanID,
		SizeBytes: int64(len(data)),
		FSType:    fileFSType,
		Ownership: own,
		Content:   string(data),
	}, nil
}

// DiffFile returns bounded read-only Git diff output computed from the validated file descriptor
// against the Git index baseline (never passing a working-tree pathname to git diff).
func (s *Service) DiffFile(rootID, fileID string, allowedScopes ...project.Scope) (FileDiff, error) {
	cfgRoot, err := s.lookupConfigRoot(rootID, allowedScopes...)
	if err != nil {
		return FileDiff{}, err
	}
	cleanID, err := validateRelFileID(fileID)
	if err != nil {
		return FileDiff{}, err
	}
	_, missingOptional, isRegularRoot, driftErr := s.topologyReadyForFile(cfgRoot)
	if missingOptional {
		return FileDiff{}, fmt.Errorf("%w: optional config root %s is absent", ErrNotFound, cfgRoot.ID)
	}
	if driftErr != nil {
		return FileDiff{}, driftErr
	}

	if err := checkTargetEligibility(cfgRoot, cleanID, isRegularRoot); err != nil {
		return FileDiff{}, err
	}

	f, fileFSType, info, absTarget, err := s.openTargetFileNoFollow(cfgRoot, cleanID, isRegularRoot)
	if err != nil {
		return FileDiff{}, err
	}
	defer f.Close()

	if info.Size() > MaxBrowseFileBytes {
		return FileDiff{}, fmt.Errorf("%w: %s exceeds %d bytes", ErrLimitExceeded, cleanID, MaxBrowseFileBytes)
	}
	currentBytes, err := io.ReadAll(io.LimitReader(f, MaxBrowseFileBytes+1))
	if err != nil {
		return FileDiff{}, fmt.Errorf("read %s: %w", cleanID, err)
	}
	if len(currentBytes) > MaxBrowseFileBytes {
		return FileDiff{}, fmt.Errorf("%w: %s exceeds %d bytes", ErrLimitExceeded, cleanID, MaxBrowseFileBytes)
	}

	nlink := statNlink(info)
	gitTop, gitTracked, gitIgnored, gitErr := probeGitRepoState(filepath.Dir(absTarget))
	own := classifyRegularFile(cfgRoot, cleanID, absTarget, fileFSType, nlink, true, gitTop, gitTracked, gitIgnored, gitErr != nil)
	own = applyRegularRootLogicalPolicy(cfgRoot, isRegularRoot, own)

	res := FileDiff{
		RootID:    cfgRoot.ID,
		FileID:    cleanID,
		FSType:    fileFSType,
		Ownership: own,
	}
	if gitErr != nil {
		res.Note = fmt.Sprintf("git provenance unavailable: %v", gitErr)
		return res, nil
	}
	if own.GitProvenance != GitTracked || gitTop == "" {
		res.Note = "file is not tracked by Git (" + own.GitProvenance + ")"
		return res, nil
	}

	relGit, err := filepath.Rel(gitTop, absTarget)
	if err != nil || strings.HasPrefix(relGit, "..") {
		res.Note = "file is outside resolved Git repository root"
		return res, nil
	}

	leafDev, leafIno, leafOK := statDevIno(info)
	repo, bindErr := openDiffRepository(gitTop)
	if bindErr != nil {
		return FileDiff{}, fmt.Errorf("%w: %v", ErrRootDrift, bindErr)
	}

	defer repo.close()

	indexBytes, err := repo.readGitIndexBlob(filepath.ToSlash(relGit))
	if err != nil {
		return FileDiff{}, err
	}

	if err := repo.verify(); err != nil {
		return FileDiff{}, fmt.Errorf("%w: %v", ErrRootDrift, err)
	}
	afterF, _, afterInfo, afterAbs, err := s.openTargetFileNoFollow(cfgRoot, cleanID, isRegularRoot)
	if err != nil {
		return FileDiff{}, fmt.Errorf("%w: reopen diff target: %v", ErrRootDrift, err)
	}
	_ = afterF.Close()
	afterDev, afterIno, afterOK := statDevIno(afterInfo)
	if afterAbs != absTarget || !leafOK || !afterOK || afterDev != leafDev || afterIno != leafIno {
		return FileDiff{}, fmt.Errorf("%w: target file changed during git diff", ErrRootDrift)
	}
	if bytes.Equal(indexBytes, currentBytes) {
		return res, nil
	}
	diffText, err := buildUnifiedDiffBounded(filepath.ToSlash(relGit), indexBytes, currentBytes, MaxBrowseFileBytes)
	if err != nil {
		return FileDiff{}, fmt.Errorf("%w: diff for %s exceeds %d bytes", ErrLimitExceeded, cleanID, MaxBrowseFileBytes)
	}
	res.HasDiff = true
	res.Diff = diffText
	return res, nil
}

// CollectSnapshotBuffers walks a registered ConfigRoot using descriptor-confined no-follow opens,
// enforces mandatory exclusions, snapshot exclusions, and ext4 checks per leaf FD, and returns
// bounded file buffers ready for secret scanning before Git object creation.
func (s *Service) CollectSnapshotBuffers(rootID string, maxFileBytes, maxTotalBytes int, allowedScopes ...project.Scope) (SnapshotCollection, error) {
	if maxFileBytes <= 0 {
		maxFileBytes = MaxSnapshotFileBytes
	}
	if maxTotalBytes <= 0 {
		maxTotalBytes = MaxSnapshotTotalBytes
	}
	cfgRoot, err := s.lookupConfigRoot(rootID, allowedScopes...)
	if err != nil {
		return SnapshotCollection{}, err
	}
	_, _, missingOptional, isRegularRoot, driftErr := s.inspectRootTopology(cfgRoot)
	if missingOptional {
		return SnapshotCollection{}, fmt.Errorf("%w: optional config root is not present on disk", ErrNotFound)
	}
	if driftErr != nil {
		return SnapshotCollection{}, fmt.Errorf("%w: %v", ErrRootDrift, driftErr)
	}

	out := SnapshotCollection{
		Root:             cfgRoot,
		FSType:           "unknown",
		ManifestComplete: true,
		Warnings:         []string{},
		Candidates:       []SnapshotCandidate{},
	}

	var totalBytes int64
	readCandidate := func(relPath string, f *os.File, info os.FileInfo) {
		if !utf8.ValidString(relPath) {
			out.ManifestComplete = false
			out.Warnings = append(out.Warnings, "skipped a filename that cannot be represented in JSON")
			return
		}
		if info.Size() > int64(maxFileBytes) {
			out.ManifestComplete = false
			out.Warnings = append(out.Warnings, fmt.Sprintf("skipped file exceeding %d bytes", maxFileBytes))
			return
		}
		buf, readErr := io.ReadAll(io.LimitReader(f, int64(maxFileBytes)+1))
		if readErr != nil {
			out.ManifestComplete = false
			out.Warnings = append(out.Warnings, "skipped unreadable file")
			return
		}
		if len(buf) > maxFileBytes {
			out.ManifestComplete = false
			out.Warnings = append(out.Warnings, fmt.Sprintf("skipped file exceeding %d bytes", maxFileBytes))
			return
		}
		if totalBytes+int64(len(buf)) > int64(maxTotalBytes) {
			out.ManifestComplete = false
			out.Warnings = append(out.Warnings, fmt.Sprintf("skipped file exceeding snapshot total of %d bytes", maxTotalBytes))
			return
		}
		totalBytes += int64(len(buf))
		sum := sha256.Sum256(buf)
		out.Candidates = append(out.Candidates, SnapshotCandidate{
			RelativePath: relPath,
			Mode:         info.Mode().Perm(),
			SizeBytes:    int64(len(buf)),
			SHA256:       "sha256:" + hex.EncodeToString(sum[:]),
			Bytes:        buf,
		})
	}

	if isRegularRoot {
		f, fileFSType, info, err := s.openRegularRootFile(cfgRoot)
		if err != nil {
			return SnapshotCollection{}, err
		}
		defer f.Close()
		out.FSType = fileFSType
		if IsWindowsMountFS(fileFSType) || !IsLocalExt4FS(fileFSType) {
			return SnapshotCollection{}, fmt.Errorf("%w: snapshots unsupported on %s", ErrUnsupportedFS, fileFSType)
		}
		fileID := filepath.Base(cfgRoot.ExpectedResolvedPath)
		if !utf8.ValidString(fileID) {
			out.ManifestComplete = false
			out.Warnings = append(out.Warnings, "skipped non-UTF-8 path: manifest requires valid UTF-8")
			return out, nil
		}
		browseAllowed, snapshotAllowed, reason := evaluateRegularRootEligibility(cfgRoot)
		snapshotAllowed, reason = applyFSSnapshotEligibility(browseAllowed, snapshotAllowed, reason, fileFSType)
		if !snapshotAllowed {
			if reason != "" {
				out.Warnings = append(out.Warnings, "file excluded by snapshot policy")
			}
			return out, nil
		}
		readCandidate(fileID, f, info)
		return out, nil
	}

	rootDir, fsType, err := s.openApprovedDirRoot(cfgRoot)
	if err != nil {
		return SnapshotCollection{}, err
	}
	defer rootDir.Close()
	out.FSType = fsType
	if IsWindowsMountFS(fsType) || !IsLocalExt4FS(fsType) {
		return SnapshotCollection{}, fmt.Errorf("%w: snapshots unsupported on %s", ErrUnsupportedFS, fsType)
	}

	entriesSeen := 0
	walkTruncated := false
	var walk func(dirFile *os.File, relDir string) error
	walk = func(dirFile *os.File, relDir string) error {
		if walkTruncated {
			return nil
		}
		entries, readErr := dirFile.ReadDir(-1)
		if readErr != nil {
			out.ManifestComplete = false
			out.Warnings = append(out.Warnings, "unable to read directory")
			return nil
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, ent := range entries {
			if walkTruncated {
				return nil
			}
			name := ent.Name()
			if name == ".git" {
				continue
			}
			rel := name
			if relDir != "." {
				rel = path.Join(relDir, name)
			}
			mode, _, _, lerr := lstatAt(int(dirFile.Fd()), name)
			if lerr != nil {
				out.ManifestComplete = false
				out.Warnings = append(out.Warnings, "inaccessible entry")
				continue
			}
			if mode&os.ModeSymlink != 0 {
				out.Warnings = append(out.Warnings, "skipped symlink")
				continue
			}
			if mode.IsDir() {
				if !utf8.ValidString(rel) {
					out.ManifestComplete = false
					out.Warnings = append(out.Warnings, "skipped non-UTF-8 directory: manifest requires valid UTF-8")
					continue
				}
				if isMandatoryExcluded(rel) || isMandatoryExcluded(path.Join(rel, "_")) {
					continue
				}
				subDir, subErr := openSubdirNoFollow(int(dirFile.Fd()), name)
				if subErr != nil {
					out.ManifestComplete = false
					out.Warnings = append(out.Warnings, "inaccessible directory")
					continue
				}
				walkErr := walk(subDir, rel)
				_ = subDir.Close()
				if walkErr != nil {
					return walkErr
				}
				continue
			}
			if !mode.IsRegular() {
				out.Warnings = append(out.Warnings, "skipped special file")
				continue
			}
			if !utf8.ValidString(rel) {
				out.ManifestComplete = false
				out.Warnings = append(out.Warnings, "skipped non-UTF-8 path: manifest requires valid UTF-8")
				continue
			}
			browseAllowed, snapshotAllowed, reason := EvaluateEligibility(cfgRoot, rel)
			if !browseAllowed {
				continue
			}
			entriesSeen++
			if entriesSeen > MaxWalkEntries {
				walkTruncated = true
				out.ManifestComplete = false
				out.Warnings = append(out.Warnings, fmt.Sprintf("snapshot walk truncated at %d entries", MaxWalkEntries))
				return nil
			}
			if !snapshotAllowed {
				if reason != "" {
					out.Warnings = append(out.Warnings, "file excluded by snapshot policy")
				}
				continue
			}
			leafF, leafInfo, leafErr := openLeafRegularNoFollow(int(dirFile.Fd()), name)
			if leafErr != nil {
				out.ManifestComplete = false
				out.Warnings = append(out.Warnings, "inaccessible file")
				continue
			}
			leafFSType := s.statFSFn(int(leafF.Fd()))
			snapshotAllowed, reason = applyFSSnapshotEligibility(browseAllowed, snapshotAllowed, reason, leafFSType)
			if !snapshotAllowed {
				_ = leafF.Close()
				if reason != "" {
					out.Warnings = append(out.Warnings, "file excluded by snapshot policy")
				}
				continue
			}
			readCandidate(rel, leafF, leafInfo)
			_ = leafF.Close()
		}
		return nil
	}

	if err := walk(rootDir, "."); err != nil {
		return SnapshotCollection{}, err
	}
	sort.Slice(out.Candidates, func(i, j int) bool {
		return out.Candidates[i].RelativePath < out.Candidates[j].RelativePath
	})
	return out, nil
}

func (s *Service) topologyReadyForFile(root project.ConfigRoot) (Ownership, bool, bool, error) {
	own, _, missingOptional, isRegularRoot, driftErr := s.inspectRootTopology(root)
	return own, missingOptional, isRegularRoot, driftErr
}

func checkTargetEligibility(cfgRoot project.ConfigRoot, cleanID string, isRegularRoot bool) error {
	if isRegularRoot {
		expectedBase := filepath.Base(cfgRoot.ExpectedResolvedPath)
		if cleanID != expectedBase {
			return fmt.Errorf("%w: %s", ErrNotFound, cleanID)
		}
		browseAllowed, _, reason := evaluateRegularRootEligibility(cfgRoot)
		if !browseAllowed {
			return fmt.Errorf("%w: %s (%s)", ErrExcluded, cleanID, reason)
		}
		return nil
	}
	browseAllowed, _, reason := EvaluateEligibility(cfgRoot, cleanID)
	if !browseAllowed {
		return fmt.Errorf("%w: %s (%s)", ErrExcluded, cleanID, reason)
	}
	return nil
}

func evaluateRegularRootEligibility(cfgRoot project.ConfigRoot) (browseAllowed bool, snapshotAllowed bool, reason string) {
	expectedBase := filepath.Base(cfgRoot.ExpectedResolvedPath)
	logicalBase := filepath.Base(cfgRoot.LogicalPath)
	b1, s1, r1 := EvaluateEligibility(cfgRoot, expectedBase)
	if logicalBase == expectedBase {
		return b1, s1, r1
	}
	b2, s2, r2 := EvaluateEligibility(cfgRoot, logicalBase)
	if !b1 {
		return false, false, r1
	}
	if !b2 {
		return false, false, r2
	}
	if !s1 {
		return true, false, r1
	}
	if !s2 {
		return true, false, r2
	}
	return true, true, ""
}

func applyFSSnapshotEligibility(browseAllowed, snapshotAllowed bool, reason, fsType string) (bool, string) {
	if !browseAllowed {
		return false, reason
	}
	if IsWindowsMountFS(fsType) || !IsLocalExt4FS(fsType) {
		if reason == "" {
			reason = "snapshots unsupported on " + fsType
		}
		return false, reason
	}
	return snapshotAllowed, reason
}

func (s *Service) lookupConfigRoot(rootID string, allowedScopes ...project.Scope) (project.ConfigRoot, error) {
	if !project.IsValidConfigRootID(rootID) {
		return project.ConfigRoot{}, fmt.Errorf("%w: invalid config_root_id %q", ErrInvalidInput, rootID)
	}
	roots, err := s.store.ListConfigRoots(allowedScopes...)
	if err != nil {
		return project.ConfigRoot{}, mapProjectErr(err)
	}
	for _, r := range roots {
		if r.ID == rootID {
			return r, nil
		}
	}
	return project.ConfigRoot{}, fmt.Errorf("%w: config root %s", ErrNotFound, rootID)
}

func (s *Service) inspectRootTopology(root project.ConfigRoot) (own Ownership, observedResolved *string, missingOptional bool, isRegularTarget bool, driftErr error) {
	own = Ownership{
		FSKind:           FSKindMissing,
		ResolutionStatus: ResolutionInaccessible,
		GitProvenance:    GitUnknown,
		ConfigProvenance: ConfigUnknown,
		DriftStatus:      DriftUnknown,
		WritePolicy:      PolicyBlocked,
		UIBadge:          BadgeBlocked,
	}

	linfo, err := os.Lstat(root.LogicalPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && root.Optional {
			own.DriftStatus = DriftExpected
			own.UIBadge = BadgeMissingOptional
			return own, nil, true, false, nil
		}
		if errors.Is(err, os.ErrNotExist) {
			own.DriftStatus = DriftDetached
			own.UIBadge = BadgeDrifted
			return own, nil, false, false, fmt.Errorf("%w: %s does not exist", ErrRootDrift, root.LogicalPath)
		}
		return own, nil, false, false, fmt.Errorf("%w: lstat %s: %v", ErrRootDrift, root.LogicalPath, err)
	}

	observedKind := FSKindUnsupported
	switch {
	case linfo.Mode()&os.ModeSymlink != 0:
		observedKind = FSKindSymlink
	case linfo.IsDir():
		observedKind = FSKindDirectory
	case linfo.Mode().IsRegular():
		observedKind = FSKindRegular
	}
	own.FSKind = observedKind

	resolved, rerr := filepath.EvalSymlinks(root.LogicalPath)
	if rerr != nil {
		if errors.Is(rerr, os.ErrNotExist) {
			own.ResolutionStatus = ResolutionDangling
		} else if errors.Is(rerr, syscall.ELOOP) {
			own.ResolutionStatus = ResolutionCycle
		}
		own.DriftStatus = DriftDetached
		own.UIBadge = BadgeDrifted
		return own, nil, false, false, fmt.Errorf("%w: resolve %s: %v", ErrRootDrift, root.LogicalPath, rerr)
	}
	observedResolved = &resolved

	if observedKind != root.ExpectedKind {
		own.DriftStatus = DriftDetached
		own.UIBadge = BadgeDrifted
		return own, observedResolved, false, false, fmt.Errorf("%w: %s kind drifted (expected %s, got %s)", ErrRootDrift, root.LogicalPath, root.ExpectedKind, observedKind)
	}

	if resolved != root.ExpectedResolvedPath {
		own.ResolutionStatus = ResolutionOutsideRoot
		own.DriftStatus = DriftRetargeted
		own.UIBadge = BadgeDrifted
		return own, observedResolved, false, false, fmt.Errorf("%w: %s retargeted (expected %s, got %s)", ErrRootDrift, root.LogicalPath, root.ExpectedResolvedPath, resolved)
	}

	sinfo, err := os.Stat(resolved)
	if err != nil {
		own.DriftStatus = DriftDetached
		own.UIBadge = BadgeDrifted
		return own, nil, false, false, fmt.Errorf("%w: stat resolved target %s: %v", ErrRootDrift, resolved, err)
	}
	if sinfo.Mode().IsRegular() {
		own.ResolutionStatus = ResolutionValid
		own.DriftStatus = DriftExpected
		own.ConfigProvenance = ConfigNative
		own.WritePolicy = PolicyReadOnly
		own.UIBadge = BadgeNativeStandalone
		return own, observedResolved, false, true, nil
	}
	if !sinfo.IsDir() {
		own.DriftStatus = DriftDetached
		own.UIBadge = BadgeDrifted
		return own, observedResolved, false, false, fmt.Errorf("%w: resolved target %s is neither directory nor regular file", ErrRootDrift, resolved)
	}

	own.ResolutionStatus = ResolutionValid
	own.DriftStatus = DriftExpected
	own.ConfigProvenance = ConfigNative
	own.WritePolicy = PolicyReadOnly
	own.UIBadge = BadgeNativeStandalone
	return own, observedResolved, false, false, nil
}

func (s *Service) openApprovedDirRoot(root project.ConfigRoot) (*os.File, string, error) {
	dirFile, err := openDirNoFollowAbs(root.ExpectedResolvedPath)
	if err != nil {
		return nil, "unknown", fmt.Errorf("%w: open root %s: %v", ErrRootDrift, root.ExpectedResolvedPath, err)
	}
	return dirFile, s.statFSFn(int(dirFile.Fd())), nil
}

func (s *Service) openRegularRootFile(root project.ConfigRoot) (*os.File, string, os.FileInfo, error) {
	parentDir, err := openDirNoFollowAbs(filepath.Dir(root.ExpectedResolvedPath))
	if err != nil {
		return nil, "unknown", nil, fmt.Errorf("%w: open parent dir: %v", ErrRootDrift, err)
	}
	defer parentDir.Close()

	f, info, err := openLeafRegularNoFollow(int(parentDir.Fd()), filepath.Base(root.ExpectedResolvedPath))
	if err != nil {
		return nil, "unknown", nil, err
	}
	return f, s.statFSFn(int(f.Fd())), info, nil
}

// openTargetFileNoFollow traverses every segment with openat(..., O_NOFOLLOW|O_CLOEXEC) so
// in-root symlink swaps between Lstat and Open can never bypass mandatory exclusions.
func (s *Service) openTargetFileNoFollow(cfgRoot project.ConfigRoot, cleanID string, isRegularRoot bool) (*os.File, string, os.FileInfo, string, error) {
	if isRegularRoot {
		expectedBase := filepath.Base(cfgRoot.ExpectedResolvedPath)
		if cleanID != expectedBase {
			return nil, "unknown", nil, "", fmt.Errorf("%w: %s", ErrNotFound, cleanID)
		}
		f, fsType, info, err := s.openRegularRootFile(cfgRoot)
		return f, fsType, info, cfgRoot.ExpectedResolvedPath, err
	}

	curDir, _, err := s.openApprovedDirRoot(cfgRoot)
	if err != nil {
		return nil, "unknown", nil, "", err
	}

	segs := strings.Split(cleanID, "/")
	for i := 0; i < len(segs)-1; i++ {
		nextDir, err := openSubdirNoFollow(int(curDir.Fd()), segs[i])
		_ = curDir.Close()
		if err != nil {
			return nil, "unknown", nil, "", err
		}
		curDir = nextDir
	}
	defer curDir.Close()

	f, info, err := openLeafRegularNoFollow(int(curDir.Fd()), segs[len(segs)-1])
	if err != nil {
		return nil, "unknown", nil, "", err
	}
	absTarget := filepath.Join(cfgRoot.ExpectedResolvedPath, filepath.FromSlash(cleanID))
	return f, s.statFSFn(int(f.Fd())), info, absTarget, nil
}

// openDirNoFollowAbs opens every path segment from "/" using O_NOFOLLOW|O_DIRECTORY
// so a replaced intermediate ancestor directory cannot redirect the starting descriptor.
func openDirNoFollowAbs(absPath string) (*os.File, error) {
	clean := filepath.Clean(absPath)
	if !filepath.IsAbs(clean) {
		return nil, fmt.Errorf("%w: expected absolute path, got %q", ErrInvalidInput, absPath)
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /: %w", err)
	}
	cur := os.NewFile(uintptr(fd), "/")
	if clean == "/" {
		return cur, nil
	}
	for _, seg := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
		if seg == "" || seg == "." {
			continue
		}
		next, err := openSubdirNoFollow(int(cur.Fd()), seg)
		_ = cur.Close()
		if err != nil {
			return nil, err
		}
		cur = next
	}
	return cur, nil
}

func openSubdirNoFollow(parentFD int, name string) (*os.File, error) {
	fd, err := syscall.Openat(parentFD, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, name)
		}
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return nil, fmt.Errorf("%w: symlink or non-directory at %s", ErrPathEscape, name)
		}
		return nil, fmt.Errorf("open dir %s: %w", name, err)
	}
	return os.NewFile(uintptr(fd), name), nil
}

func openLeafRegularNoFollow(parentFD int, name string) (*os.File, os.FileInfo, error) {
	fd, err := syscall.Openat(parentFD, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("%w: %s", ErrNotFound, name)
		}
		if errors.Is(err, syscall.ELOOP) {
			return nil, nil, fmt.Errorf("%w: symlink at %s is disallowed", ErrPathEscape, name)
		}
		return nil, nil, fmt.Errorf("open %s: %w", name, err)
	}
	f := os.NewFile(uintptr(fd), name)
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("stat %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: %s is not a regular file", ErrUnsupportedFile, name)
	}
	return f, info, nil
}

func lstatAt(dirFD int, name string) (os.FileMode, int64, uint64, error) {
	var st syscall.Stat_t
	if err := fstatatNoFollow(dirFD, name, &st); err != nil {
		return 0, 0, 0, err
	}
	var mode os.FileMode
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFREG:
		// regular
	case syscall.S_IFDIR:
		mode |= os.ModeDir
	case syscall.S_IFLNK:
		mode |= os.ModeSymlink
	case syscall.S_IFIFO:
		mode |= os.ModeNamedPipe
	case syscall.S_IFSOCK:
		mode |= os.ModeSocket
	case syscall.S_IFCHR:
		mode |= os.ModeDevice | os.ModeCharDevice
	case syscall.S_IFBLK:
		mode |= os.ModeDevice
	}
	mode |= os.FileMode(st.Mode & 0o777)
	return mode, st.Size, uint64(st.Nlink), nil
}

func (s *Service) walkDirNoFollow(
	rootDir *os.File,
	cfgRoot project.ConfigRoot,
	rootFSType string,
	gitTop string,
	gitTracked map[string]bool,
	gitIgnored map[string]bool,
	gitFailed bool,
	out *RootInspection,
) error {
	var walk func(dirFile *os.File, relDir string, dirFSType string) error
	walk = func(dirFile *os.File, relDir string, dirFSType string) error {
		entries, readErr := dirFile.ReadDir(-1)
		if readErr != nil {
			out.Warnings = append(out.Warnings, fmt.Sprintf("unable to read %s: %v", relDir, readErr))
			return nil
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

		for _, ent := range entries {
			name := ent.Name()
			if name == ".git" {
				continue
			}
			rel := name
			if relDir != "." {
				rel = path.Join(relDir, name)
			}
			mode, _, _, lerr := lstatAt(int(dirFile.Fd()), name)
			if lerr != nil {
				out.FilesTotal++
				if len(out.Files) < MaxWalkEntries {
					out.Files = append(out.Files, FileEntry{
						FileID:        rel,
						FSType:        dirFSType,
						ExcludeReason: lerr.Error(),
						Ownership: Ownership{
							FSKind:           FSKindUnsupported,
							ResolutionStatus: ResolutionInaccessible,
							GitProvenance:    GitUnknown,
							ConfigProvenance: ConfigUnknown,
							DriftStatus:      DriftUnexpected,
							WritePolicy:      PolicyBlocked,
							UIBadge:          BadgeBlocked,
						},
					})
				} else {
					out.FilesTruncated = true
				}
				continue
			}

			if mode&os.ModeSymlink != 0 {
				out.FilesTotal++
				if len(out.Files) < MaxWalkEntries {
					absLink := filepath.Join(cfgRoot.ExpectedResolvedPath, filepath.FromSlash(rel))
					resStatus := classifySymlinkResolution(cfgRoot.ExpectedResolvedPath, absLink)
					out.Files = append(out.Files, FileEntry{
						FileID:        rel,
						Mode:          fmt.Sprintf("%04o", mode.Perm()),
						FSType:        dirFSType,
						BrowseAllowed: false,
						ExcludeReason: "unregistered nested symlink",
						Ownership: Ownership{
							FSKind:           FSKindSymlink,
							ResolutionStatus: resStatus,
							GitProvenance:    GitUnknown,
							ConfigProvenance: ConfigUnknown,
							DriftStatus:      DriftUnexpected,
							WritePolicy:      PolicyBlocked,
							UIBadge:          BadgeBlocked,
						},
					})
				} else {
					out.FilesTruncated = true
				}
				continue
			}

			if mode.IsDir() {
				subDir, subErr := openSubdirNoFollow(int(dirFile.Fd()), name)
				if subErr != nil {
					out.FilesTotal++
					out.Warnings = append(out.Warnings, fmt.Sprintf("inaccessible subdirectory %s: %v", rel, subErr))
					if len(out.Files) < MaxWalkEntries {
						out.Files = append(out.Files, FileEntry{
							FileID:        rel,
							FSType:        dirFSType,
							ExcludeReason: subErr.Error(),
							Ownership: Ownership{
								FSKind:           FSKindDirectory,
								ResolutionStatus: ResolutionInaccessible,
								GitProvenance:    GitUnknown,
								ConfigProvenance: ConfigUnknown,
								DriftStatus:      DriftUnexpected,
								WritePolicy:      PolicyBlocked,
								UIBadge:          BadgeBlocked,
							},
						})
					} else {
						out.FilesTruncated = true
					}
					continue
				}
				subFSType := s.statFSFn(int(subDir.Fd()))
				walkErr := walk(subDir, rel, subFSType)
				_ = subDir.Close()
				if walkErr != nil {
					return walkErr
				}
				continue
			}

			out.FilesTotal++
			if len(out.Files) >= MaxWalkEntries {
				out.FilesTruncated = true
				continue
			}

			if !mode.IsRegular() {
				out.Files = append(out.Files, FileEntry{
					FileID:        rel,
					Mode:          fmt.Sprintf("%04o", mode.Perm()),
					FSType:        dirFSType,
					BrowseAllowed: false,
					ExcludeReason: "unsupported special file",
					Ownership: Ownership{
						FSKind:           FSKindUnsupported,
						ResolutionStatus: ResolutionInaccessible,
						GitProvenance:    GitUnknown,
						ConfigProvenance: ConfigUnknown,
						DriftStatus:      DriftUnexpected,
						WritePolicy:      PolicyBlocked,
						UIBadge:          BadgeBlocked,
					},
				})
				continue
			}

			leafF, leafInfo, leafErr := openLeafRegularNoFollow(int(dirFile.Fd()), name)
			if leafErr != nil {
				out.Warnings = append(out.Warnings, fmt.Sprintf("inaccessible file %s: %v", rel, leafErr))
				out.Files = append(out.Files, FileEntry{
					FileID:        rel,
					Mode:          fmt.Sprintf("%04o", mode.Perm()),
					FSType:        dirFSType,
					BrowseAllowed: false,
					ExcludeReason: leafErr.Error(),
					Ownership: Ownership{
						FSKind:           FSKindRegular,
						ResolutionStatus: ResolutionInaccessible,
						GitProvenance:    GitUnknown,
						ConfigProvenance: ConfigUnknown,
						DriftStatus:      DriftUnexpected,
						WritePolicy:      PolicyBlocked,
						UIBadge:          BadgeBlocked,
					},
				})
				continue
			}
			fileFSType := s.statFSFn(int(leafF.Fd()))
			_ = leafF.Close()
			size := leafInfo.Size()
			mode = leafInfo.Mode()
			nlink := statNlink(leafInfo)

			browseAllowed, snapshotAllowed, reason := EvaluateEligibility(cfgRoot, rel)
			snapshotAllowed, reason = applyFSSnapshotEligibility(browseAllowed, snapshotAllowed, reason, fileFSType)
			absTarget := filepath.Join(cfgRoot.ExpectedResolvedPath, filepath.FromSlash(rel))
			own := classifyRegularFile(cfgRoot, rel, absTarget, fileFSType, nlink, browseAllowed, gitTop, gitTracked, gitIgnored, gitFailed)
			out.Files = append(out.Files, FileEntry{
				FileID:          rel,
				SizeBytes:       size,
				Mode:            fmt.Sprintf("%04o", mode.Perm()),
				Nlink:           nlink,
				FSType:          fileFSType,
				BrowseAllowed:   browseAllowed,
				SnapshotAllowed: snapshotAllowed,
				ExcludeReason:   reason,
				Ownership:       own,
			})
		}
		return nil
	}
	return walk(rootDir, ".", rootFSType)
}

func classifySymlinkResolution(expectedRoot, absLink string) string {
	target, err := filepath.EvalSymlinks(absLink)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ResolutionDangling
		}
		if errors.Is(err, syscall.ELOOP) {
			return ResolutionCycle
		}
		return ResolutionOutsideRoot
	}
	rel, relErr := filepath.Rel(expectedRoot, target)
	if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return ResolutionOutsideRoot
	}
	return ResolutionValid
}

func classifyRegularFile(
	root project.ConfigRoot,
	relPath string,
	absPath string,
	fsType string,
	nlink uint64,
	browseAllowed bool,
	gitTop string,
	gitTracked map[string]bool,
	gitIgnored map[string]bool,
	gitFailed bool,
) Ownership {
	gitProv := GitOutsideGit
	if gitFailed {
		gitProv = GitUnknown
	} else if gitTop != "" {
		if relGit, err := filepath.Rel(gitTop, absPath); err == nil && !strings.HasPrefix(relGit, "..") {
			slashRel := filepath.ToSlash(relGit)
			if gitTracked[slashRel] {
				gitProv = GitTracked
			} else if isPathOrAncestorIgnored(slashRel, gitIgnored) {
				gitProv = GitIgnored
			} else {
				gitProv = GitUntracked
			}
		}
	}

	cfgProv := ConfigNative
	badge := BadgeNativeStandalone
	if isGeneratedOrMutableFile(relPath) || gitProv == GitIgnored {
		cfgProv = ConfigGenerated
		if root.ExpectedKind == "symlink" {
			badge = BadgeSymlinkToMaterialized
		}
	} else if root.ExpectedKind == "symlink" && gitProv == GitTracked {
		cfgProv = ConfigManagedSource
		badge = BadgeSymlinkToTracked
	}

	policy := PolicyEligibleForRestore
	if !browseAllowed || nlink > 1 || gitFailed {
		policy = PolicyBlocked
		badge = BadgeBlocked
	} else if IsWindowsMountFS(fsType) || !IsLocalExt4FS(fsType) || cfgProv == ConfigGenerated || isMutableSettingsFile(relPath) {
		policy = PolicyReadOnly
	}

	return Ownership{
		FSKind:           FSKindRegular,
		ResolutionStatus: ResolutionValid,
		GitProvenance:    gitProv,
		ConfigProvenance: cfgProv,
		DriftStatus:      DriftExpected,
		WritePolicy:      policy,
		UIBadge:          badge,
	}
}

func isPathOrAncestorIgnored(slashRel string, ignored map[string]bool) bool {
	if ignored[slashRel] || ignored[slashRel+"/"] {
		return true
	}
	cur := slashRel
	for {
		idx := strings.LastIndex(cur, "/")
		if idx <= 0 {
			break
		}
		cur = cur[:idx]
		if ignored[cur] || ignored[cur+"/"] {
			return true
		}
	}
	return false
}

func isGeneratedOrMutableFile(relPath string) bool {
	low := strings.ToLower(path.Base(relPath))
	return strings.Contains(low, ".generated.") || strings.Contains(low, ".materialized.")
}

func isMutableSettingsFile(relPath string) bool {
	low := strings.ToLower(path.Base(relPath))
	return low == "settings.json" || low == "settings.local.json" || low == "state.json" || low == "cli.json"
}

func applyRegularRootLogicalPolicy(cfgRoot project.ConfigRoot, isRegularRoot bool, own Ownership) Ownership {
	if !isRegularRoot || cfgRoot.ExpectedKind != "symlink" || own.WritePolicy == PolicyBlocked {
		return own
	}
	logicalBase := filepath.Base(cfgRoot.LogicalPath)
	if isGeneratedOrMutableFile(logicalBase) || isMutableSettingsFile(logicalBase) {
		own.ConfigProvenance = ConfigGenerated
		own.WritePolicy = PolicyReadOnly
		own.UIBadge = BadgeSymlinkToMaterialized
	}
	return own
}

// ValidateRelativeFileID validates a relative slash-separated file_id without normalizing traversal segments.
func ValidateRelativeFileID(fileID string) (string, error) {
	clean, err := validateRelFileID(fileID)
	if err != nil {
		return "", err
	}
	if !utf8.ValidString(clean) {
		return "", fmt.Errorf("%w: file_id must be valid UTF-8", ErrInvalidInput)
	}
	return clean, nil
}

func validateRelFileID(fileID string) (string, error) {
	if fileID == "" || strings.ContainsAny(fileID, "\\\x00\r\n") || strings.HasPrefix(fileID, "/") {
		return "", fmt.Errorf("%w: invalid file_id %q", ErrInvalidInput, fileID)
	}
	for _, seg := range strings.Split(fileID, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: unsafe file_id segment in %q", ErrPathEscape, fileID)
		}
	}
	return path.Clean(fileID), nil
}

func statNlink(info os.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		return uint64(st.Nlink)
	}
	return 1
}

func classifyDirGitProvenance(dirPath, gitTop string) string {
	if gitTop == "" {
		return GitOutsideGit
	}
	if rel, err := filepath.Rel(gitTop, dirPath); err == nil && !strings.HasPrefix(rel, "..") {
		return GitTracked
	}
	return GitOutsideGit
}

func probeGitRepoState(dir string) (gitTop string, tracked map[string]bool, ignored map[string]bool, err error) {
	tracked = make(map[string]bool)
	ignored = make(map[string]bool)

	topOut, topErr := runGitReadOnly(dir, nil, nil, "rev-parse", "--show-toplevel")
	if topErr != nil {
		var exitErr *exec.ExitError
		if errors.As(topErr, &exitErr) && exitErr.ExitCode() == 128 &&
			strings.Contains(strings.ToLower(topErr.Error()), "not a git repository") &&
			!hasGitMarkerInAncestors(dir) {
			return "", tracked, ignored, nil
		}
		return "", tracked, ignored, fmt.Errorf("git rev-parse: %w", topErr)
	}
	resolvedTop, rerr := filepath.EvalSymlinks(strings.TrimSpace(string(topOut)))
	if rerr != nil {
		return "", tracked, ignored, fmt.Errorf("resolve git toplevel: %w", rerr)
	}
	gitTop = resolvedTop

	pathScope := "."
	if rel, rerr := filepath.Rel(gitTop, dir); rerr == nil && rel != "." && !strings.HasPrefix(rel, "..") {
		pathScope = filepath.ToSlash(rel)
	}

	trOut, trErr := runGitReadOnly(gitTop, nil, nil, "ls-files", "-z", "--", pathScope)
	if trErr != nil {
		return gitTop, tracked, ignored, trErr
	}
	for _, tok := range bytes.Split(trOut, []byte{0}) {
		if len(tok) > 0 {
			tracked[string(tok)] = true
		}
	}

	igOut, igErr := runGitReadOnly(gitTop, nil, nil, "ls-files", "--others", "--ignored", "--exclude-standard", "--directory", "-z", "--", pathScope)
	if igErr != nil {
		return gitTop, tracked, ignored, igErr
	}
	for _, tok := range bytes.Split(igOut, []byte{0}) {
		if len(tok) > 0 {
			ignored[string(tok)] = true
		}
	}
	return gitTop, tracked, ignored, nil
}

func statDevIno(info os.FileInfo) (uint64, uint64, bool) {
	if info == nil {
		return 0, 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, 0, false
	}
	return uint64(st.Dev), uint64(st.Ino), true
}

func hasGitMarkerInAncestors(dir string) bool {
	cur := filepath.Clean(dir)
	for {
		if _, err := os.Lstat(filepath.Join(cur, ".git")); err == nil || !errors.Is(err, os.ErrNotExist) {
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
}

// diffRepository holds the descriptors inherited by each index-reading Git child.
type diffRepository struct {
	path                 string
	top, metadata, index *os.File
}

func openDiffRepository(path string) (*diffRepository, error) {
	top, err := openDirNoFollowAbs(path)
	if err != nil {
		return nil, err
	}
	repo := &diffRepository{path: path, top: top}
	// Resolve from the opened worktree, even if its original pathname changes.
	out, err := runGitReadOnly("/", []*os.File{top}, nil, "-C", "/proc/self/fd/3", "rev-parse", "--absolute-git-dir")
	if err == nil {
		repo.metadata, err = openDirNoFollowAbs(strings.TrimSuffix(string(out), "\n"))
	}
	if err == nil {
		repo.index, _, err = openLeafRegularNoFollow(int(repo.metadata.Fd()), "index")
	}
	if err != nil {
		repo.close()
		return nil, err
	}
	return repo, nil
}

func (repo *diffRepository) close() {
	for _, file := range []*os.File{repo.index, repo.metadata, repo.top} {
		if file != nil {
			_ = file.Close()
		}
	}
}

func (repo *diffRepository) verify() error {
	current, err := openDiffRepository(repo.path)
	if err != nil {
		return err
	}
	defer current.close()
	for _, pair := range [][2]*os.File{{repo.top, current.top}, {repo.metadata, current.metadata}, {repo.index, current.index}} {
		before, err := pair[0].Stat()
		if err != nil {
			return err
		}
		after, err := pair[1].Stat()
		if err != nil {
			return err
		}
		if !os.SameFile(before, after) {
			return errors.New("git worktree, metadata directory, or index changed during diff")
		}
	}
	return nil
}

func (repo *diffRepository) readGitIndexBlob(relPath string) ([]byte, error) {
	// cat-file blob reads raw indexed bytes; it does not invoke working-tree filters.
	return runGitReadOnly("/", []*os.File{repo.top, repo.metadata, repo.index}, []string{"GIT_INDEX_FILE=/proc/self/fd/5"},
		"--work-tree=/proc/self/fd/3", "--git-dir=/proc/self/fd/4", "cat-file", "blob", ":"+relPath)
}

type diffOpKind uint8

const (
	diffEqual diffOpKind = iota
	diffDel
	diffAdd
)

type diffOp struct {
	kind diffOpKind
	line string
}

func buildUnifiedDiff(relPath string, oldBytes, newBytes []byte) string {
	s, _ := buildUnifiedDiffBounded(relPath, oldBytes, newBytes, 0)
	return s
}

func buildUnifiedDiffBounded(relPath string, oldBytes, newBytes []byte, maxBytes int) (string, error) {
	if bytes.IndexByte(oldBytes, 0) >= 0 || bytes.IndexByte(newBytes, 0) >= 0 || !utf8.Valid(oldBytes) || !utf8.Valid(newBytes) {
		out := fmt.Sprintf("--- a/%s\n+++ b/%s\nBinary or non-UTF-8 files differ (old=%d bytes, new=%d bytes)\n", relPath, relPath, len(oldBytes), len(newBytes))
		if maxBytes > 0 && len(out) > maxBytes {
			return "", fmt.Errorf("%w: diff exceeds %d bytes", ErrLimitExceeded, maxBytes)
		}
		return out, nil
	}

	oldLines := splitLinesKeepNL(string(oldBytes))
	newLines := splitLinesKeepNL(string(newBytes))

	prefix := 0
	for prefix < len(oldLines) && prefix < len(newLines) && oldLines[prefix] == newLines[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(oldLines)-prefix && suffix < len(newLines)-prefix && oldLines[len(oldLines)-1-suffix] == newLines[len(newLines)-1-suffix] {
		suffix++
	}

	midOld := oldLines[prefix : len(oldLines)-suffix]
	midNew := newLines[prefix : len(newLines)-suffix]
	n, m := len(midOld), len(midNew)

	ops := make([]diffOp, 0, len(oldLines)+len(newLines))
	for i := 0; i < prefix; i++ {
		ops = append(ops, diffOp{kind: diffEqual, line: oldLines[i]})
	}

	const maxDPCells = 250_000
	if int64(n+1)*int64(m+1) <= maxDPCells && n > 0 && m > 0 {
		cols := m + 1
		dp := make([]int32, (n+1)*cols)
		for i := n - 1; i >= 0; i-- {
			row := i * cols
			nextRow := (i + 1) * cols
			for j := m - 1; j >= 0; j-- {
				if midOld[i] == midNew[j] {
					dp[row+j] = dp[nextRow+j+1] + 1
				} else if dp[nextRow+j] >= dp[row+j+1] {
					dp[row+j] = dp[nextRow+j]
				} else {
					dp[row+j] = dp[row+j+1]
				}
			}
		}
		i, j := 0, 0
		for i < n && j < m {
			if midOld[i] == midNew[j] {
				ops = append(ops, diffOp{kind: diffEqual, line: midOld[i]})
				i++
				j++
			} else if dp[(i+1)*cols+j] >= dp[i*cols+(j+1)] {
				ops = append(ops, diffOp{kind: diffDel, line: midOld[i]})
				i++
			} else {
				ops = append(ops, diffOp{kind: diffAdd, line: midNew[j]})
				j++
			}
		}
		for ; i < n; i++ {
			ops = append(ops, diffOp{kind: diffDel, line: midOld[i]})
		}
		for ; j < m; j++ {
			ops = append(ops, diffOp{kind: diffAdd, line: midNew[j]})
		}
	} else {
		for _, l := range midOld {
			ops = append(ops, diffOp{kind: diffDel, line: l})
		}
		for _, l := range midNew {
			ops = append(ops, diffOp{kind: diffAdd, line: l})
		}
	}

	for i := len(oldLines) - suffix; i < len(oldLines); i++ {
		ops = append(ops, diffOp{kind: diffEqual, line: oldLines[i]})
	}

	const contextLines = 3
	type hunkSpan struct{ start, end int }
	var hunks []hunkSpan
	for idx, op := range ops {
		if op.kind == diffEqual {
			continue
		}
		hStart := max(0, idx-contextLines)
		hEnd := min(len(ops), idx+1+contextLines)
		if len(hunks) > 0 && hStart <= hunks[len(hunks)-1].end {
			if hEnd > hunks[len(hunks)-1].end {
				hunks[len(hunks)-1].end = hEnd
			}
		} else {
			hunks = append(hunks, hunkSpan{start: hStart, end: hEnd})
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n", relPath, relPath)
	if maxBytes > 0 && b.Len() > maxBytes {
		return "", fmt.Errorf("%w: diff exceeds %d bytes", ErrLimitExceeded, maxBytes)
	}
	oldLineNo, newLineNo := 0, 0
	cursor := 0
	for _, h := range hunks {
		for ; cursor < h.start; cursor++ {
			switch ops[cursor].kind {
			case diffEqual:
				oldLineNo++
				newLineNo++
			case diffDel:
				oldLineNo++
			case diffAdd:
				newLineNo++
			}
		}
		oldStartBase, newStartBase := oldLineNo, newLineNo
		oldCount, newCount := 0, 0
		for k := h.start; k < h.end; k++ {
			switch ops[k].kind {
			case diffEqual:
				oldCount++
				newCount++
			case diffDel:
				oldCount++
			case diffAdd:
				newCount++
			}
		}
		oldHdrStart := oldStartBase
		if oldCount > 0 {
			oldHdrStart++
		}
		newHdrStart := newStartBase
		if newCount > 0 {
			newHdrStart++
		}
		fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", oldHdrStart, oldCount, newHdrStart, newCount)
		if maxBytes > 0 && b.Len() > maxBytes {
			return "", fmt.Errorf("%w: diff exceeds %d bytes", ErrLimitExceeded, maxBytes)
		}
		for k := h.start; k < h.end; k++ {
			switch ops[k].kind {
			case diffEqual:
				writeDiffLine(&b, " ", ops[k].line)
				oldLineNo++
				newLineNo++
			case diffDel:
				writeDiffLine(&b, "-", ops[k].line)
				oldLineNo++
			case diffAdd:
				writeDiffLine(&b, "+", ops[k].line)
				newLineNo++
			}
			if maxBytes > 0 && b.Len() > maxBytes {
				return "", fmt.Errorf("%w: diff exceeds %d bytes", ErrLimitExceeded, maxBytes)
			}
		}
		cursor = h.end
	}
	return b.String(), nil
}

func writeDiffLine(b *strings.Builder, prefix, line string) {
	b.WriteString(prefix)
	if strings.HasSuffix(line, "\n") {
		b.WriteString(line)
		return
	}
	b.WriteString(line)
	b.WriteString("\n\\ No newline at end of file\n")
}

func splitLinesKeepNL(s string) []string {
	if s == "" {
		return nil
	}
	var lines []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			lines = append(lines, s[start:i+1])
			start = i + 1
		}
	}
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}

func runGitReadOnly(dir string, files []*os.File, extraEnv []string, args ...string) ([]byte, error) {
	return runGitReadOnlyBounded(dir, files, extraEnv, MaxBrowseFileBytes, args...)
}

func runGitReadOnlyBounded(dir string, files []*os.File, extraEnv []string, maxBytes int, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), gitCmdTimeout)
	defer cancel()

	fullArgs := []string{
		"--no-optional-locks",
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.pager=cat",
		"-c", "core.attributesFile=/dev/null",
		"-c", "core.quotePath=false",
		"-c", "core.sshCommand=/bin/false",
		"-c", "credential.helper=",
		"-c", "diff.external=",
		"-c", "filter.lfs.clean=",
		"-c", "filter.lfs.smudge=",
		"-c", "filter.lfs.process=",
	}
	fullArgs = append(fullArgs, args...)

	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Dir = dir
	cmd.ExtraFiles = files
	cmd.Env = executil.SanitizedGitEnv(append([]string{"GIT_LITERAL_PATHSPECS=1"}, extraEnv...)...)
	executil.ConfigureProcessGroup(cmd, 0)

	stdout := &executil.BoundedBuffer{Limit: maxBytes, OnTruncate: cancel}
	stderr := &executil.BoundedBuffer{Limit: 8192, OnTruncate: cancel}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	runErr := cmd.Run()
	if stdout.Truncated() {
		return nil, fmt.Errorf("%w: git output exceeded %d bytes", ErrLimitExceeded, maxBytes)
	}
	if stderr.Truncated() {
		return nil, fmt.Errorf("%w: git stderr exceeded 8192 bytes", ErrLimitExceeded)
	}
	if runErr != nil {
		return nil, fmt.Errorf("%w (%s)", runErr, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func mapProjectErr(err error) error {
	switch {
	case errors.Is(err, project.ErrNotFound):
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	case errors.Is(err, project.ErrInvalidInput):
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	default:
		return err
	}
}
