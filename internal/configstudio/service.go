package configstudio

import (
	"bytes"
	"context"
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

	rootOwn, missingOptional, isRegularRoot, driftErr := s.inspectRootTopology(cfgRoot)
	out.RootOwnership = rootOwn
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
		out.Warnings = append(out.Warnings, fmt.Sprintf("git provenance unavailable (fail-closed read_only): %v", gitErr))
		out.RootOwnership.GitProvenance = GitUnknown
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
		out.Warnings = append(out.Warnings, fmt.Sprintf("git provenance unavailable (fail-closed read_only): %v", gitErr))
		out.RootOwnership.GitProvenance = GitUnknown
	}

	browseAllowed, snapshotAllowed, reason := EvaluateEligibility(cfgRoot, fileID)
	nlink := statNlink(info)
	own := classifyRegularFile(cfgRoot, fileID, cfgRoot.ExpectedResolvedPath, fileFSType, nlink, browseAllowed, gitTop, gitTracked, gitIgnored, gitErr != nil)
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
	browseAllowed, _, reason := EvaluateEligibility(cfgRoot, cleanID)
	if !browseAllowed {
		return FileContent{}, fmt.Errorf("%w: %s (%s)", ErrExcluded, cleanID, reason)
	}

	_, missingOptional, isRegularRoot, driftErr := s.inspectRootTopology(cfgRoot)
	if missingOptional {
		return FileContent{}, fmt.Errorf("%w: optional config root %s is absent", ErrNotFound, cfgRoot.ID)
	}
	if driftErr != nil {
		return FileContent{}, driftErr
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

	return FileContent{
		RootID:    cfgRoot.ID,
		FileID:    cleanID,
		SizeBytes: int64(len(data)),
		FSType:    fileFSType,
		Ownership: own,
		Content:   string(data),
	}, nil
}

// DiffFile returns bounded read-only Git diff output for an eligible regular file inside a ConfigRoot.
func (s *Service) DiffFile(rootID, fileID string, allowedScopes ...project.Scope) (FileDiff, error) {
	cfgRoot, err := s.lookupConfigRoot(rootID, allowedScopes...)
	if err != nil {
		return FileDiff{}, err
	}
	cleanID, err := validateRelFileID(fileID)
	if err != nil {
		return FileDiff{}, err
	}
	browseAllowed, _, reason := EvaluateEligibility(cfgRoot, cleanID)
	if !browseAllowed {
		return FileDiff{}, fmt.Errorf("%w: %s (%s)", ErrExcluded, cleanID, reason)
	}

	_, missingOptional, isRegularRoot, driftErr := s.inspectRootTopology(cfgRoot)
	if missingOptional {
		return FileDiff{}, fmt.Errorf("%w: optional config root %s is absent", ErrNotFound, cfgRoot.ID)
	}
	if driftErr != nil {
		return FileDiff{}, driftErr
	}

	f, fileFSType, info, absTarget, err := s.openTargetFileNoFollow(cfgRoot, cleanID, isRegularRoot)
	if err != nil {
		return FileDiff{}, err
	}
	defer f.Close()

	nlink := statNlink(info)
	gitTop, gitTracked, gitIgnored, gitErr := probeGitRepoState(filepath.Dir(absTarget))
	own := classifyRegularFile(cfgRoot, cleanID, absTarget, fileFSType, nlink, true, gitTop, gitTracked, gitIgnored, gitErr != nil)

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

	diffText, err := runBoundedGitDiff(gitTop, filepath.ToSlash(relGit))
	if err != nil {
		return FileDiff{}, err
	}
	res.HasDiff = strings.TrimSpace(diffText) != ""
	res.Diff = diffText
	return res, nil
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

func (s *Service) inspectRootTopology(root project.ConfigRoot) (own Ownership, missingOptional bool, isRegularTarget bool, driftErr error) {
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
			return own, true, false, nil
		}
		if errors.Is(err, os.ErrNotExist) {
			own.DriftStatus = DriftDetached
			own.UIBadge = BadgeDrifted
			return own, false, false, fmt.Errorf("%w: %s does not exist", ErrRootDrift, root.LogicalPath)
		}
		return own, false, false, fmt.Errorf("%w: lstat %s: %v", ErrRootDrift, root.LogicalPath, err)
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

	if observedKind != root.ExpectedKind {
		own.DriftStatus = DriftDetached
		own.UIBadge = BadgeDrifted
		return own, false, false, fmt.Errorf("%w: %s kind drifted (expected %s, got %s)", ErrRootDrift, root.LogicalPath, root.ExpectedKind, observedKind)
	}

	resolved, err := filepath.EvalSymlinks(root.LogicalPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			own.ResolutionStatus = ResolutionDangling
		} else if errors.Is(err, syscall.ELOOP) {
			own.ResolutionStatus = ResolutionCycle
		}
		own.DriftStatus = DriftDetached
		own.UIBadge = BadgeDrifted
		return own, false, false, fmt.Errorf("%w: resolve %s: %v", ErrRootDrift, root.LogicalPath, err)
	}
	if resolved != root.ExpectedResolvedPath {
		own.ResolutionStatus = ResolutionOutsideRoot
		own.DriftStatus = DriftRetargeted
		own.UIBadge = BadgeDrifted
		return own, false, false, fmt.Errorf("%w: %s retargeted (expected %s, got %s)", ErrRootDrift, root.LogicalPath, root.ExpectedResolvedPath, resolved)
	}

	sinfo, err := os.Stat(resolved)
	if err != nil {
		own.DriftStatus = DriftDetached
		own.UIBadge = BadgeDrifted
		return own, false, false, fmt.Errorf("%w: stat resolved target %s: %v", ErrRootDrift, resolved, err)
	}
	if sinfo.Mode().IsRegular() {
		own.ResolutionStatus = ResolutionValid
		own.DriftStatus = DriftExpected
		own.ConfigProvenance = ConfigNative
		own.WritePolicy = PolicyReadOnly
		own.UIBadge = BadgeNativeStandalone
		return own, false, true, nil
	}
	if !sinfo.IsDir() {
		own.DriftStatus = DriftDetached
		own.UIBadge = BadgeDrifted
		return own, false, false, fmt.Errorf("%w: resolved target %s is neither directory nor regular file", ErrRootDrift, resolved)
	}

	own.ResolutionStatus = ResolutionValid
	own.DriftStatus = DriftExpected
	own.ConfigProvenance = ConfigNative
	own.WritePolicy = PolicyReadOnly
	own.UIBadge = BadgeNativeStandalone
	return own, false, false, nil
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
		logicalBase := filepath.Base(cfgRoot.LogicalPath)
		if cleanID != expectedBase && cleanID != logicalBase {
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

func openDirNoFollowAbs(absPath string) (*os.File, error) {
	fd, err := syscall.Open(absPath, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), absPath), nil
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
			mode, size, nlink, lerr := lstatAt(int(dirFile.Fd()), name)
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

			browseAllowed, snapshotAllowed, reason := EvaluateEligibility(cfgRoot, rel)
			absTarget := filepath.Join(cfgRoot.ExpectedResolvedPath, filepath.FromSlash(rel))
			own := classifyRegularFile(cfgRoot, rel, absTarget, dirFSType, nlink, browseAllowed, gitTop, gitTracked, gitIgnored, gitFailed)
			out.Files = append(out.Files, FileEntry{
				FileID:          rel,
				SizeBytes:       size,
				Mode:            fmt.Sprintf("%04o", mode.Perm()),
				Nlink:           nlink,
				FSType:          dirFSType,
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
	if !browseAllowed || nlink > 1 {
		policy = PolicyBlocked
		badge = BadgeBlocked
	} else if gitFailed || IsWindowsMountFS(fsType) || !IsLocalExt4FS(fsType) || cfgProv == ConfigGenerated || isMutableSettingsFile(relPath) {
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
	return low == "settings.json" || low == "settings.local.json" || low == "state.json"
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

	topOut, topErr := runGitReadOnly(dir, nil, "rev-parse", "--show-toplevel")
	if topErr != nil {
		// Not inside a Git repository -> outside_git (not a failure).
		return "", tracked, ignored, nil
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

	trOut, trErr := runGitReadOnly(gitTop, nil, "ls-files", "-z", "--", pathScope)
	if trErr != nil {
		return gitTop, tracked, ignored, trErr
	}
	for _, tok := range bytes.Split(trOut, []byte{0}) {
		if len(tok) > 0 {
			tracked[string(tok)] = true
		}
	}

	igOut, igErr := runGitReadOnly(gitTop, nil, "ls-files", "--others", "--ignored", "--exclude-standard", "--directory", "-z", "--", pathScope)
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

func runBoundedGitDiff(gitTop, relPath string) (string, error) {
	filterOverrides, err := discoverDisabledFilters(gitTop)
	if err != nil {
		return "", fmt.Errorf("git filter discovery: %w", err)
	}
	out, err := runGitReadOnly(gitTop, filterOverrides, "diff", "--no-ext-diff", "--no-textconv", "--", relPath)
	if err != nil {
		return "", fmt.Errorf("git diff %s: %w", relPath, err)
	}
	if len(out) > MaxBrowseFileBytes {
		return "", fmt.Errorf("%w: diff for %s exceeds %d bytes", ErrLimitExceeded, relPath, MaxBrowseFileBytes)
	}
	return string(out), nil
}

func discoverDisabledFilters(gitTop string) ([]string, error) {
	out, err := runGitReadOnly(gitTop, nil, "config", "--includes", "--name-only", "--get-regexp", `^filter\..*\.(clean|smudge|process)$`)
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return nil, nil // zero matching filter keys
		}
		return nil, err
	}
	var overrides []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		key := strings.TrimSpace(line)
		if key != "" {
			overrides = append(overrides, "-c", key+"=")
		}
	}
	return overrides, nil
}

func runGitReadOnly(dir string, extraConfig []string, args ...string) ([]byte, error) {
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
	fullArgs = append(fullArgs, extraConfig...)
	fullArgs = append(fullArgs, args...)

	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Dir = dir
	cmd.Env = sanitizedGitEnv()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &limitedWriter{buf: &stdout, limit: MaxBrowseFileBytes + 1}
	cmd.Stderr = &limitedWriter{buf: &stderr, limit: 8192}
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	if stdout.Len() > MaxBrowseFileBytes {
		return nil, fmt.Errorf("%w: git output exceeded %d bytes", ErrLimitExceeded, MaxBrowseFileBytes)
	}
	return stdout.Bytes(), nil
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

func sanitizedGitEnv() []string {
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
