package gitops

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// ComputeFingerprintV1 computes the deterministic worktree_fingerprint (version 1)
// from sorted NUL-delimited raw path-byte records.
func ComputeFingerprintV1(headOID string, indexEntries []IndexEntry, wtEntries []WorkingTreeEntry, untrackedPaths [][]byte) string {
	idx := make([]IndexEntry, len(indexEntries))
	copy(idx, indexEntries)
	sort.Slice(idx, func(i, j int) bool {
		if c := bytes.Compare(idx[i].Path, idx[j].Path); c != 0 {
			return c < 0
		}
		if idx[i].Stage != idx[j].Stage {
			return idx[i].Stage < idx[j].Stage
		}
		if idx[i].Mode != idx[j].Mode {
			return idx[i].Mode < idx[j].Mode
		}
		return idx[i].OID < idx[j].OID
	})

	wt := make([]WorkingTreeEntry, len(wtEntries))
	copy(wt, wtEntries)
	sort.Slice(wt, func(i, j int) bool {
		if c := bytes.Compare(wt[i].Path, wt[j].Path); c != 0 {
			return c < 0
		}
		if wt[i].Kind != wt[j].Kind {
			return wt[i].Kind < wt[j].Kind
		}
		if wt[i].Mode != wt[j].Mode {
			return wt[i].Mode < wt[j].Mode
		}
		return wt[i].DigestHex < wt[j].DigestHex
	})

	untracked := make([][]byte, len(untrackedPaths))
	copy(untracked, untrackedPaths)
	sort.Slice(untracked, func(i, j int) bool {
		return bytes.Compare(untracked[i], untracked[j]) < 0
	})

	h := sha256.New()
	writeTag := func(parts ...[]byte) {
		for _, p := range parts {
			_, _ = h.Write(p)
			_, _ = h.Write([]byte{0})
		}
	}

	writeTag([]byte("agw-worktree-fingerprint-v1"), []byte("HEAD"), []byte(headOID))
	for _, e := range idx {
		writeTag([]byte("IDX"), []byte(e.Mode), []byte(e.OID), []byte(e.Stage), e.Path)
	}
	for _, w := range wt {
		switch w.Kind {
		case "F":
			writeTag([]byte("WT"), []byte("F"), []byte(w.Mode), []byte(w.DigestHex), w.Path)
		case "L":
			writeTag([]byte("WT"), []byte("L"), []byte(w.DigestHex), w.Path)
		case "D":
			writeTag([]byte("WT"), []byte("D"), w.Path)
		default:
			writeTag([]byte("WT"), []byte(w.Kind), w.Path)
		}
	}
	for _, u := range untracked {
		writeTag([]byte("UNTRACKED"), u)
	}

	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func normalizeLimits(in Limits) Limits {
	def := DefaultLimits()
	if in.MaxElapsed <= 0 {
		in.MaxElapsed = def.MaxElapsed
	}
	if in.MaxChildProcs <= 0 {
		in.MaxChildProcs = def.MaxChildProcs
	}
	if in.MaxCommandOutputBytes <= 0 {
		in.MaxCommandOutputBytes = def.MaxCommandOutputBytes
	}
	if in.MaxFileReadBytes <= 0 {
		in.MaxFileReadBytes = def.MaxFileReadBytes
	}
	if in.MaxTotalReadBytes <= 0 {
		in.MaxTotalReadBytes = def.MaxTotalReadBytes
	}
	if in.MaxTrackedFiles <= 0 {
		in.MaxTrackedFiles = def.MaxTrackedFiles
	}
	return in
}

// Inspect performs bounded, offline, read-only Git inspection and computes worktree_fingerprint v1.
func Inspect(ctx context.Context, repoPath string, limits Limits) (InspectionResult, error) {
	started := time.Now().UTC()
	res := InspectionResult{
		CaptureStartedAt:   started,
		FingerprintVersion: FingerprintVersion,
		Warnings:           []string{},
	}

	limits = normalizeLimits(limits)
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, limits.MaxElapsed)
	defer cancel()

	canonicalRoot, err := validateRepoDir(repoPath)
	if err != nil {
		res.CaptureFinishedAt = time.Now().UTC()
		res.Warnings = append(res.Warnings, err.Error())
		return res, err
	}

	r := &runner{repoDir: canonicalRoot, limits: limits}
	defer func() {
		res.ChildProcsUsed = r.procsUsed
		res.CaptureFinishedAt = time.Now().UTC()
	}()

	// 1. Verify exact repo root and git common dir.
	revOut, revErr, err := r.run(ctx, "rev-parse", "--show-toplevel", "--git-common-dir")
	if err != nil {
		msg := strings.TrimSpace(string(revErr))
		if msg == "" {
			msg = err.Error()
		}
		res.Warnings = append(res.Warnings, msg)
		if errors.Is(err, ErrLimitExceeded) || errors.Is(err, ErrIncompleteCapture) {
			return res, err
		}
		return res, fmt.Errorf("%w: %s", ErrInvalidRepo, msg)
	}
	lines := strings.Split(strings.TrimSpace(string(revOut)), "\n")
	if len(lines) != 2 {
		err = fmt.Errorf("%w: unexpected rev-parse output", ErrInvalidRepo)
		res.Warnings = append(res.Warnings, err.Error())
		return res, err
	}
	topLevel, err := filepath.EvalSymlinks(strings.TrimSpace(lines[0]))
	if err != nil || topLevel != canonicalRoot {
		err = fmt.Errorf("%w: path %s is not git root %s", ErrInvalidRepo, canonicalRoot, topLevel)
		res.Warnings = append(res.Warnings, err.Error())
		return res, err
	}
	rawCommon := strings.TrimSpace(lines[1])
	if !filepath.IsAbs(rawCommon) {
		rawCommon = filepath.Join(canonicalRoot, rawCommon)
	}
	commonDir, err := filepath.EvalSymlinks(filepath.Clean(rawCommon))
	if err != nil {
		err = fmt.Errorf("%w: resolve git common dir: %v", ErrInvalidRepo, err)
		res.Warnings = append(res.Warnings, err.Error())
		return res, err
	}
	res.RepoPath = topLevel
	res.GitCommonDir = commonDir

	// 2. Inspect HEAD (unborn, detached, or branch).
	headOID, branch, headState, err := r.inspectHead(ctx)
	if err != nil {
		res.Warnings = append(res.Warnings, err.Error())
		return res, err
	}
	res.GitState.Head = headOID
	res.GitState.Branch = branch
	res.GitState.HeadState = headState

	// 3. Local-only upstream & ahead/behind counts (only if HEAD exists).
	if headState == "branch" {
		if upOut, _, upErr := r.run(ctx, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}"); upErr == nil {
			upstream := strings.TrimSpace(string(upOut))
			if upstream != "" {
				res.GitState.Upstream = upstream
				res.GitState.HasUpstream = true
				lrOut, lrErrBuf, lrErr := r.run(ctx, "rev-list", "--left-right", "--count", "@{upstream}...HEAD")
				if lrErr != nil {
					if errors.Is(lrErr, ErrLimitExceeded) || errors.Is(lrErr, ErrIncompleteCapture) {
						res.Warnings = append(res.Warnings, lrErr.Error())
						return res, lrErr
					}
					msg := strings.TrimSpace(string(lrErrBuf))
					if msg == "" {
						msg = lrErr.Error()
					}
					err = fmt.Errorf("%w: rev-list upstream count: %s", ErrIncompleteCapture, msg)
					res.Warnings = append(res.Warnings, err.Error())
					return res, err
				}
				parts := strings.Fields(strings.TrimSpace(string(lrOut)))
				if len(parts) == 2 {
					res.GitState.Behind, _ = strconv.Atoi(parts[0])
					res.GitState.Ahead, _ = strconv.Atoi(parts[1])
				}
			}
		} else if errors.Is(upErr, ErrLimitExceeded) || errors.Is(upErr, ErrIncompleteCapture) {
			res.Warnings = append(res.Warnings, upErr.Error())
			return res, upErr
		}
	}

	// 4. Read index entries via ls-files --stage -z.
	lsOut, lsErr, err := r.run(ctx, "ls-files", "--stage", "-z")
	if err != nil {
		if errors.Is(err, ErrLimitExceeded) || errors.Is(err, ErrIncompleteCapture) {
			res.Warnings = append(res.Warnings, err.Error())
			return res, err
		}
		msg := strings.TrimSpace(string(lsErr))
		if msg == "" {
			msg = err.Error()
		}
		err = fmt.Errorf("%w: %s", ErrIncompleteCapture, msg)
		res.Warnings = append(res.Warnings, err.Error())
		return res, err
	}
	indexEntries, err := parseLsFilesStageZ(lsOut, limits.MaxTrackedFiles)
	if err != nil {
		res.Warnings = append(res.Warnings, err.Error())
		return res, err
	}

	// 5. Read pre-hash status via status --porcelain=v1 -z --untracked-files=all.
	stOut, stErr, err := r.run(ctx, "status", "--porcelain=v1", "-z", "--untracked-files=all")
	if err != nil {
		if errors.Is(err, ErrLimitExceeded) || errors.Is(err, ErrIncompleteCapture) {
			res.Warnings = append(res.Warnings, err.Error())
			return res, err
		}
		msg := strings.TrimSpace(string(stErr))
		if msg == "" {
			msg = err.Error()
		}
		err = fmt.Errorf("%w: %s", ErrIncompleteCapture, msg)
		res.Warnings = append(res.Warnings, err.Error())
		return res, err
	}
	parsedStatus, err := parseStatusPorcelainZ(stOut)
	if err != nil {
		res.Warnings = append(res.Warnings, err.Error())
		return res, err
	}
	res.GitState.StagedCount = parsedStatus.stagedCount
	res.GitState.UnstagedCount = parsedStatus.unstagedCount
	res.GitState.UnmergedCount = parsedStatus.unmergedCount
	res.GitState.UntrackedCount = len(parsedStatus.untrackedPaths)

	// 6. Hash working-tree modified/unmerged/deleted entries (symlinks hashed as links).
	wtEntries, bytesRead, wtErr := hashWorkingTreeEntries(ctx, canonicalRoot, parsedStatus.wtPaths, limits)
	res.BytesRead = bytesRead
	if wtErr != nil {
		if errors.Is(wtErr, ErrChangedDuringCapture) {
			res.ChangedDuringCapture = true
		}
		res.Warnings = append(res.Warnings, wtErr.Error())
		return res, wtErr
	}

	// 7. Re-check HEAD + status to detect concurrent modifications during capture.
	postHead, _, _, err := r.inspectHead(ctx)
	if err != nil {
		res.Warnings = append(res.Warnings, err.Error())
		return res, err
	}
	postStOut, postStErr, err := r.run(ctx, "status", "--porcelain=v1", "-z", "--untracked-files=all")
	if err != nil {
		if errors.Is(err, ErrLimitExceeded) || errors.Is(err, ErrIncompleteCapture) {
			res.Warnings = append(res.Warnings, err.Error())
			return res, err
		}
		msg := strings.TrimSpace(string(postStErr))
		if msg == "" {
			msg = err.Error()
		}
		err = fmt.Errorf("%w: %s", ErrIncompleteCapture, msg)
		res.Warnings = append(res.Warnings, err.Error())
		return res, err
	}
	if postHead != headOID || !bytes.Equal(postStOut, stOut) {
		res.ChangedDuringCapture = true
		res.CaptureComplete = false
		res.Warnings = append(res.Warnings, ErrChangedDuringCapture.Error())
		return res, ErrChangedDuringCapture
	}

	res.WorktreeFingerprint = ComputeFingerprintV1(headOID, indexEntries, wtEntries, parsedStatus.untrackedPaths)
	res.CaptureComplete = true
	return res, nil
}

func validateRepoDir(repoPath string) (string, error) {
	if strings.TrimSpace(repoPath) == "" {
		return "", fmt.Errorf("%w: empty repo path", ErrInvalidRepo)
	}
	abs, err := filepath.Abs(repoPath)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidRepo, err)
	}
	info, err := os.Stat(abs)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("%w: path must be an existing directory", ErrInvalidRepo)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("%w: resolve symlinks: %v", ErrInvalidRepo, err)
	}
	return resolved, nil
}

func (r *runner) inspectHead(ctx context.Context) (headOID, branch, headState string, err error) {
	out, stderr, runErr := r.run(ctx, "rev-parse", "--verify", "HEAD")
	if runErr != nil {
		if errors.Is(runErr, ErrLimitExceeded) || errors.Is(runErr, ErrIncompleteCapture) {
			return "", "", "", runErr
		}
		// Check whether HEAD is a symbolic ref to a genuinely unborn branch vs a broken/corrupt ref.
		symOut, _, symErr := r.run(ctx, "symbolic-ref", "--short", "HEAD")
		if symErr != nil {
			if errors.Is(symErr, ErrLimitExceeded) || errors.Is(symErr, ErrIncompleteCapture) {
				return "", "", "", symErr
			}
			return "", "", "", fmt.Errorf("%w: %s", ErrInvalidRepo, strings.TrimSpace(string(stderr)))
		}
		branchName := strings.TrimSpace(string(symOut))
		// Verify the branch ref does not exist (if it exists yet rev-parse --verify HEAD failed, the ref/object is corrupt).
		if _, _, refErr := r.run(ctx, "rev-parse", "--verify", "--quiet", "refs/heads/"+branchName); refErr == nil {
			return "", "", "", fmt.Errorf("%w: broken HEAD ref %s", ErrIncompleteCapture, branchName)
		} else if errors.Is(refErr, ErrLimitExceeded) || errors.Is(refErr, ErrIncompleteCapture) {
			return "", "", "", refErr
		}
		return "unborn", branchName, "unborn", nil
	}
	oid := strings.TrimSpace(string(out))
	if symOut, _, symErr := r.run(ctx, "symbolic-ref", "--short", "HEAD"); symErr == nil {
		return oid, strings.TrimSpace(string(symOut)), "branch", nil
	} else if errors.Is(symErr, ErrLimitExceeded) || errors.Is(symErr, ErrIncompleteCapture) {
		return "", "", "", symErr
	}
	return oid, "HEAD", "detached", nil
}

func parseLsFilesStageZ(raw []byte, maxFiles int) ([]IndexEntry, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	tokens := bytes.Split(raw, []byte{0})
	var out []IndexEntry
	for _, tok := range tokens {
		if len(tok) == 0 {
			continue
		}
		if len(out) >= maxFiles {
			return nil, fmt.Errorf("%w: tracked files exceed max (%d)", ErrLimitExceeded, maxFiles)
		}
		tabIdx := bytes.IndexByte(tok, '\t')
		if tabIdx <= 0 {
			return nil, fmt.Errorf("%w: malformed ls-files entry", ErrIncompleteCapture)
		}
		meta := strings.Fields(string(tok[:tabIdx]))
		if len(meta) != 3 {
			return nil, fmt.Errorf("%w: malformed ls-files metadata", ErrIncompleteCapture)
		}
		pathBytes := make([]byte, len(tok[tabIdx+1:]))
		copy(pathBytes, tok[tabIdx+1:])
		out = append(out, IndexEntry{
			Mode:  meta[0],
			OID:   meta[1],
			Stage: meta[2],
			Path:  pathBytes,
		})
	}
	return out, nil
}

type statusSummary struct {
	stagedCount    int
	unstagedCount  int
	unmergedCount  int
	wtPaths        [][]byte
	untrackedPaths [][]byte
}

func parseStatusPorcelainZ(raw []byte) (statusSummary, error) {
	var sum statusSummary
	if len(raw) == 0 {
		return sum, nil
	}
	tokens := bytes.Split(raw, []byte{0})
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if len(tok) == 0 {
			continue
		}
		if len(tok) < 4 || tok[2] != ' ' {
			return sum, fmt.Errorf("%w: malformed git status entry", ErrIncompleteCapture)
		}
		x := tok[0]
		y := tok[1]
		pathBytes := make([]byte, len(tok[3:]))
		copy(pathBytes, tok[3:])

		// Renames and copies in porcelain -z emit an extra NUL-terminated source path.
		if x == 'R' || x == 'C' || y == 'R' || y == 'C' {
			i++
		}

		if x == '?' && y == '?' {
			sum.untrackedPaths = append(sum.untrackedPaths, pathBytes)
			continue
		}

		if isUnmergedXY(x, y) {
			sum.unmergedCount++
			sum.wtPaths = append(sum.wtPaths, pathBytes)
			continue
		}

		if x != ' ' && x != '?' {
			sum.stagedCount++
		}
		if y != ' ' && y != '?' {
			sum.unstagedCount++
			sum.wtPaths = append(sum.wtPaths, pathBytes)
		}
	}
	return sum, nil
}

func isUnmergedXY(x, y byte) bool {
	if x == 'U' || y == 'U' {
		return true
	}
	return (x == 'D' && y == 'D') || (x == 'A' && y == 'A')
}

// openParentNoFollow walks parent directory segments relative to repoFD without following symlinks.
// Returns (parentFD, leafName, missingParent, err). Caller must close parentFD when parentFD != repoFD and err == nil.
func openParentNoFollow(repoFD int, rawPath []byte) (int, string, bool, error) {
	parts := strings.Split(string(rawPath), "/")
	if len(parts) == 0 {
		return -1, "", false, fmt.Errorf("%w: empty path", ErrIncompleteCapture)
	}
	curFD := repoFD
	for i := 0; i < len(parts)-1; i++ {
		seg := parts[i]
		if seg == "" || seg == "." || seg == ".." {
			if curFD != repoFD {
				_ = syscall.Close(curFD)
			}
			return -1, "", false, fmt.Errorf("%w: unsafe path segment %q", ErrIncompleteCapture, seg)
		}
		nextFD, err := syscall.Openat(curFD, seg, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if curFD != repoFD {
			_ = syscall.Close(curFD)
		}
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) {
				return -1, "", true, nil
			}
			return -1, "", false, fmt.Errorf("%w: open dir segment %s: %v", ErrIncompleteCapture, seg, err)
		}
		curFD = nextFD
	}
	leaf := parts[len(parts)-1]
	if leaf == "" || leaf == "." || leaf == ".." {
		if curFD != repoFD {
			_ = syscall.Close(curFD)
		}
		return -1, "", false, fmt.Errorf("%w: unsafe leaf %q", ErrIncompleteCapture, leaf)
	}
	return curFD, leaf, false, nil
}

func readlinkAt(dirFD int, name string) (string, error) {
	namePtr, err := syscall.BytePtrFromString(name)
	if err != nil {
		return "", err
	}
	buf := make([]byte, 256)
	for {
		n, _, errno := syscall.Syscall6(
			syscall.SYS_READLINKAT,
			uintptr(dirFD),
			uintptr(unsafe.Pointer(namePtr)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
			0,
			0,
		)
		if errno != 0 {
			return "", errno
		}
		if int(n) < len(buf) {
			return string(buf[:n]), nil
		}
		buf = make([]byte, len(buf)*2)
	}
}

func hashWorkingTreeEntries(ctx context.Context, repoRoot string, wtPaths [][]byte, limits Limits) ([]WorkingTreeEntry, int64, error) {
	if len(wtPaths) == 0 {
		return nil, 0, nil
	}
	repoFD, err := syscall.Open(repoRoot, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: open repo root: %v", ErrIncompleteCapture, err)
	}
	defer syscall.Close(repoFD)

	var totalRead int64
	out := make([]WorkingTreeEntry, 0, len(wtPaths))
	for _, rawPath := range wtPaths {
		if err := ctx.Err(); err != nil {
			return nil, totalRead, fmt.Errorf("%w: %v", ErrLimitExceeded, err)
		}
		parentFD, leaf, missingParent, err := openParentNoFollow(repoFD, rawPath)
		if err != nil {
			return nil, totalRead, err
		}
		if missingParent {
			out = append(out, WorkingTreeEntry{Kind: "D", Path: rawPath})
			continue
		}

		// 1. Check symlink via readlinkat without following.
		if target, rlErr := readlinkAt(parentFD, leaf); rlErr == nil {
			if parentFD != repoFD {
				_ = syscall.Close(parentFD)
			}
			sum := sha256.Sum256([]byte(target))
			out = append(out, WorkingTreeEntry{
				Kind:      "L",
				DigestHex: hex.EncodeToString(sum[:]),
				Path:      rawPath,
			})
			continue
		} else if !errors.Is(rlErr, syscall.EINVAL) {
			if parentFD != repoFD {
				_ = syscall.Close(parentFD)
			}
			if errors.Is(rlErr, os.ErrNotExist) {
				out = append(out, WorkingTreeEntry{Kind: "D", Path: rawPath})
				continue
			}
			return nil, totalRead, fmt.Errorf("%w: readlinkat %s: %v", ErrIncompleteCapture, string(rawPath), rlErr)
		}

		// 2. Not a symlink: open leaf with O_NOFOLLOW.
		fd, openErr := syscall.Openat(parentFD, leaf, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if parentFD != repoFD {
			_ = syscall.Close(parentFD)
		}
		if openErr != nil {
			if errors.Is(openErr, os.ErrNotExist) {
				out = append(out, WorkingTreeEntry{Kind: "D", Path: rawPath})
				continue
			}
			if errors.Is(openErr, syscall.EISDIR) {
				out = append(out, WorkingTreeEntry{Kind: "T", Path: rawPath})
				continue
			}
			return nil, totalRead, fmt.Errorf("%w: open %s: %v", ErrIncompleteCapture, string(rawPath), openErr)
		}

		f := os.NewFile(uintptr(fd), leaf)
		var st syscall.Stat_t
		if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
			_ = f.Close()
			return nil, totalRead, fmt.Errorf("%w: fstat %s: %v", ErrIncompleteCapture, string(rawPath), err)
		}
		if st.Mode&syscall.S_IFMT == syscall.S_IFDIR {
			_ = f.Close()
			out = append(out, WorkingTreeEntry{Kind: "T", Path: rawPath})
			continue
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			_ = f.Close()
			return nil, totalRead, fmt.Errorf("%w: unsupported file type at %s", ErrIncompleteCapture, string(rawPath))
		}

		if st.Size > limits.MaxFileReadBytes {
			_ = f.Close()
			return nil, totalRead, fmt.Errorf("%w: file %s (%d bytes) exceeds MaxFileReadBytes (%d)", ErrLimitExceeded, string(rawPath), st.Size, limits.MaxFileReadBytes)
		}
		remTotal := limits.MaxTotalReadBytes - totalRead
		if st.Size > remTotal {
			_ = f.Close()
			return nil, totalRead, fmt.Errorf("%w: total bytes read exceeds MaxTotalReadBytes (%d)", ErrLimitExceeded, limits.MaxTotalReadBytes)
		}

		maxAllowed := limits.MaxFileReadBytes
		if remTotal < maxAllowed {
			maxAllowed = remTotal
		}
		h := sha256.New()
		n, copyErr := io.Copy(h, io.LimitReader(f, maxAllowed+1))
		_ = f.Close()
		if copyErr != nil {
			return nil, totalRead, fmt.Errorf("%w: read %s: %v", ErrIncompleteCapture, string(rawPath), copyErr)
		}
		totalRead += n
		if n > limits.MaxFileReadBytes {
			return nil, totalRead, fmt.Errorf("%w: file %s exceeded MaxFileReadBytes (%d)", ErrLimitExceeded, string(rawPath), limits.MaxFileReadBytes)
		}
		if totalRead > limits.MaxTotalReadBytes {
			return nil, totalRead, fmt.Errorf("%w: total bytes read exceeded MaxTotalReadBytes (%d)", ErrLimitExceeded, limits.MaxTotalReadBytes)
		}
		if n != st.Size {
			return nil, totalRead, fmt.Errorf("%w: file %s size changed during capture", ErrChangedDuringCapture, string(rawPath))
		}
		out = append(out, WorkingTreeEntry{
			Kind:      "F",
			Mode:      fmt.Sprintf("%04o", os.FileMode(st.Mode)&0o777),
			DigestHex: hex.EncodeToString(h.Sum(nil)),
			Path:      rawPath,
		})
	}
	return out, totalRead, nil
}
