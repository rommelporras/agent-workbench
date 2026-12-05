package board

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/agent-workbench/agent-workbench/internal/gitops"
	"github.com/agent-workbench/agent-workbench/internal/project"
	"github.com/agent-workbench/agent-workbench/internal/redaction"
)

type gitBoardInspector func(ctx context.Context, dir string, opts gitops.BoardGitOptions) (gitops.BoardGitResult, error)

type repoInspection struct {
	accessible         bool
	warning            string
	docs               []ChecklistDoc
	driftStatus        string
	specDocs           []SpecDocSummary
	specDocsIncomplete bool
	gitSummary         *GitSummary
}

func inspectProjectMarkdownDocs(ctx context.Context, proj project.Project, drift bool) (bool, string, []ChecklistDoc, string) {
	res := inspectProjectRepo(ctx, proj, QueryOptions{Drift: drift}, gitops.InspectBoardGit)
	return res.accessible, res.warning, res.docs, res.driftStatus
}

// inspectProjectRepo reads allowlisted Markdown checklists, optional bounded spec_docs,
// and optional Git drift/summary inside repoPath using FD-confined openat calls.
func inspectProjectRepo(ctx context.Context, proj project.Project, opts QueryOptions, gitFn gitBoardInspector) repoInspection {
	repoPath := proj.RepoPath
	res := repoInspection{
		docs: []ChecklistDoc{},
	}
	if opts.Drift {
		res.driftStatus = "incomplete"
	}
	if opts.Git {
		res.gitSummary = &GitSummary{Status: "incomplete"}
	}
	if !filepath.IsAbs(repoPath) || filepath.Clean(repoPath) != repoPath {
		res.warning = "repo_inaccessible"
		return res
	}
	parent, err := project.OpenAbsDirChainNoFollow(filepath.Dir(repoPath))
	if err != nil {
		res.warning = classifyRepoOpenErr(err)
		return res
	}
	defer parent.Close()
	rootFD, err := syscall.Openat(int(parent.Fd()), filepath.Base(repoPath), syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		res.warning = classifyRepoOpenErr(err)
		return res
	}
	defer syscall.Close(rootFD)

	var st syscall.Stat_t
	if err := syscall.Fstat(rootFD, &st); err != nil {
		res.warning = "repo_inaccessible"
		return res
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		res.warning = "repo_not_directory"
		return res
	}

	var changed map[string]bool
	if opts.Drift || opts.Git {
		gitRes, gerr := gitFn(ctx, fmt.Sprintf("/proc/self/fd/%d", rootFD), gitops.BoardGitOptions{
			InspectOptions: gitops.InspectOptions{ExpectedRepoPath: repoPath, ExpectedGitCommonDir: proj.GitCommonDir},
			WantDrift:      opts.Drift,
			WantSummary:    opts.Git,
		})
		changed = gitRes.ChangedPaths
		if opts.Drift && gerr == nil && gitRes.DriftComplete {
			res.driftStatus = "complete"
		}
		if opts.Git && gitRes.Summary != nil {
			res.gitSummary = &GitSummary{
				HeadState:         gitRes.Summary.HeadState,
				Branch:            gitRes.Summary.Branch,
				HeadShortSHA:      gitRes.Summary.HeadShortSHA,
				LastCommitSubject: gitRes.Summary.LastCommitSubject,
				DirtyCount:        gitRes.Summary.DirtyCount,
				Status:            gitRes.Summary.Status,
			}
		}
	}

	docs := make([]ChecklistDoc, 0, len(AllowlistedMarkdownDocs))
	for _, relPath := range AllowlistedMarkdownDocs {
		doc, include := readAllowlistedMarkdownAt(rootFD, relPath, changed)
		if include {
			if opts.Drift && (doc.Truncated || doc.Status != DocStatusOK) {
				res.driftStatus = "incomplete"
			}
			docs = append(docs, doc)
		}
	}
	res.accessible = true
	res.docs = docs
	if opts.IncludeSpecDocs {
		res.specDocs, res.specDocsIncomplete = discoverSpecDocsAt(rootFD)
	}
	return res
}

func classifyRepoOpenErr(err error) string {
	switch {
	case errors.Is(err, syscall.ELOOP):
		return "repo_symlink_blocked"
	case errors.Is(err, syscall.ENOENT):
		return "repo_missing"
	case errors.Is(err, project.ErrInsecurePermissions), errors.Is(err, syscall.ENOTDIR):
		return "repo_not_directory"
	default:
		return "repo_inaccessible"
	}
}

func readAllowlistedMarkdownAt(rootFD int, relPath string, changed map[string]bool) (ChecklistDoc, bool) {
	parts := strings.Split(relPath, "/")
	curFD := rootFD
	var openedDirs []int
	defer func() {
		for i := len(openedDirs) - 1; i >= 0; i-- {
			_ = syscall.Close(openedDirs[i])
		}
	}()

	for i := 0; i < len(parts)-1; i++ {
		seg := parts[i]
		fd, err := syscall.Openat(curFD, seg, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		if err != nil {
			switch {
			case errors.Is(err, syscall.ENOENT), errors.Is(err, syscall.ENOTDIR):
				return ChecklistDoc{}, false
			case errors.Is(err, syscall.ELOOP):
				return ChecklistDoc{
					RelPath: relPath,
					Status:  DocStatusSkipped,
					Reason:  "symlink_blocked",
					Items:   []ChecklistItem{},
				}, true
			default:
				return ChecklistDoc{
					RelPath: relPath,
					Status:  DocStatusSkipped,
					Reason:  "unreadable",
					Items:   []ChecklistItem{},
				}, true
			}
		}
		var segStat syscall.Stat_t
		if err := syscall.Fstat(fd, &segStat); err != nil {
			_ = syscall.Close(fd)
			return ChecklistDoc{
				RelPath: relPath,
				Status:  DocStatusSkipped,
				Reason:  "unreadable",
				Items:   []ChecklistItem{},
			}, true
		}
		if segStat.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			_ = syscall.Close(fd)
			return ChecklistDoc{}, false
		}
		openedDirs = append(openedDirs, fd)
		curFD = fd
	}

	leaf := parts[len(parts)-1]
	leafFD, err := syscall.Openat(curFD, leaf, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ENOENT):
			return ChecklistDoc{}, false
		case errors.Is(err, syscall.ELOOP):
			return ChecklistDoc{
				RelPath: relPath,
				Status:  DocStatusSkipped,
				Reason:  "symlink_blocked",
				Items:   []ChecklistItem{},
			}, true
		case errors.Is(err, syscall.ENXIO):
			return ChecklistDoc{
				RelPath: relPath,
				Status:  DocStatusSkipped,
				Reason:  "non_regular_file",
				Items:   []ChecklistItem{},
			}, true
		default:
			return ChecklistDoc{
				RelPath: relPath,
				Status:  DocStatusSkipped,
				Reason:  "unreadable",
				Items:   []ChecklistItem{},
			}, true
		}
	}

	f := os.NewFile(uintptr(leafFD), relPath)
	defer f.Close()

	var st syscall.Stat_t
	if err := syscall.Fstat(leafFD, &st); err != nil {
		return ChecklistDoc{
			RelPath: relPath,
			Status:  DocStatusSkipped,
			Reason:  "unreadable",
			Items:   []ChecklistItem{},
		}, true
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return ChecklistDoc{
			RelPath: relPath,
			Status:  DocStatusSkipped,
			Reason:  "non_regular_file",
			Items:   []ChecklistItem{},
		}, true
	}
	if st.Size > MaxMarkdownFileBytes {
		return ChecklistDoc{
			RelPath: relPath,
			Status:  DocStatusTooLarge,
			Reason:  "exceeds_256kib",
			Items:   []ChecklistItem{},
		}, true
	}

	raw, err := io.ReadAll(io.LimitReader(f, MaxMarkdownFileBytes+1))
	if err != nil {
		return ChecklistDoc{
			RelPath: relPath,
			Status:  DocStatusSkipped,
			Reason:  "unreadable",
			Items:   []ChecklistItem{},
		}, true
	}
	if len(raw) > MaxMarkdownFileBytes {
		return ChecklistDoc{
			RelPath: relPath,
			Status:  DocStatusTooLarge,
			Reason:  "exceeds_256kib",
			Items:   []ChecklistItem{},
		}, true
	}

	doc := parseChecklistMarkdown(relPath, raw, changed)
	doc.FileExists = true
	doc.FileDev = uint64(st.Dev)
	doc.FileIno = uint64(st.Ino)
	doc.FileSize = st.Size
	doc.FileMtimeNano = st.Mtim.Sec*1e9 + st.Mtim.Nsec
	doc.FileCtimeNano = st.Ctim.Sec*1e9 + st.Ctim.Nsec
	return doc, true
}

func parseChecklistMarkdown(relPath string, raw []byte, changed map[string]bool) ChecklistDoc {
	if !utf8.Valid(raw) {
		return ChecklistDoc{
			RelPath: relPath,
			Status:  DocStatusInvalidUTF8,
			Reason:  "invalid_utf8",
			Items:   []ChecklistItem{},
		}
	}

	doc := ChecklistDoc{
		RelPath: relPath,
		Status:  DocStatusOK,
		Items:   []ChecklistItem{},
	}

	lines := bytes.Split(raw, []byte("\n"))
	var (
		inFence    bool
		fenceChar  byte
		fenceLen   int
		curSection string
	)

	for i, rawLine := range lines {
		lineNo := i + 1
		line := strings.TrimSuffix(string(rawLine), "\r")
		trimmed := strings.TrimLeft(line, " \t")

		if fc, fl, ok := parseFenceMarker(trimmed); ok {
			if !inFence {
				inFence = true
				fenceChar = fc
				fenceLen = fl
			} else if fc == fenceChar && fl >= fenceLen && strings.TrimSpace(trimmed[fl:]) == "" {
				inFence = false
				fenceChar = 0
				fenceLen = 0
			}
			continue
		}
		if inFence {
			continue
		}

		if heading, ok := parseHeading(trimmed); ok {
			curSection = heading
			continue
		}

		done, text, ok := parseTaskListItem(trimmed)
		if !ok {
			continue
		}
		if done {
			doc.DoneCount++
		} else {
			doc.OpenCount++
		}
		doc.TotalCount++
		if len(doc.Items) < MaxItemsPerDoc {
			doc.Items = append(doc.Items, ChecklistItem{
				Line:         lineNo,
				Done:         done,
				Section:      curSection,
				Text:         text,
				ChangedPaths: changedReferences(trimmed, changed),
			})
		} else {
			doc.Truncated = true
		}
	}

	return doc
}

func parseFenceMarker(trimmed string) (byte, int, bool) {
	if len(trimmed) < 3 {
		return 0, 0, false
	}
	ch := trimmed[0]
	if ch != '`' && ch != '~' {
		return 0, 0, false
	}
	n := 0
	for n < len(trimmed) && trimmed[n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0, false
	}
	// Backtick info strings cannot contain backticks in CommonMark.
	if ch == '`' && strings.ContainsRune(trimmed[n:], '`') {
		return 0, 0, false
	}
	return ch, n, true
}

func parseHeading(trimmed string) (string, bool) {
	if !strings.HasPrefix(trimmed, "#") {
		return "", false
	}
	n := 0
	for n < len(trimmed) && trimmed[n] == '#' && n <= 6 {
		n++
	}
	if n == 0 || n > 6 || n >= len(trimmed) {
		return "", false
	}
	if trimmed[n] != ' ' && trimmed[n] != '\t' {
		return "", false
	}
	title := strings.TrimSpace(trimmed[n+1:])
	title = strings.TrimRight(title, "#")
	title = normalizeInlineText(title, MaxSectionBytes)
	if title == "" {
		return "", false
	}
	return title, true
}

func parseTaskListItem(trimmed string) (bool, string, bool) {
	if len(trimmed) < 6 {
		return false, "", false
	}
	marker := trimmed[0]
	if marker != '-' && marker != '*' && marker != '+' {
		return false, "", false
	}
	rest := trimmed[1:]
	ws := 0
	for ws < len(rest) && (rest[ws] == ' ' || rest[ws] == '\t') {
		ws++
	}
	if ws == 0 {
		return false, "", false
	}
	rest = rest[ws:]
	if len(rest) < 4 || rest[0] != '[' || rest[2] != ']' {
		return false, "", false
	}
	var done bool
	switch rest[1] {
	case ' ':
		done = false
	case 'x', 'X':
		done = true
	default:
		return false, "", false
	}
	after := rest[3:]
	if len(after) == 0 || (after[0] != ' ' && after[0] != '\t') {
		return false, "", false
	}
	text := normalizeInlineText(after, MaxItemTextBytes)
	if text == "" {
		return false, "", false
	}
	return done, text, true
}

func normalizeInlineText(s string, maxBytes int) string {
	s = redaction.RedactText(s)
	var b strings.Builder
	b.Grow(min(len(s), maxBytes))
	prevSpace := true
	for _, r := range s {
		if unicode.IsSpace(r) {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
		prevSpace = false
	}
	out := redaction.RedactText(strings.TrimSpace(b.String()))
	if len(out) <= maxBytes {
		return out
	}
	if maxBytes <= 3 {
		return out[:maxBytes]
	}
	limit := maxBytes - 3
	cut := 0
	for idx := range out {
		if idx > limit {
			break
		}
		cut = idx
	}
	if cut == 0 {
		return "..."
	}
	return strings.TrimSpace(out[:cut]) + "..."
}
