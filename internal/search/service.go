package search

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/agent-workbench/agent-workbench/internal/board"
	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
	"github.com/agent-workbench/agent-workbench/internal/redaction"
)

const (
	cacheDirName      = "cache"
	searchIndexFile   = "search-index.json"
	scoreExact        = 400
	scorePrefix       = 300
	scoreMultiToken   = 200
	scoreSubstring    = 100
	exactFileModePerm = 0o600
)

// Service provides offline, disposable per-scope search across safe Workbench metadata.
type Service struct {
	store             *project.Store
	board             *board.Service
	now               func() time.Time
	beforePublishHook func()
	withWriteLock     func(sc project.Scope, fn func(scopeDir *os.File) error) error
}

// NewService constructs a search Service over the project registry and read-only task board.
func NewService(store *project.Store, boardSvc *board.Service) (*Service, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: store is required", project.ErrInvalidInput)
	}
	if boardSvc == nil {
		return nil, fmt.Errorf("%w: board service is required", project.ErrInvalidInput)
	}
	return &Service{
		store:         store,
		board:         boardSvc,
		now:           func() time.Time { return time.Now().UTC() },
		withWriteLock: store.WithScopeWriteLock,
	}, nil
}

// ValidKind reports whether kind is empty (all kinds) or one of the supported document kinds.
func ValidKind(kind string) bool {
	switch kind {
	case "", KindProject, KindTask, KindChecklist, KindConfig:
		return true
	default:
		return false
	}
}

// Search queries safe indexed metadata across allowedScopes.
// When QueryOptions.ReadOnly is true, the disposable cache is never written.
func (s *Service) Search(ctx context.Context, opts QueryOptions, allowedScopes ...project.Scope) (Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	query := strings.TrimSpace(opts.Query)
	if query == "" {
		return Response{}, fmt.Errorf("%w: search query is required", project.ErrInvalidInput)
	}
	if len(query) > MaxQueryBytes {
		return Response{}, fmt.Errorf("%w: search query exceeds %d bytes", project.ErrInvalidInput, MaxQueryBytes)
	}
	if !utf8.ValidString(query) {
		return Response{}, fmt.Errorf("%w: search query must be valid UTF-8", project.ErrInvalidInput)
	}
	kind := strings.TrimSpace(opts.Kind)
	if !ValidKind(kind) {
		return Response{}, fmt.Errorf("%w: unsupported search kind %q", project.ErrInvalidInput, opts.Kind)
	}
	limit := opts.Limit
	if limit == 0 {
		limit = DefaultLimit
	}
	if limit < 0 || limit > MaxLimit {
		return Response{}, fmt.Errorf("%w: limit must be between 1 and %d", project.ErrInvalidInput, MaxLimit)
	}
	selected, err := project.NormalizeScopeList(allowedScopes)
	if err != nil {
		return Response{}, err
	}

	var allDocs []Document
	for _, sc := range selected {
		docs, err := s.loadOrBuildScopeDocs(ctx, sc, opts.Rebuild, opts.ReadOnly)
		if err != nil {
			return Response{}, err
		}
		allDocs = append(allDocs, docs...)
	}

	hits := rankDocuments(allDocs, query, kind)
	totalMatches := len(hits)
	truncated := false
	if totalMatches > limit {
		hits = hits[:limit]
		truncated = true
	}
	if hits == nil {
		hits = []Hit{}
	}

	return Response{
		GeneratedAt:  s.now().UTC(),
		Scopes:       selected,
		Query:        query,
		Kind:         kind,
		Limit:        limit,
		TotalMatches: totalMatches,
		Truncated:    truncated,
		Hits:         hits,
	}, nil
}

func (s *Service) loadOrBuildScopeDocs(ctx context.Context, sc project.Scope, rebuild, readOnly bool) ([]Document, error) {
	var (
		scopeExists bool
		digest      string
		projsSnap   []project.Project
		cachedIdx   ScopeIndex
		cacheHit    bool
	)

	err := s.store.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
		if !exists || scopeDir == nil {
			return nil
		}
		scopeExists = true
		projs, err := s.store.ListProjectsInScopeLocked(scopeDir, sc)
		if err != nil {
			return err
		}
		roots, err := s.store.ListConfigRootsInScopeLocked(scopeDir, sc)
		if err != nil {
			return err
		}
		tasks, err := s.store.ListTasksInScopeLocked(scopeDir, "")
		if err != nil {
			return err
		}
		projsSnap = projs
		digest, err = computeRegistryDigest(scopeDir, sc, projs, roots, tasks)
		if err != nil {
			return err
		}
		if !rebuild {
			projIDs := make(map[string]bool, len(projs))
			for _, p := range projs {
				projIDs[p.ID] = true
			}
			rootIDs := make(map[string]bool, len(roots))
			for _, r := range roots {
				rootIDs[r.ID] = true
			}
			taskProjectByID := make(map[string]string, len(tasks))
			for _, t := range tasks {
				taskProjectByID[t.TaskID] = t.ProjectID
			}
			if idx, ok := readCacheIndexAt(scopeDir, sc, digest, projIDs, rootIDs, taskProjectByID); ok {
				cachedIdx = idx
				cacheHit = true
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !scopeExists {
		return nil, nil
	}
	if cacheHit && verifyChecklistStamps(projsSnap, cachedIdx.ChecklistStamps) {
		return cachedIdx.Documents, nil
	}

	docs, projRevs, rootRevs, stamps, err := s.buildScopeDocumentsOutOfLock(ctx, sc)
	if err != nil {
		return nil, err
	}
	if readOnly {
		return docs, nil
	}
	if s.beforePublishHook != nil {
		s.beforePublishHook()
	}

	// Verify checklist stamps outside the write lock so external repo I/O never stalls scope writers,
	// and always run final registration filtering before returning documents.
	stampsValid := verifyChecklistStamps(projsSnap, stamps)

	filterAndMaybePersist := func(scopeDir *os.File, canWrite bool) error {
		projs, err := s.store.ListProjectsInScopeLocked(scopeDir, sc)
		if err != nil {
			return err
		}
		roots, err := s.store.ListConfigRootsInScopeLocked(scopeDir, sc)
		if err != nil {
			return err
		}
		tasks, err := s.store.ListTasksInScopeLocked(scopeDir, "")
		if err != nil {
			return err
		}

		currentProjRevs := make(map[string]int, len(projs))
		for _, p := range projs {
			currentProjRevs[p.ID] = p.RegistrationRevision
		}
		currentRootRevs := make(map[string]int, len(roots))
		for _, r := range roots {
			currentRootRevs[r.ID] = r.RegistrationRevision
		}

		filtered := filterVerifiedDocuments(docs, projRevs, rootRevs, currentProjRevs, currentRootRevs)
		docs = filtered

		if !canWrite || !stampsValid {
			return nil
		}

		currentDigest, err := computeRegistryDigest(scopeDir, sc, projs, roots, tasks)
		if err != nil {
			return err
		}
		if currentDigest != digest || len(currentProjRevs) != len(projRevs) || len(currentRootRevs) != len(rootRevs) {
			return nil
		}

		cacheDir, err := project.EnsurePrivateDirAt(int(scopeDir.Fd()), cacheDirName)
		if err != nil {
			// Cache persistence is best-effort and fail-safe; do not fail search queries.
			return nil
		}
		defer cacheDir.Close()

		idx := ScopeIndex{
			SchemaVersion:   SchemaVersion,
			Scope:           sc,
			BuiltAt:         s.now().UTC(),
			RegistryDigest:  currentDigest,
			ChecklistStamps: stamps,
			Documents:       filtered,
		}
		_ = project.WriteJSONAtomicAt(cacheDir, searchIndexFile, idx)
		return nil
	}

	if stampsValid {
		entered := false
		writeLockFn := s.withWriteLock
		if writeLockFn == nil {
			writeLockFn = s.store.WithScopeWriteLock
		}
		writeErr := writeLockFn(sc, func(scopeDir *os.File) error {
			entered = true
			return filterAndMaybePersist(scopeDir, true)
		})
		if writeErr != nil {
			if entered {
				return nil, writeErr
			}
			// If write-lock setup failed (e.g. read-only mount), perform final verification
			// under the shared read lock and skip cache publication.
			err = s.store.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
				if !exists || scopeDir == nil {
					docs = nil
					return nil
				}
				return filterAndMaybePersist(scopeDir, false)
			})
			if err != nil {
				return nil, err
			}
		}
	} else {
		err = s.store.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				docs = nil
				return nil
			}
			return filterAndMaybePersist(scopeDir, false)
		})
		if err != nil {
			return nil, err
		}
	}

	return docs, nil
}

func (s *Service) buildScopeDocumentsOutOfLock(ctx context.Context, sc project.Scope) ([]Document, map[string]int, map[string]int, []FileStamp, error) {
	b, err := s.board.Build(ctx, board.QueryOptions{Drift: false}, sc)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	roots, err := s.store.ListConfigRoots(sc)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	projRevs := make(map[string]int, len(b.Projects))
	rootRevs := make(map[string]int, len(roots))
	var docs []Document

	sortedBoardProjs := append([]board.ProjectBoard(nil), b.Projects...)
	sort.Slice(sortedBoardProjs, func(i, j int) bool { return sortedBoardProjs[i].ProjectID < sortedBoardProjs[j].ProjectID })
	stamps := make([]FileStamp, 0, len(sortedBoardProjs)*len(board.AllowlistedMarkdownDocs))

	for _, p := range sortedBoardProjs {
		projRevs[p.ProjectID] = p.RegistrationRevision
		docs = append(docs, buildProjectDoc(p))
		for _, t := range p.TrackedTasks {
			docs = append(docs, buildTaskDoc(p, t))
		}
		docByRel := make(map[string]board.ChecklistDoc, len(p.ChecklistDocs))
		for _, doc := range p.ChecklistDocs {
			docByRel[doc.RelPath] = doc
			if doc.Status != board.DocStatusOK {
				continue
			}
			for _, item := range doc.Items {
				docs = append(docs, buildChecklistDoc(p, doc.RelPath, item))
			}
		}
		for _, rel := range board.AllowlistedMarkdownDocs {
			if d, ok := docByRel[rel]; ok && d.FileExists {
				stamps = append(stamps, FileStamp{
					ProjectID: p.ProjectID,
					RelPath:   rel,
					Exists:    true,
					Dev:       d.FileDev,
					Ino:       d.FileIno,
					Size:      d.FileSize,
					MtimeNano: d.FileMtimeNano,
					CtimeNano: d.FileCtimeNano,
				})
			} else {
				stamps = append(stamps, FileStamp{
					ProjectID: p.ProjectID,
					RelPath:   rel,
					Exists:    false,
				})
			}
		}
	}

	for _, r := range roots {
		if r.Scope != sc {
			continue
		}
		rootRevs[r.ID] = r.RegistrationRevision
		docs = append(docs, buildConfigDoc(r))
	}

	return docs, projRevs, rootRevs, stamps, nil
}

func filterVerifiedDocuments(
	docs []Document,
	builtProjRevs, builtRootRevs, curProjRevs, curRootRevs map[string]int,
) []Document {
	out := make([]Document, 0, len(docs))
	for _, d := range docs {
		switch d.Kind {
		case KindConfig:
			curRev, ok := curRootRevs[d.RootID]
			if !ok || curRev != builtRootRevs[d.RootID] {
				continue
			}
		default:
			curRev, ok := curProjRevs[d.ProjectID]
			if !ok || curRev != builtProjRevs[d.ProjectID] {
				continue
			}
		}
		out = append(out, d)
	}
	return out
}

func buildProjectDoc(p board.ProjectBoard) Document {
	agents := append([]string(nil), p.AllowedAgents...)
	safeName := redaction.RedactText(p.Name)
	exactKeys := compactStrings(p.ProjectID, safeName)
	searchText := strings.Join(compactStrings(
		p.ProjectID,
		safeName,
		string(p.Scope),
		p.DefaultClassification,
		strings.Join(agents, " "),
	), " ")
	return Document{
		Kind:           KindProject,
		Scope:          p.Scope,
		ID:             p.ProjectID,
		ProjectID:      p.ProjectID,
		Title:          safeName,
		Subtitle:       fmt.Sprintf("%s · %s", p.Scope, p.DefaultClassification),
		Classification: p.DefaultClassification,
		AllowedAgents:  agents,
		ExactKeys:      exactKeys,
		SearchText:     searchText,
	}
}

func buildTaskDoc(p board.ProjectBoard, t board.TrackedTask) Document {
	var objective, branch string
	if t.LatestCheckpoint != nil {
		objective = redaction.RedactText(t.LatestCheckpoint.Objective)
		branch = redaction.RedactText(t.LatestCheckpoint.Branch)
	}
	safeName := redaction.RedactText(p.Name)
	safeRef := redaction.RedactText(t.ExternalRef)
	subtitle := safeName
	if branch != "" {
		subtitle = fmt.Sprintf("%s · %s", safeName, branch)
	}
	if objective != "" {
		subtitle = fmt.Sprintf("%s — %s", subtitle, objective)
	}
	exactKeys := compactStrings(t.TaskID, safeRef, branch)
	searchText := strings.Join(compactStrings(
		t.TaskID,
		safeRef,
		t.Classification,
		p.ProjectID,
		safeName,
		branch,
		objective,
	), " ")
	return Document{
		Kind:           KindTask,
		Scope:          p.Scope,
		ID:             t.TaskID,
		ProjectID:      p.ProjectID,
		Title:          safeRef,
		Subtitle:       subtitle,
		Classification: t.Classification,
		ExactKeys:      exactKeys,
		SearchText:     searchText,
	}
}

func buildChecklistDoc(p board.ProjectBoard, relPath string, item board.ChecklistItem) Document {
	done := item.Done
	safeName := redaction.RedactText(p.Name)
	text := redaction.RedactText(item.Text)
	section := redaction.RedactText(item.Section)
	id := fmt.Sprintf("%s:%s:%d", p.ProjectID, relPath, item.Line)
	subtitle := fmt.Sprintf("%s · %s:%d", safeName, relPath, item.Line)
	if section != "" {
		subtitle = fmt.Sprintf("%s (%s)", subtitle, section)
	}
	exactKeys := compactStrings(relPath, section)
	searchText := strings.Join(compactStrings(
		text,
		section,
		relPath,
		p.ProjectID,
		safeName,
	), " ")
	return Document{
		Kind:       KindChecklist,
		Scope:      p.Scope,
		ID:         id,
		ProjectID:  p.ProjectID,
		Title:      text,
		Subtitle:   subtitle,
		RelPath:    relPath,
		Line:       item.Line,
		Done:       &done,
		Section:    section,
		ExactKeys:  exactKeys,
		SearchText: searchText,
	}
}

func buildConfigDoc(r project.ConfigRoot) Document {
	safeLogicalPath := redaction.RedactText(r.LogicalPath)
	exactKeys := compactStrings(r.ID, r.Tool, string(r.Surface), safeLogicalPath)
	searchText := strings.Join(compactStrings(
		r.ID,
		r.Tool,
		string(r.Surface),
		safeLogicalPath,
	), " ")
	return Document{
		Kind:       KindConfig,
		Scope:      r.Scope,
		ID:         r.ID,
		RootID:     r.ID,
		Title:      safeLogicalPath,
		Subtitle:   fmt.Sprintf("%s · %s", r.Tool, r.Surface),
		Tool:       r.Tool,
		Surface:    r.Surface,
		ExactKeys:  exactKeys,
		SearchText: searchText,
	}
}

func readCacheIndexAt(
	scopeDir *os.File,
	expectedScope project.Scope,
	expectedDigest string,
	validProjIDs, validRootIDs map[string]bool,
	taskProjectByID map[string]string,
) (ScopeIndex, bool) {
	cacheDir, exists, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), cacheDirName)
	if err != nil || !exists || cacheDir == nil {
		return ScopeIndex{}, false
	}
	defer cacheDir.Close()

	fd, err := syscall.Openat(int(cacheDir.Fd()), searchIndexFile, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return ScopeIndex{}, false
	}
	f := os.NewFile(uintptr(fd), searchIndexFile)
	defer f.Close()

	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		return ScopeIndex{}, false
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return ScopeIndex{}, false
	}
	if st.Mode&0o7777 != exactFileModePerm {
		return ScopeIndex{}, false
	}

	raw, err := io.ReadAll(io.LimitReader(f, MaxCacheBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > MaxCacheBytes {
		return ScopeIndex{}, false
	}

	var idx ScopeIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return ScopeIndex{}, false
	}
	if idx.SchemaVersion != SchemaVersion || idx.Scope != expectedScope || idx.RegistryDigest != expectedDigest {
		return ScopeIndex{}, false
	}
	for _, d := range idx.Documents {
		if d.Scope != expectedScope || !ValidKind(d.Kind) || d.Kind == "" {
			return ScopeIndex{}, false
		}
		switch d.Kind {
		case KindProject:
			if d.ProjectID != d.ID || !validProjIDs[d.ProjectID] {
				return ScopeIndex{}, false
			}
		case KindTask:
			expectedProj, ok := taskProjectByID[d.ID]
			if !ok || expectedProj != d.ProjectID || !validProjIDs[d.ProjectID] {
				return ScopeIndex{}, false
			}
		case KindChecklist:
			if !validProjIDs[d.ProjectID] {
				return ScopeIndex{}, false
			}
		case KindConfig:
			if d.RootID != d.ID || !validRootIDs[d.RootID] {
				return ScopeIndex{}, false
			}
		}
	}
	return idx, true
}

func computeRegistryDigest(scopeDir *os.File, sc project.Scope, projs []project.Project, roots []project.ConfigRoot, tasks []project.TaskMapping) (string, error) {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "scope=%s\n", sc)

	sortedProjs := append([]project.Project(nil), projs...)
	sort.Slice(sortedProjs, func(i, j int) bool { return sortedProjs[i].ID < sortedProjs[j].ID })
	liveProjectIDs := make(map[string]struct{}, len(sortedProjs))
	for _, p := range sortedProjs {
		liveProjectIDs[p.ID] = struct{}{}
		_, _ = fmt.Fprintf(h, "p:%s:%d:%s\n", p.ID, p.RegistrationRevision, p.DefaultClassification)
	}

	sortedRoots := append([]project.ConfigRoot(nil), roots...)
	sort.Slice(sortedRoots, func(i, j int) bool { return sortedRoots[i].ID < sortedRoots[j].ID })
	for _, r := range sortedRoots {
		_, _ = fmt.Fprintf(h, "r:%s:%d\n", r.ID, r.RegistrationRevision)
	}

	sortedTasks := append([]project.TaskMapping(nil), tasks...)
	sort.Slice(sortedTasks, func(i, j int) bool { return sortedTasks[i].TaskID < sortedTasks[j].TaskID })
	for _, t := range sortedTasks {
		if _, isLive := liveProjectIDs[t.ProjectID]; !isLive {
			continue
		}
		_, _ = fmt.Fprintf(h, "t:%s:%s:%s\n", t.TaskID, t.ProjectID, t.Classification)
		if scopeDir == nil {
			continue
		}
		taskDir, exists, err := project.OpenTaskDirAtReadOnly(scopeDir, "checkpoints", t.ProjectID, t.TaskID)
		if err != nil {
			return "", err
		}
		if !exists || taskDir == nil {
			continue
		}
		entries, rErr := taskDir.ReadDir(-1)
		if rErr != nil {
			_ = taskDir.Close()
			return "", rErr
		}
		names := make([]string, 0, len(entries))
		for _, ent := range entries {
			name := ent.Name()
			if strings.HasSuffix(name, ".json") && handoff.IsValidCheckpointID(strings.TrimSuffix(name, ".json")) {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		for _, name := range names {
			fd, oErr := syscall.Openat(int(taskDir.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
			if oErr != nil {
				_ = taskDir.Close()
				if errors.Is(oErr, syscall.ELOOP) || errors.Is(oErr, syscall.ENXIO) {
					return "", fmt.Errorf("%w: checkpoint %s must not be a symlink or special file", project.ErrInsecurePermissions, name)
				}
				return "", fmt.Errorf("open checkpoint %s: %w", name, oErr)
			}
			var st syscall.Stat_t
			sErr := syscall.Fstat(fd, &st)
			_ = syscall.Close(fd)
			if sErr != nil {
				_ = taskDir.Close()
				return "", fmt.Errorf("fstat checkpoint %s: %w", name, sErr)
			}
			if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
				_ = taskDir.Close()
				return "", fmt.Errorf("%w: checkpoint %s must be a regular file", project.ErrInsecurePermissions, name)
			}
			if mode := st.Mode & 0o7777; mode != exactFileModePerm {
				_ = taskDir.Close()
				return "", fmt.Errorf("%w: checkpoint %s has mode %04o, want %04o", project.ErrInsecurePermissions, name, mode, exactFileModePerm)
			}
			_, _ = fmt.Fprintf(h, "c:%s:%s:%d:%d:%d\n", t.TaskID, name, st.Size, st.Mtim.Sec, st.Mtim.Nsec)
		}
		_ = taskDir.Close()
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}

func collectChecklistStamps(projs []project.Project) []FileStamp {
	sortedProjs := append([]project.Project(nil), projs...)
	sort.Slice(sortedProjs, func(i, j int) bool { return sortedProjs[i].ID < sortedProjs[j].ID })
	stamps := make([]FileStamp, 0, len(sortedProjs)*len(board.AllowlistedMarkdownDocs))
	for _, p := range sortedProjs {
		repoDir, err := project.OpenAbsDirChainNoFollow(p.RepoPath)
		if err != nil {
			for _, rel := range board.AllowlistedMarkdownDocs {
				stamps = append(stamps, FileStamp{ProjectID: p.ID, RelPath: rel, Exists: false})
			}
			continue
		}
		for _, rel := range board.AllowlistedMarkdownDocs {
			stamps = append(stamps, statRepoRelNoFollow(repoDir, p.ID, rel))
		}
		_ = repoDir.Close()
	}
	return stamps
}

func verifyChecklistStamps(projs []project.Project, cached []FileStamp) bool {
	current := collectChecklistStamps(projs)
	if len(current) != len(cached) {
		return false
	}
	for i := range current {
		if current[i] != cached[i] {
			return false
		}
	}
	return true
}

func statRepoRelNoFollow(repoDir *os.File, projectID, relPath string) FileStamp {
	stamp := FileStamp{ProjectID: projectID, RelPath: relPath, Exists: false}
	parts := strings.Split(relPath, "/")
	curFD := int(repoDir.Fd())
	var openedDirs []*os.File
	defer func() {
		for i := len(openedDirs) - 1; i >= 0; i-- {
			_ = openedDirs[i].Close()
		}
	}()
	for _, dirSeg := range parts[:len(parts)-1] {
		fd, err := syscall.Openat(curFD, dirSeg, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			return stamp
		}
		f := os.NewFile(uintptr(fd), dirSeg)
		openedDirs = append(openedDirs, f)
		curFD = int(f.Fd())
	}
	fileName := parts[len(parts)-1]
	fd, err := syscall.Openat(curFD, fileName, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return stamp
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return stamp
	}
	stamp.Exists = true
	stamp.Dev = uint64(st.Dev)
	stamp.Ino = uint64(st.Ino)
	stamp.Size = st.Size
	stamp.MtimeNano = st.Mtim.Sec*1e9 + st.Mtim.Nsec
	stamp.CtimeNano = st.Ctim.Sec*1e9 + st.Ctim.Nsec
	return stamp
}

func rankDocuments(docs []Document, query, kindFilter string) []Hit {
	lowerQuery := strings.ToLower(query)
	tokens := strings.Fields(lowerQuery)

	var hits []Hit
	for _, d := range docs {
		if kindFilter != "" && d.Kind != kindFilter {
			continue
		}
		score, matchType := scoreDocument(d, lowerQuery, tokens)
		if score == 0 {
			continue
		}
		hits = append(hits, Hit{
			Kind:           d.Kind,
			Scope:          d.Scope,
			ID:             d.ID,
			ProjectID:      d.ProjectID,
			RootID:         d.RootID,
			Title:          d.Title,
			Subtitle:       d.Subtitle,
			Classification: d.Classification,
			RelPath:        d.RelPath,
			Line:           d.Line,
			Done:           d.Done,
			Section:        d.Section,
			Tool:           d.Tool,
			Surface:        d.Surface,
			AllowedAgents:  append([]string(nil), d.AllowedAgents...),
			MatchType:      matchType,
			Score:          score,
		})
	}

	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		if hits[i].Scope != hits[j].Scope {
			return hits[i].Scope == project.ScopePersonal
		}
		if hits[i].Kind != hits[j].Kind {
			return hits[i].Kind < hits[j].Kind
		}
		if hits[i].ProjectID != hits[j].ProjectID {
			return hits[i].ProjectID < hits[j].ProjectID
		}
		if hits[i].ID != hits[j].ID {
			return hits[i].ID < hits[j].ID
		}
		return hits[i].Line < hits[j].Line
	})
	return hits
}

func scoreDocument(d Document, lowerQuery string, tokens []string) (int, string) {
	lowerTitle := strings.ToLower(d.Title)
	if lowerTitle == lowerQuery {
		return scoreExact, "exact"
	}
	for _, key := range d.ExactKeys {
		if strings.ToLower(key) == lowerQuery {
			return scoreExact, "exact"
		}
	}

	if strings.HasPrefix(lowerTitle, lowerQuery) {
		return scorePrefix, "prefix"
	}
	for _, key := range d.ExactKeys {
		if strings.HasPrefix(strings.ToLower(key), lowerQuery) {
			return scorePrefix, "prefix"
		}
	}

	lowerHaystack := strings.ToLower(d.SearchText)
	if len(tokens) > 1 {
		allPresent := true
		for _, tok := range tokens {
			if !strings.Contains(lowerHaystack, tok) {
				allPresent = false
				break
			}
		}
		if allPresent {
			return scoreMultiToken, "tokens"
		}
	}

	if strings.Contains(lowerHaystack, lowerQuery) {
		return scoreSubstring, "substring"
	}
	return 0, ""
}

func compactStrings(values ...string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// IsInvalidInput reports whether err wraps project.ErrInvalidInput.
func IsInvalidInput(err error) bool {
	return errors.Is(err, project.ErrInvalidInput)
}
