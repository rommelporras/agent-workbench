package analytics

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/project"
)

const usageRootsFileName = "usage-roots.json"

// Service manages allowlisted usage-log roots and computes offline numeric/categorical rollups.
type Service struct {
	store              *project.Store
	now                func() time.Time
	beforeReverifyHook func()
}

// NewService constructs a read-only analytics service backed by store.
func NewService(store *project.Store) (*Service, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: store is required", project.ErrInvalidInput)
	}
	return &Service{
		store: store,
		now:   func() time.Time { return time.Now().UTC() },
	}, nil
}

// AddRoot registers a local tool-log directory for offline analytics in one scope.
func (s *Service) AddRoot(input AddRootInput) (UsageRoot, error) {
	if !project.ValidScope(input.Scope) {
		return UsageRoot{}, fmt.Errorf("%w: invalid scope %q", project.ErrInvalidInput, input.Scope)
	}
	if !ValidTool(input.Tool) {
		return UsageRoot{}, fmt.Errorf("%w: unsupported tool %q", project.ErrInvalidInput, input.Tool)
	}
	rawPath := strings.TrimSpace(input.Path)
	if rawPath == "" {
		return UsageRoot{}, fmt.Errorf("%w: path is required", project.ErrInvalidInput)
	}
	absPath, err := filepath.Abs(rawPath)
	if err != nil {
		return UsageRoot{}, fmt.Errorf("%w: invalid path %q: %v", project.ErrInvalidInput, rawPath, err)
	}
	dirF, err := project.OpenAbsDirChainNoFollow(absPath)
	if err != nil {
		return UsageRoot{}, fmt.Errorf("%w: %v", project.ErrInvalidInput, err)
	}
	var st syscall.Stat_t
	fstatErr := syscall.Fstat(int(dirF.Fd()), &st)
	_ = dirF.Close()
	if fstatErr != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return UsageRoot{}, fmt.Errorf("%w: path must be a real directory", project.ErrInvalidInput)
	}
	resolved := filepath.Clean(absPath)
	if err := s.store.CheckStateNotInsidePaths(resolved); err != nil {
		return UsageRoot{}, err
	}

	label := strings.TrimSpace(input.Label)
	if len(label) > 64 {
		return UsageRoot{}, fmt.Errorf("%w: label exceeds 64 bytes", project.ErrInvalidInput)
	}

	var created UsageRoot
	err = s.store.WithBothScopesWriteLock(func(scopeDirs map[project.Scope]*os.File) error {
		targetReg, err := project.EnsurePrivateDirAt(int(scopeDirs[input.Scope].Fd()), "registry")
		if err != nil {
			return err
		}
		defer targetReg.Close()

		otherScope := project.OtherScope(input.Scope)
		otherReg, otherExists, err := project.OpenDirAtReadOnly(int(scopeDirs[otherScope].Fd()), "registry")
		if err != nil {
			return err
		}
		if otherExists {
			defer otherReg.Close()
			otherRoots, err := readUsageRootsAt(otherReg, otherScope)
			if err != nil {
				return err
			}
			for _, existing := range otherRoots.Roots {
				if project.PathsOverlap(existing.ResolvedPath, resolved) {
					return fmt.Errorf("%w: usage root %s overlaps %s in %s scope", project.ErrCrossScopeConflict, resolved, existing.ResolvedPath, otherScope)
				}
			}
			otherProjects, err := s.store.ListProjectsInScopeLocked(scopeDirs[otherScope], otherScope)
			if err != nil {
				return err
			}
			for _, p := range otherProjects {
				if project.PathsOverlap(p.RepoPath, resolved) || project.PathsOverlap(p.GitCommonDir, resolved) {
					return fmt.Errorf("%w: usage root %s overlaps project %s in %s scope", project.ErrCrossScopeConflict, resolved, p.RepoPath, otherScope)
				}
			}
			otherConfigs, err := s.store.ListConfigRootsInScopeLocked(scopeDirs[otherScope], otherScope)
			if err != nil {
				return err
			}
			for _, c := range otherConfigs {
				if project.PathsOverlap(c.ExpectedResolvedPath, resolved) || project.PathsOverlap(c.LogicalPath, resolved) {
					return fmt.Errorf("%w: usage root %s overlaps config root %s in %s scope", project.ErrCrossScopeConflict, resolved, c.ExpectedResolvedPath, otherScope)
				}
			}
		}

		storeData, err := readUsageRootsAt(targetReg, input.Scope)
		if err != nil {
			return err
		}
		for _, existing := range storeData.Roots {
			if existing.Tool == input.Tool && existing.ResolvedPath == resolved {
				return fmt.Errorf("%w: usage root (%s, %s) already registered", project.ErrConflict, input.Tool, resolved)
			}
			if !existing.Disabled && project.PathsOverlap(existing.ResolvedPath, resolved) {
				return fmt.Errorf("%w: usage root %s overlaps active root %s (%s)", project.ErrConflict, resolved, existing.ID, existing.ResolvedPath)
			}
		}

		id, err := project.NewOpaqueID("use_")
		if err != nil {
			return err
		}
		now := s.now().UTC()
		created = UsageRoot{
			SchemaVersion:        SchemaVersion,
			ID:                   id,
			Scope:                input.Scope,
			Tool:                 input.Tool,
			Label:                label,
			ResolvedPath:         resolved,
			RegistrationRevision: 1,
			CreatedAt:            now,
			UpdatedAt:            now,
		}
		storeData.Roots = append(storeData.Roots, created)
		return project.WriteJSONAtomicAt(targetReg, usageRootsFileName, storeData)
	})
	if err != nil {
		return UsageRoot{}, err
	}
	return created, nil
}

// ListRoots returns registered usage roots across allowedScopes.
func (s *Service) ListRoots(allowedScopes ...project.Scope) ([]UsageRoot, error) {
	selected, err := project.NormalizeScopeList(allowedScopes)
	if err != nil {
		return nil, err
	}
	out := []UsageRoot{}
	for _, sc := range selected {
		err := s.store.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				return nil
			}
			regDir, regExists, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), "registry")
			if err != nil {
				return err
			}
			if !regExists {
				return nil
			}
			defer regDir.Close()
			st, err := readUsageRootsAt(regDir, sc)
			if err != nil {
				return err
			}
			out = append(out, st.Roots...)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Scope != out[j].Scope {
			return out[i].Scope == project.ScopePersonal
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// DisableRoot marks a registered usage root disabled without deleting historical registration metadata.
func (s *Service) DisableRoot(id string) (UsageRoot, error) {
	if !IsValidRootID(id) {
		return UsageRoot{}, fmt.Errorf("%w: invalid usage root id %q", project.ErrInvalidInput, id)
	}
	for _, sc := range project.AllScopes() {
		var updated UsageRoot
		var found bool
		err := s.store.WithScopeWriteLock(sc, func(scopeDir *os.File) error {
			regDir, exists, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), "registry")
			if err != nil {
				return err
			}
			if !exists {
				return nil
			}
			defer regDir.Close()
			st, err := readUsageRootsAt(regDir, sc)
			if err != nil {
				return err
			}
			for i := range st.Roots {
				if st.Roots[i].ID == id {
					st.Roots[i].Disabled = true
					st.Roots[i].RegistrationRevision++
					st.Roots[i].UpdatedAt = s.now().UTC()
					updated = st.Roots[i]
					found = true
					return project.WriteJSONAtomicAt(regDir, usageRootsFileName, st)
				}
			}
			return nil
		})
		if err != nil {
			return UsageRoot{}, err
		}
		if found {
			return updated, nil
		}
	}
	return UsageRoot{}, fmt.Errorf("%w: usage root %s", project.ErrNotFound, id)
}

// Summarize aggregates offline usage statistics across permitted scopes.
func (s *Service) Summarize(opts QueryOptions, allowedScopes ...project.Scope) (Report, error) {
	days := opts.Days
	if days == 0 {
		days = DefaultDays
	}
	if days < 1 || days > MaxDays {
		return Report{}, fmt.Errorf("%w: days must be between 1 and %d", project.ErrInvalidInput, MaxDays)
	}
	selected, err := project.NormalizeScopeList(allowedScopes)
	if err != nil {
		return Report{}, err
	}

	now := s.now().UTC()
	cutoff := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -(days - 1))

	type toolAgg struct {
		usage    ToolUsage
		models   map[string]struct{}
		sessions map[string]struct{}
	}
	toolMap := make(map[string]*toolAgg)
	dayMap := make(map[string]*DayUsage)
	globalSessions := make(map[string]struct{})

	rep := Report{
		GeneratedAt: now,
		Scopes:      selected,
		Days:        days,
		ByTool:      []ToolUsage{},
		ByDay:       []DayUsage{},
		Roots:       []RootSummary{},
	}

	for _, sc := range selected {
		var roots []UsageRoot
		err := s.store.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				return nil
			}
			regDir, regExists, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), "registry")
			if err != nil {
				return err
			}
			if !regExists {
				return nil
			}
			defer regDir.Close()
			st, err := readUsageRootsAt(regDir, sc)
			if err != nil {
				return err
			}
			roots = st.Roots
			return nil
		})
		if err != nil {
			return Report{}, err
		}
		if len(roots) == 0 {
			continue
		}

		// Scan filesystem roots outside the scope read lock so slow logs never starve writers.
		// Reuse complete per-file scan results across overlapping roots without double-charging
		// per-root file/byte caps, while still attributing counts only after registration re-verification.
		scanCache := make(map[scanCacheKey]cachedFileScan)
		scanned := make([]rootScanResult, 0, len(roots))
		for _, r := range roots {
			scanned = append(scanned, scanUsageRoot(r, cutoff, scanCache))
		}
		if s.beforeReverifyHook != nil {
			s.beforeReverifyHook()
		}

		// Re-verify root revisions under a brief follow-up read lock.
		currentByID := make(map[string]UsageRoot, len(roots))
		err = s.store.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				return nil
			}
			regDir, regExists, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), "registry")
			if err != nil {
				return err
			}
			if !regExists {
				return nil
			}
			defer regDir.Close()
			st, err := readUsageRootsAt(regDir, sc)
			if err != nil {
				return err
			}
			for _, r := range st.Roots {
				currentByID[r.ID] = r
			}
			return nil
		})
		if err != nil {
			return Report{}, err
		}

		claimedFiles := make(map[fileKey]bool)
		for i, r := range roots {
			cur, ok := currentByID[r.ID]
			if !ok {
				continue
			}
			sr := scanned[i]
			if cur.RegistrationRevision != r.RegistrationRevision || cur.ResolvedPath != r.ResolvedPath || cur.Disabled != r.Disabled {
				sr = rootScanResult{
					summary: RootSummary{
						RootID:     cur.ID,
						Scope:      cur.Scope,
						Tool:       cur.Tool,
						Label:      cur.Label,
						Disabled:   cur.Disabled,
						Accessible: !cur.Disabled,
						Warning:    "root_changed",
					},
					sessions: map[string]struct{}{},
				}
			} else if !cur.Disabled {
				claimedCount := 0
				for _, fsr := range sr.files {
					if claimedFiles[fsr.key] {
						continue
					}
					claimedFiles[fsr.key] = true
					claimedCount++
					sr.summary.MalformedLines += fsr.malformedLines
					sr.summary.Requests += fsr.requests
					sr.summary.InputTokens += fsr.inputTokens
					sr.summary.OutputTokens += fsr.outputTokens
					sr.summary.CacheReadTokens += fsr.cacheReadTokens
					sr.summary.CacheWriteTokens += fsr.cacheWriteTokens
					for sk := range fsr.sessions {
						sr.sessions[sk] = struct{}{}
					}
					sr.events = append(sr.events, fsr.events...)
				}
				sr.summary.FilesScanned = claimedCount
			}

			rep.Roots = append(rep.Roots, sr.summary)
			rep.Summary.RootCount++
			if !sr.summary.Disabled {
				rep.Summary.ActiveRootCount++
			}
			rep.Summary.FilesScanned += sr.summary.FilesScanned
			rep.Summary.FilesSkipped += sr.summary.FilesSkipped
			rep.Summary.MalformedLines += sr.summary.MalformedLines
			if sr.summary.Truncated {
				rep.Summary.Truncated = true
			}
			rep.Summary.Requests += sr.summary.Requests
			rep.Summary.InputTokens += sr.summary.InputTokens
			rep.Summary.OutputTokens += sr.summary.OutputTokens
			rep.Summary.CacheReadTokens += sr.summary.CacheReadTokens
			rep.Summary.CacheWriteTokens += sr.summary.CacheWriteTokens

			ta, exists := toolMap[sr.summary.Tool]
			if !exists {
				ta = &toolAgg{
					usage:    ToolUsage{Tool: sr.summary.Tool},
					models:   make(map[string]struct{}),
					sessions: make(map[string]struct{}),
				}
				toolMap[sr.summary.Tool] = ta
			}
			for sk := range sr.sessions {
				globalSessions[sr.summary.Tool+":"+sk] = struct{}{}
				ta.sessions[sk] = struct{}{}
			}
			for _, ev := range sr.events {
				ta.usage.Requests++
				ta.usage.InputTokens += ev.input
				ta.usage.OutputTokens += ev.output
				ta.usage.CacheReadTokens += ev.cacheRead
				ta.usage.CacheWriteTokens += ev.cacheWrite
				if ev.model != "" {
					ta.models[ev.model] = struct{}{}
				}

				da, dexists := dayMap[ev.day]
				if !dexists {
					da = &DayUsage{Date: ev.day}
					dayMap[ev.day] = da
				}
				da.Requests++
				da.InputTokens += ev.input
				da.OutputTokens += ev.output
				da.CacheReadTokens += ev.cacheRead
				da.CacheWriteTokens += ev.cacheWrite
			}
		}
	}

	rep.Summary.Sessions = len(globalSessions)
	for _, ta := range toolMap {
		ta.usage.Models = sortedKeys(ta.models)
		ta.usage.Sessions = len(ta.sessions)
		rep.ByTool = append(rep.ByTool, ta.usage)
	}
	sort.Slice(rep.ByTool, func(i, j int) bool {
		return rep.ByTool[i].Tool < rep.ByTool[j].Tool
	})
	for _, da := range dayMap {
		rep.ByDay = append(rep.ByDay, *da)
	}
	sort.Slice(rep.ByDay, func(i, j int) bool {
		return rep.ByDay[i].Date > rep.ByDay[j].Date
	})
	return rep, nil
}

func readUsageRootsAt(regDir *os.File, expectedScope project.Scope) (UsageRootStore, error) {
	return project.ReadJSONFileAt(
		regDir,
		usageRootsFileName,
		UsageRootStore{SchemaVersion: SchemaVersion, Roots: []UsageRoot{}},
		func(st UsageRootStore) error {
			if st.SchemaVersion != SchemaVersion {
				return fmt.Errorf("%w: usage-roots schema_version=%d", project.ErrUnsupportedSchema, st.SchemaVersion)
			}
			for _, r := range st.Roots {
				if r.SchemaVersion != SchemaVersion || !IsValidRootID(r.ID) || !ValidTool(r.Tool) || r.ResolvedPath == "" {
					return fmt.Errorf("%w: invalid usage root record", project.ErrUnsupportedSchema)
				}
				if r.Scope != expectedScope {
					return fmt.Errorf("%w: usage root %s scope=%s", project.ErrCrossScopeConflict, r.ID, r.Scope)
				}
			}
			return nil
		},
	)
}
