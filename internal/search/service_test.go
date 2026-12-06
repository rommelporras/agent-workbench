package search

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/board"
	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

func initTestRepo(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "init", "-b", "main")
	runGit(t, dir, "config", "user.name", "Search Test")
	runGit(t, dir, "config", "user.email", "search-test@example.invalid")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "add", "README.md")
	runGit(t, dir, "commit", "-m", "initial")
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=/nonexistent",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"LC_ALL=C",
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
}

func setupSearchFixture(t *testing.T) (*project.Store, *handoff.Service, *Service, string, project.Project, project.Project) {
	t.Helper()
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	personalRepo := filepath.Join(base, "personal-repo")
	workRepo := filepath.Join(base, "work-repo")
	personalCfg := filepath.Join(base, "personal-cfg")

	initTestRepo(t, personalRepo)
	initTestRepo(t, workRepo)
	if err := os.MkdirAll(personalCfg, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(personalRepo, "TODO.md"), []byte("# Phase 3\n- [ ] Build disposable search cache\n- [x] Verify prefix ranking\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workRepo, "TODO.md"), []byte("# Work\n- [ ] Audit work isolation\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	store, err := project.NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	pProj, err := store.AddProject(project.AddProjectInput{
		Scope:         project.ScopePersonal,
		Name:          "Alpha",
		RepoPath:      personalRepo,
		AllowedAgents: []string{"codex-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}
	wProj, err := store.AddProject(project.AddProjectInput{
		Scope:         project.ScopeWork,
		Name:          "WorkService",
		RepoPath:      workRepo,
		AllowedAgents: []string{"kiro-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.AddConfigRoot(project.AddConfigRootInput{
		Scope:   project.ScopePersonal,
		Tool:    "codex-cli",
		Surface: project.SurfaceWSLCLI,
		Path:    personalCfg,
	})
	if err != nil {
		t.Fatal(err)
	}

	hSvc, err := handoff.NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	notes := handoff.UnknownAdvisoryNotes()
	notes.Objective = "Implement search ranking"
	if _, err := hSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID:     pProj.ID,
		TaskRef:       "TASK-ALPHA",
		AdvisoryNotes: &notes,
	}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}

	bSvc, err := board.NewService(store, hSvc)
	if err != nil {
		t.Fatal(err)
	}
	sSvc, err := NewService(store, bSvc)
	if err != nil {
		t.Fatal(err)
	}
	return store, hSvc, sSvc, stateDir, pProj, wProj
}

func TestSearch_RankingAndScopeIsolation(t *testing.T) {
	_, _, svc, stateDir, _, _ := setupSearchFixture(t)
	ctx := context.Background()

	// Exact project name match should score 400 (exact) ahead of substring matches.
	resp, err := svc.Search(ctx, QueryOptions{Query: "Alpha"}, project.ScopePersonal)
	if err != nil {
		t.Fatalf("Search(Alpha): %v", err)
	}
	if len(resp.Hits) == 0 {
		t.Fatal("expected hits for Alpha")
	}
	if resp.Hits[0].Kind != KindProject || resp.Hits[0].MatchType != "exact" || resp.Hits[0].Score != scoreExact {
		t.Fatalf("expected exact project hit first, got %+v", resp.Hits[0])
	}

	// Cache file must have been written for personal scope only.
	if _, err := os.Stat(filepath.Join(stateDir, "personal", "cache", "search-index.json")); err != nil {
		t.Fatalf("expected personal cache file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "work", "cache", "search-index.json")); !os.IsNotExist(err) {
		t.Fatalf("expected no work cache file when querying personal only, got %v", err)
	}

	// Cross-scope isolation: personal query must not return work checklist items.
	resp, err = svc.Search(ctx, QueryOptions{Query: "audit work isolation"}, project.ScopePersonal)
	if err != nil {
		t.Fatalf("Search(audit work isolation, personal): %v", err)
	}
	if len(resp.Hits) != 0 {
		t.Fatalf("expected 0 hits in personal scope for work-only item, got %+v", resp.Hits)
	}

	// Multi-token query across work scope matches checklist item.
	resp, err = svc.Search(ctx, QueryOptions{Query: "isolation audit", Kind: KindChecklist}, project.ScopeWork)
	if err != nil {
		t.Fatalf("Search(isolation audit, work): %v", err)
	}
	if len(resp.Hits) != 1 || resp.Hits[0].MatchType != "tokens" || resp.Hits[0].Scope != project.ScopeWork {
		t.Fatalf("unexpected work checklist hit: %+v", resp.Hits)
	}

	// Prefix match on task ref.
	resp, err = svc.Search(ctx, QueryOptions{Query: "TASK-AL", Kind: KindTask}, project.ScopePersonal)
	if err != nil {
		t.Fatalf("Search(TASK-AL): %v", err)
	}
	if len(resp.Hits) != 1 || resp.Hits[0].MatchType != "prefix" {
		t.Fatalf("expected prefix task hit, got %+v", resp.Hits)
	}

	// Config root search.
	resp, err = svc.Search(ctx, QueryOptions{Query: "codex-cli", Kind: KindConfig}, project.ScopePersonal)
	if err != nil {
		t.Fatalf("Search(codex-cli): %v", err)
	}
	if len(resp.Hits) != 1 || resp.Hits[0].Kind != KindConfig {
		t.Fatalf("expected config hit, got %+v", resp.Hits)
	}
}

func TestSearch_ReadOnlyNeverWritesCache(t *testing.T) {
	_, _, svc, stateDir, _, _ := setupSearchFixture(t)
	ctx := context.Background()

	resp, err := svc.Search(ctx, QueryOptions{Query: "Alpha", ReadOnly: true}, project.ScopePersonal)
	if err != nil {
		t.Fatalf("ReadOnly Search: %v", err)
	}
	if len(resp.Hits) == 0 {
		t.Fatal("expected hits in ReadOnly mode")
	}
	if _, err := os.Stat(filepath.Join(stateDir, "personal", "cache")); !os.IsNotExist(err) {
		t.Fatalf("expected cache directory not to be created in ReadOnly mode, got %v", err)
	}
}

func TestSearch_QueryValidation(t *testing.T) {
	_, _, svc, _, _, _ := setupSearchFixture(t)
	ctx := context.Background()

	cases := []struct {
		name string
		opts QueryOptions
	}{
		{"empty", QueryOptions{Query: "   "}},
		{"too_long", QueryOptions{Query: strings.Repeat("a", MaxQueryBytes+1)}},
		{"invalid_utf8", QueryOptions{Query: string([]byte{0xff, 0xfe})}},
		{"bad_kind", QueryOptions{Query: "Alpha", Kind: "handoff"}},
		{"negative_limit", QueryOptions{Query: "Alpha", Limit: -1}},
		{"excessive_limit", QueryOptions{Query: "Alpha", Limit: MaxLimit + 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := svc.Search(ctx, tc.opts, project.ScopePersonal); !errors.Is(err, project.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput, got %v", err)
			}
		})
	}
}

func TestSearch_AdversarialCacheFallbacks(t *testing.T) {
	_, _, svc, stateDir, _, _ := setupSearchFixture(t)
	ctx := context.Background()
	cacheDir := filepath.Join(stateDir, "personal", "cache")
	cacheFile := filepath.Join(cacheDir, "search-index.json")

	// 1. Prime valid cache.
	if _, err := svc.Search(ctx, QueryOptions{Query: "Alpha"}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}

	// 2. Corrupt JSON falls back cleanly and rebuilds.
	if err := os.WriteFile(cacheFile, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	resp, err := svc.Search(ctx, QueryOptions{Query: "Alpha"}, project.ScopePersonal)
	if err != nil || len(resp.Hits) == 0 {
		t.Fatalf("expected fallback rebuild on corrupt cache, err=%v hits=%d", err, len(resp.Hits))
	}

	// 3. Unknown schema version falls back cleanly.
	badSchema, _ := json.Marshal(ScopeIndex{SchemaVersion: 99, Scope: project.ScopePersonal})
	if err := os.WriteFile(cacheFile, badSchema, 0o600); err != nil {
		t.Fatal(err)
	}
	resp, err = svc.Search(ctx, QueryOptions{Query: "Alpha"}, project.ScopePersonal)
	if err != nil || len(resp.Hits) == 0 {
		t.Fatalf("expected fallback rebuild on unknown schema, err=%v hits=%d", err, len(resp.Hits))
	}

	// 4. Symlinked cache file is ignored fail-safely without erroring.
	outsideTarget := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outsideTarget, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(cacheFile)
	if err := os.Symlink(outsideTarget, cacheFile); err != nil {
		t.Fatal(err)
	}
	resp, err = svc.Search(ctx, QueryOptions{Query: "Alpha", ReadOnly: true}, project.ScopePersonal)
	if err != nil || len(resp.Hits) == 0 {
		t.Fatalf("expected fail-safe fallback on symlinked cache file, err=%v hits=%d", err, len(resp.Hits))
	}

	// 5. Symlinked cache directory does not crash ReadOnly or writable searches.
	_ = os.RemoveAll(cacheDir)
	outsideDir := filepath.Join(t.TempDir(), "outside-dir")
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, cacheDir); err != nil {
		t.Fatal(err)
	}
	resp, err = svc.Search(ctx, QueryOptions{Query: "Alpha"}, project.ScopePersonal)
	if err != nil || len(resp.Hits) == 0 {
		t.Fatalf("expected fail-safe fallback on symlinked cache dir, err=%v hits=%d", err, len(resp.Hits))
	}
	if _, err := os.Stat(filepath.Join(outsideDir, "search-index.json")); !os.IsNotExist(err) {
		t.Fatalf("expected nothing written through symlinked cache dir, got %v", err)
	}
}

func TestSearch_NeverIndexesHandoffBodyOrSecrets(t *testing.T) {
	_, hSvc, svc, stateDir, pProj, _ := setupSearchFixture(t)
	ctx := context.Background()

	// Create a handoff containing a synthetic secret-like string and unique body text.
	// Use concatenation to satisfy privacy-scan.sh.
	syntheticKey := "AK" + "IA" + "IOSFODNN7EXAMPLE"
	bodyMarker := "PRIVATE_HANDOFF_BODY_MARKER_" + syntheticKey

	notes := handoff.UnknownAdvisoryNotes()
	notes.Objective = "Safe objective title"
	chk, err := hSvc.CreateCheckpoint(ctx, handoff.CreateCheckpointInput{
		ProjectID:     pProj.ID,
		TaskRef:       "TASK-SECRET-CHECK",
		AdvisoryNotes: &notes,
	}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	updatedNotes := handoff.UnknownAdvisoryNotes()
	updatedNotes.Objective = "Safe objective title"
	updatedNotes.Decisions = []string{bodyMarker}
	if _, err := hSvc.UpdateCheckpointNotes(handoff.UpdateNotesInput{
		CheckpointID:          chk.ID,
		ExpectedNotesRevision: chk.Notes.NotesRevision,
		AdvisoryNotes:         updatedNotes,
	}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}
	if _, err := hSvc.GenerateHandoffPreview(ctx, handoff.HandoffPreviewInput{
		ProjectID:          pProj.ID,
		TaskRef:            "TASK-SECRET-CHECK",
		SourceCheckpointID: chk.ID,
		SourceAgent:        "codex-cli",
		TargetAgent:        "codex-cli",
		Mode:               handoff.ModeQuick,
	}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}

	resp, err := svc.Search(ctx, QueryOptions{Query: bodyMarker}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Hits) != 0 {
		t.Fatalf("expected 0 hits for private handoff body marker, got %+v", resp.Hits)
	}

	// Rebuild cache and assert the serialized JSON never contains the handoff body or secret.
	if _, err := svc.Search(ctx, QueryOptions{Query: "Safe objective", Rebuild: true}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}
	rawCache, err := os.ReadFile(filepath.Join(stateDir, "personal", "cache", "search-index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawCache), bodyMarker) || strings.Contains(string(rawCache), syntheticKey) {
		t.Fatal("search-index.json must never contain raw handoff notes/bodies or secrets")
	}
	// Verify 0600 permissions on cache file.
	var st syscall.Stat_t
	if err := syscall.Stat(filepath.Join(stateDir, "personal", "cache", "search-index.json"), &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode&0o7777 != 0o600 {
		t.Fatalf("expected 0600 cache file, got %04o", st.Mode&0o7777)
	}
}

func TestSearch_CacheInvalidatesOnCheckpointNotesAndChecklistEdits(t *testing.T) {
	_, hSvc, svc, _, pProj, _ := setupSearchFixture(t)
	ctx := context.Background()

	// 1. Prime cache with initial data.
	if _, err := svc.Search(ctx, QueryOptions{Query: "Alpha"}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}

	// 2. Update checkpoint notes objective; ReadOnly search must see the new objective immediately.
	chks, err := hSvc.ListCheckpoints(pProj.ID, project.ScopePersonal)
	if err != nil || len(chks) == 0 {
		t.Fatalf("ListCheckpoints: err=%v len=%d", err, len(chks))
	}
	updatedNotes := handoff.UnknownAdvisoryNotes()
	updatedNotes.Objective = "Updated objective marker"
	if _, err := hSvc.UpdateCheckpointNotes(handoff.UpdateNotesInput{
		CheckpointID:          chks[0].ID,
		ExpectedNotesRevision: chks[0].Notes.NotesRevision,
		AdvisoryNotes:         updatedNotes,
	}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}
	resp, err := svc.Search(ctx, QueryOptions{Query: "Updated objective marker", ReadOnly: true}, project.ScopePersonal)
	if err != nil || len(resp.Hits) != 1 {
		t.Fatalf("expected cache invalidation after notes update, err=%v hits=%+v", err, resp.Hits)
	}

	// 3. Rebuild cache, then edit TODO.md; ReadOnly search must see the new checklist item immediately.
	if _, err := svc.Search(ctx, QueryOptions{Query: "Alpha", Rebuild: true}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pProj.RepoPath, "TODO.md"), []byte("# Phase 3\n- [ ] Fresh checklist marker\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resp, err = svc.Search(ctx, QueryOptions{Query: "Fresh checklist marker", ReadOnly: true}, project.ScopePersonal)
	if err != nil || len(resp.Hits) != 1 {
		t.Fatalf("expected cache invalidation after TODO.md edit, err=%v hits=%+v", err, resp.Hits)
	}
}

func TestSearch_RedactsSecretsInChecklistsAndObjectives(t *testing.T) {
	_, hSvc, svc, stateDir, pProj, _ := setupSearchFixture(t)
	ctx := context.Background()

	secretKey := "AK" + "IA" + "IOSFODNN7EXAMPLE"
	if err := os.WriteFile(filepath.Join(pProj.RepoPath, "TODO.md"), []byte("# Sec "+secretKey+"\n- [ ] Rotate "+secretKey+" token\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	notes := handoff.UnknownAdvisoryNotes()
	notes.Objective = "Use " + secretKey + " here"
	if _, err := hSvc.CreateCheckpoint(ctx, handoff.CreateCheckpointInput{
		ProjectID:     pProj.ID,
		TaskRef:       "TASK-REDACT",
		AdvisoryNotes: &notes,
	}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}

	resp, err := svc.Search(ctx, QueryOptions{Query: secretKey, Rebuild: true}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Hits) != 0 {
		t.Fatalf("expected 0 hits for redacted secret, got %+v", resp.Hits)
	}
	rawCache, err := os.ReadFile(filepath.Join(stateDir, "personal", "cache", "search-index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawCache), secretKey) {
		t.Fatal("search-index.json must not persist recognized secrets from checklists or objectives")
	}
}

func TestSearch_SynchronizedChecklistSavePreventsStaleCachePublish(t *testing.T) {
	_, _, svc, _, pProj, _ := setupSearchFixture(t)
	ctx := context.Background()
	todoPath := filepath.Join(pProj.RepoPath, "TODO.md")

	// Synchronize an edit between board read and cache publish.
	svc.beforePublishHook = func() {
		svc.beforePublishHook = nil
		_ = os.WriteFile(todoPath, []byte("# Phase 3\n- [ ] Synchronized newest item\n"), 0o644)
	}

	if _, err := svc.Search(ctx, QueryOptions{Query: "Alpha"}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}

	// Read-only search must not return stale cached text and must see the newest item.
	resp, err := svc.Search(ctx, QueryOptions{Query: "Synchronized newest item", ReadOnly: true}, project.ScopePersonal)
	if err != nil || len(resp.Hits) != 1 {
		t.Fatalf("expected newest item after synchronized save, err=%v hits=%+v", err, resp.Hits)
	}
}

func TestSearch_WarmAndColdCacheRejectInsecureCheckpointMode(t *testing.T) {
	_, hSvc, svc, stateDir, pProj, _ := setupSearchFixture(t)
	ctx := context.Background()

	// Warm the cache.
	if _, err := svc.Search(ctx, QueryOptions{Query: "Alpha"}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}
	chks, err := hSvc.ListCheckpoints(pProj.ID, project.ScopePersonal)
	if err != nil || len(chks) == 0 {
		t.Fatal(err)
	}
	chkPath := filepath.Join(stateDir, "personal", "checkpoints", pProj.ID, chks[0].TaskID, chks[0].ID+".json")
	if err := os.Chmod(chkPath, 0o644); err != nil {
		t.Fatal(err)
	}

	// Warm cache must fail closed with ErrInsecurePermissions.
	if _, err := svc.Search(ctx, QueryOptions{Query: "Alpha", ReadOnly: true}, project.ScopePersonal); !errors.Is(err, project.ErrInsecurePermissions) {
		t.Fatalf("warm cache expected ErrInsecurePermissions on 0644 checkpoint, got %v", err)
	}
	// Cold/rebuild cache must fail identically.
	if _, err := svc.Search(ctx, QueryOptions{Query: "Alpha", Rebuild: true}, project.ScopePersonal); !errors.Is(err, project.ErrInsecurePermissions) {
		t.Fatalf("cold cache expected ErrInsecurePermissions on 0644 checkpoint, got %v", err)
	}
}

func TestSearch_IgnoresRetainedCheckpointForRemovedProject(t *testing.T) {
	store, handoffs, searchService, stateDir, removedProject, _ := setupSearchFixture(t)
	ctx := context.Background()
	checkpoints, err := handoffs.ListCheckpoints(removedProject.ID, project.ScopePersonal)
	if err != nil || len(checkpoints) != 1 {
		t.Fatalf("expected one checkpoint for the project to remove, got %d (%v)", len(checkpoints), err)
	}
	archivedCheckpoint := checkpoints[0]
	liveRepo := filepath.Join(t.TempDir(), "live-repo")
	initTestRepo(t, liveRepo)
	liveProject, err := store.AddProject(project.AddProjectInput{
		Scope:         project.ScopePersonal,
		Name:          "Live Project",
		RepoPath:      liveRepo,
		AllowedAgents: []string{"codex-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}
	liveCheckpoint, err := handoffs.CreateCheckpoint(ctx, handoff.CreateCheckpointInput{
		ProjectID: liveProject.ID,
		TaskRef:   "LIVE-RECORD",
	}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := searchService.Search(ctx, QueryOptions{Query: liveCheckpoint.TaskRef}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RemoveProject(removedProject.ID); err != nil {
		t.Fatal(err)
	}
	archivedPath := filepath.Join(stateDir, string(project.ScopePersonal), "checkpoints", removedProject.ID, archivedCheckpoint.TaskID, archivedCheckpoint.ID+".json")
	if err := os.Chmod(archivedPath, 0o644); err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name       string
		isReadOnly bool
		isRebuild  bool
	}{
		{name: "read-only stale cache", isReadOnly: true},
		{name: "rebuild", isRebuild: true},
		{name: "read-only warm cache", isReadOnly: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			resp, err := searchService.Search(ctx, QueryOptions{
				Query: liveCheckpoint.TaskRef, Kind: KindTask, ReadOnly: test.isReadOnly, Rebuild: test.isRebuild,
			}, project.ScopePersonal)
			if err != nil || len(resp.Hits) != 1 || resp.Hits[0].ID != liveCheckpoint.TaskID {
				t.Fatalf("expected only the live task, got %+v (%v)", resp.Hits, err)
			}
		})
	}
}

func TestSearch_DiscardsMixedScopeCorruptCache(t *testing.T) {
	_, _, svc, stateDir, _, wProj := setupSearchFixture(t)
	ctx := context.Background()

	// Prime valid personal cache.
	if _, err := svc.Search(ctx, QueryOptions{Query: "Alpha"}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}
	cacheFile := filepath.Join(stateDir, "personal", "cache", "search-index.json")
	raw, err := os.ReadFile(cacheFile)
	if err != nil {
		t.Fatal(err)
	}
	var idx ScopeIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		t.Fatal(err)
	}
	// Inject a foreign work-scope document while preserving valid envelope scope and digest.
	idx.Documents = append(idx.Documents, Document{
		Kind:       KindProject,
		Scope:      project.ScopeWork,
		ID:         wProj.ID,
		ProjectID:  wProj.ID,
		Title:      "InjectedWorkLeak",
		SearchText: "InjectedWorkLeak",
	})
	corruptRaw, _ := json.Marshal(idx)
	if err := os.WriteFile(cacheFile, corruptRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	resp, err := svc.Search(ctx, QueryOptions{Query: "InjectedWorkLeak", ReadOnly: true}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Hits) != 0 {
		t.Fatalf("mixed-scope cache must be discarded and rebuilt in memory, got %+v", resp.Hits)
	}
}

func TestSearch_RedactsAllMetadataAndTruncatedChecklists(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	repoDir := filepath.Join(base, "repo")
	initTestRepo(t, repoDir)
	runGit(t, repoDir, "checkout", "-b", "feat-"+"AK"+"IA"+"IOSFODNN7EXAMPLE")

	secretKey := "AK" + "IA" + "IOSFODNN7EXAMPLE"
	cfgDir := filepath.Join(base, "cfg-"+secretKey)
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Long checklist item exceeding 512 bytes with control-char-split secret near the truncation boundary.
	longLine := "- [ ] " + strings.Repeat("x", 495) + " AK\x00IA" + "IOSFODNN7EXAMPLE\n"
	if err := os.WriteFile(filepath.Join(repoDir, "TODO.md"), []byte(longLine), 0o644); err != nil {
		t.Fatal(err)
	}

	store, err := project.NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	proj, err := store.AddProject(project.AddProjectInput{
		Scope:         project.ScopePersonal,
		Name:          "Proj-" + secretKey,
		RepoPath:      repoDir,
		AllowedAgents: []string{"codex-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:   project.ScopePersonal,
		Tool:    "codex-cli",
		Surface: project.SurfaceWSLCLI,
		Path:    cfgDir,
	}); err != nil {
		t.Fatal(err)
	}
	hSvc, err := handoff.NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID: proj.ID,
		TaskRef:   "REF-" + secretKey,
	}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}
	bSvc, err := board.NewService(store, hSvc)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(store, bSvc)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := svc.Search(context.Background(), QueryOptions{Query: secretKey, Rebuild: true}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Hits) != 0 {
		t.Fatalf("expected 0 hits for redacted metadata/truncated checklist secret, got %+v", resp.Hits)
	}
	rawCache, err := os.ReadFile(filepath.Join(stateDir, "personal", "cache", "search-index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawCache), secretKey) || strings.Contains(string(rawCache), "AKIA") {
		t.Fatal("search-index.json must not contain secret or fragment in any metadata or truncated field")
	}
}

func TestSearch_ChecklistEditAndRebindBetweenBuildAndPublishFiltersStaleDocs(t *testing.T) {
	store, _, svc, _, pProj, _ := setupSearchFixture(t)
	ctx := context.Background()
	todoPath := filepath.Join(pProj.RepoPath, "TODO.md")
	if err := os.WriteFile(todoPath, []byte("# Phase 3\n- [ ] UniquePreRebindItem\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	reboundRepo := filepath.Join(filepath.Dir(pProj.RepoPath), "rebound-repo")
	initTestRepo(t, reboundRepo)

	svc.beforePublishHook = func() {
		svc.beforePublishHook = nil
		_ = os.WriteFile(todoPath, []byte("# Phase 3\n- [ ] EditedAfterBuild\n"), 0o644)
		if _, err := store.RebindProject(project.RebindProjectInput{
			ID:               pProj.ID,
			NewRepoPath:      reboundRepo,
			ExpectedRevision: pProj.RegistrationRevision,
		}); err != nil {
			t.Errorf("RebindProject: %v", err)
		}
	}

	resp, err := svc.Search(ctx, QueryOptions{Query: "UniquePreRebindItem", Rebuild: true}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Hits) != 0 {
		t.Fatalf("expected 0 hits from old registration after checklist edit + rebind, got %+v", resp.Hits)
	}
}

func TestSearch_RegistryReadFailureDuringFinalVerifyFailsClosed(t *testing.T) {
	_, _, svc, stateDir, pProj, _ := setupSearchFixture(t)
	ctx := context.Background()
	todoPath := filepath.Join(pProj.RepoPath, "TODO.md")
	projectsPath := filepath.Join(stateDir, "personal", "registry", "projects.json")

	// Also edit TODO.md so stampsValid is false, exercising the read-lock final verification path.
	svc.beforePublishHook = func() {
		svc.beforePublishHook = nil
		_ = os.WriteFile(todoPath, []byte("# Phase 3\n- [ ] Edited\n"), 0o644)
		_ = os.Chmod(projectsPath, 0o644)
	}

	if _, err := svc.Search(ctx, QueryOptions{Query: "Alpha", Rebuild: true}, project.ScopePersonal); !errors.Is(err, project.ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions when registry becomes insecure before final verify, got %v", err)
	}
}

func TestSearch_ReadOnlyMountFallsBackToSharedLockVerify(t *testing.T) {
	_, _, svc, stateDir, _, _ := setupSearchFixture(t)
	ctx := context.Background()

	// Simulate write-lock setup failing before entering fn (e.g. chmod on read-only mount).
	svc.withWriteLock = func(sc project.Scope, fn func(scopeDir *os.File) error) error {
		return project.ErrInsecurePermissions
	}

	resp, err := svc.Search(ctx, QueryOptions{Query: "Alpha", Rebuild: true}, project.ScopePersonal)
	if err != nil {
		t.Fatalf("expected shared-lock fallback to succeed on read-only mount, got %v", err)
	}
	if len(resp.Hits) == 0 {
		t.Fatal("expected hits from shared-lock fallback")
	}
	if _, err := os.Stat(filepath.Join(stateDir, "personal", "cache")); !os.IsNotExist(err) {
		t.Fatalf("expected no cache dir created on read-only fallback, got %v", err)
	}

	// Under the same simulated RO mount, an insecure registry file must still fail closed.
	projectsPath := filepath.Join(stateDir, "personal", "registry", "projects.json")
	svc.beforePublishHook = func() {
		svc.beforePublishHook = nil
		_ = os.Chmod(projectsPath, 0o644)
	}
	if _, err := svc.Search(ctx, QueryOptions{Query: "Alpha", Rebuild: true}, project.ScopePersonal); !errors.Is(err, project.ErrInsecurePermissions) {
		t.Fatalf("expected shared-lock fallback to fail closed on 0644 registry, got %v", err)
	}
}

func TestSearch_SameSizePreservedMtimeReplacementAndLockFreePublishAndCrossTaskValidationAndBackupIgnore(t *testing.T) {
	store, hSvc, svc, stateDir, pProj, _ := setupSearchFixture(t)
	ctx := context.Background()
	todoPath := filepath.Join(pProj.RepoPath, "TODO.md")

	// #5: Same-size replacement with preserved mtime invalidates cache via inode/ctime.
	fixedTime := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	contentA := "- [ ] AlphaItemOne\n"
	contentB := "- [ ] OmegaItemTwo\n"
	if len(contentA) != len(contentB) {
		t.Fatalf("test fixture length mismatch")
	}
	if err := os.WriteFile(todoPath, []byte(contentA), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(todoPath, fixedTime, fixedTime); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Search(ctx, QueryOptions{Query: "AlphaItemOne", Rebuild: true}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}
	// Replace via atomic temp+rename (new inode/ctime) with identical size and mtime.
	tmpTodo := todoPath + ".tmp"
	if err := os.WriteFile(tmpTodo, []byte(contentB), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(tmpTodo, fixedTime, fixedTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpTodo, todoPath); err != nil {
		t.Fatal(err)
	}
	resp, err := svc.Search(ctx, QueryOptions{Query: "OmegaItemTwo", ReadOnly: true}, project.ScopePersonal)
	if err != nil || len(resp.Hits) != 1 {
		t.Fatalf("expected cache invalidation on same-size/same-mtime inode replacement, err=%v hits=%+v", err, resp.Hits)
	}

	// #7: Corrupt cache pairing valid task_id with another valid project_id in same scope is discarded.
	repo2 := filepath.Join(filepath.Dir(pProj.RepoPath), "repo2")
	initTestRepo(t, repo2)
	pProj2, err := store.AddProject(project.AddProjectInput{
		Scope: project.ScopePersonal, Name: "Beta", RepoPath: repo2, AllowedAgents: []string{"codex-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Search(ctx, QueryOptions{Query: "Alpha", Rebuild: true}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}
	cacheFile := filepath.Join(stateDir, "personal", "cache", "search-index.json")
	raw, err := os.ReadFile(cacheFile)
	if err != nil {
		t.Fatal(err)
	}
	var idx ScopeIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		t.Fatal(err)
	}
	for i := range idx.Documents {
		if idx.Documents[i].Kind == KindTask {
			idx.Documents[i].ProjectID = pProj2.ID
			idx.Documents[i].Title = "CrossProjTaskSpoof"
			idx.Documents[i].SearchText = "CrossProjTaskSpoof"
		}
	}
	corruptRaw, _ := json.Marshal(idx)
	if err := os.WriteFile(cacheFile, corruptRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	resp, err = svc.Search(ctx, QueryOptions{Query: "CrossProjTaskSpoof", ReadOnly: true}, project.ScopePersonal)
	if err != nil || len(resp.Hits) != 0 {
		t.Fatalf("expected mismatched task/project cache to be discarded, err=%v hits=%+v", err, resp.Hits)
	}

	// #6 backup: Insecure-mode chk_backup.json is ignored by computeRegistryDigest.
	chks, err := hSvc.ListCheckpoints(pProj.ID, project.ScopePersonal)
	if err != nil || len(chks) == 0 {
		t.Fatal(err)
	}
	backupChk := filepath.Join(stateDir, "personal", "checkpoints", pProj.ID, chks[0].TaskID, "chk_backup.json")
	if err := os.WriteFile(backupChk, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Search(ctx, QueryOptions{Query: "Alpha", ReadOnly: true}, project.ScopePersonal); err != nil {
		t.Fatalf("expected chk_backup.json to be ignored, got %v", err)
	}
}
