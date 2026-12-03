package board

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

func initTestRepo(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "init", "-b", "main")
	runGit(t, dir, "config", "user.name", "Board Test")
	runGit(t, dir, "config", "user.email", "board-test@example.invalid")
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

func TestParseChecklistMarkdown_BoundsAndFences(t *testing.T) {
	md := strings.Join([]string{
		"# Roadmap",
		"- [ ] Top open item",
		"* [x] Top done item",
		"## Backend",
		"```markdown",
		"- [ ] Ignore inside backtick fence",
		"```",
		"~~~",
		"- [x] Ignore inside tilde fence",
		"~~~",
		"+ [X]   Extra   spaces\tand\x00control",
		"- [ ] ",
		"- [] not a checkbox",
		"- [y] invalid checkbox",
	}, "\n")

	doc := parseChecklistMarkdown("TODO.md", []byte(md), nil)
	if doc.Status != DocStatusOK {
		t.Fatalf("expected status ok, got %q", doc.Status)
	}
	if doc.OpenCount != 1 || doc.DoneCount != 2 || doc.TotalCount != 3 || doc.Truncated {
		t.Fatalf("unexpected counts: %+v", doc)
	}
	if len(doc.Items) != 3 {
		t.Fatalf("expected 3 items, got %d", len(doc.Items))
	}
	if doc.Items[0].Section != "Roadmap" || doc.Items[0].Done || doc.Items[0].Text != "Top open item" || doc.Items[0].Line != 2 {
		t.Fatalf("unexpected item[0]: %+v", doc.Items[0])
	}
	if doc.Items[2].Section != "Backend" || !doc.Items[2].Done || doc.Items[2].Text != "Extra spaces andcontrol" {
		t.Fatalf("unexpected item[2]: %+v", doc.Items[2])
	}
}

func TestParseChecklistMarkdown_ItemCapPreservesExactTotals(t *testing.T) {
	var buf bytes.Buffer
	for i := 0; i < MaxItemsPerDoc+25; i++ {
		if i%2 == 0 {
			fmt.Fprintf(&buf, "- [ ] open %d\n", i)
		} else {
			fmt.Fprintf(&buf, "- [x] done %d\n", i)
		}
	}
	doc := parseChecklistMarkdown("TASKS.md", buf.Bytes(), nil)
	if doc.Status != DocStatusOK {
		t.Fatalf("expected status ok, got %q", doc.Status)
	}
	if !doc.Truncated {
		t.Fatalf("expected truncated=true")
	}
	if len(doc.Items) != MaxItemsPerDoc {
		t.Fatalf("expected %d displayed items, got %d", MaxItemsPerDoc, len(doc.Items))
	}
	if doc.TotalCount != MaxItemsPerDoc+25 {
		t.Fatalf("expected total %d, got %d", MaxItemsPerDoc+25, doc.TotalCount)
	}
	if doc.OpenCount+doc.DoneCount != doc.TotalCount {
		t.Fatalf("open+done (%d+%d) != total (%d)", doc.OpenCount, doc.DoneCount, doc.TotalCount)
	}
}

func TestInspectProjectMarkdownDocs_BoundariesAndConfinement(t *testing.T) {
	base := t.TempDir()
	repoDir := filepath.Join(base, "repo")
	outsideDir := filepath.Join(base, "outside")
	if err := os.MkdirAll(filepath.Join(repoDir, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(outsideDir, "secret.md")
	if err := os.WriteFile(secretFile, []byte("- [ ] leaked\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Exact 256 KiB file succeeds.
	exactPrefix := "- [ ] exact-limit-ok\n"
	exactBody := exactPrefix + strings.Repeat("a", MaxMarkdownFileBytes-len(exactPrefix))
	if err := os.WriteFile(filepath.Join(repoDir, "TODO.md"), []byte(exactBody), 0o644); err != nil {
		t.Fatal(err)
	}

	// 256 KiB + 1 file fails closed as too_large.
	overBody := strings.Repeat("b", MaxMarkdownFileBytes+1)
	if err := os.WriteFile(filepath.Join(repoDir, "TASKS.md"), []byte(overBody), 0o644); err != nil {
		t.Fatal(err)
	}

	// Symlink file fails closed as symlink_blocked.
	if err := os.Symlink(secretFile, filepath.Join(repoDir, "docs", "TODO.md")); err != nil {
		t.Fatal(err)
	}

	// FIFO fails closed without blocking as non_regular_file.
	fifoPath := filepath.Join(repoDir, "docs", "TASKS.md")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}

	accessible, warning, docs, _ := inspectProjectMarkdownDocs(context.Background(), project.Project{RepoPath: repoDir}, false)
	if !accessible || warning != "" {
		t.Fatalf("expected accessible repo, got accessible=%v warning=%q", accessible, warning)
	}
	if len(docs) != 4 {
		t.Fatalf("expected 4 docs, got %d: %+v", len(docs), docs)
	}

	byPath := make(map[string]ChecklistDoc, len(docs))
	for _, d := range docs {
		byPath[d.RelPath] = d
	}

	if d := byPath["TODO.md"]; d.Status != DocStatusOK || d.OpenCount != 1 {
		t.Fatalf("expected exact 256 KiB TODO.md ok with 1 open item, got %+v", d)
	}
	if d := byPath["TASKS.md"]; d.Status != DocStatusTooLarge || d.Reason != "exceeds_256kib" || len(d.Items) != 0 {
		t.Fatalf("expected 256 KiB+1 TASKS.md too_large, got %+v", d)
	}
	if d := byPath["docs/TODO.md"]; d.Status != DocStatusSkipped || d.Reason != "symlink_blocked" || len(d.Items) != 0 {
		t.Fatalf("expected symlink docs/TODO.md blocked, got %+v", d)
	}
	if d := byPath["docs/TASKS.md"]; d.Status != DocStatusSkipped || d.Reason != "non_regular_file" || len(d.Items) != 0 {
		t.Fatalf("expected FIFO docs/TASKS.md blocked, got %+v", d)
	}

	// Invalid UTF-8 fails closed cleanly.
	if err := os.WriteFile(filepath.Join(repoDir, "TODO.md"), []byte{0xff, 0xfe, 0xfd}, 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, docs2, _ := inspectProjectMarkdownDocs(context.Background(), project.Project{RepoPath: repoDir}, false)
	if docs2[0].Status != DocStatusInvalidUTF8 || docs2[0].Reason != "invalid_utf8" {
		t.Fatalf("expected invalid_utf8, got %+v", docs2[0])
	}

	// Symlink repo root itself is rejected fail-closed.
	repoLink := filepath.Join(base, "repo-link")
	if err := os.Symlink(repoDir, repoLink); err != nil {
		t.Fatal(err)
	}
	accLink, warnLink, linkDocs, _ := inspectProjectMarkdownDocs(context.Background(), project.Project{RepoPath: repoLink}, false)
	if accLink || warnLink != "repo_symlink_blocked" || len(linkDocs) != 0 {
		t.Fatalf("expected symlink repo blocked, got acc=%v warn=%q docs=%d", accLink, warnLink, len(linkDocs))
	}

	// Repository ancestors must also remain real directories.
	accessible, _, docs, _ = inspectProjectMarkdownDocs(context.Background(), project.Project{RepoPath: filepath.Join(repoLink, "docs")}, false)
	if accessible || len(docs) != 0 {
		t.Fatal("accepted a symlinked ancestor")
	}

	// Symlink intermediate docs/ directory is rejected fail-closed.
	symDirRepo := filepath.Join(base, "symdir-repo")
	if err := os.MkdirAll(symDirRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(symDirRepo, "docs")); err != nil {
		t.Fatal(err)
	}
	accSym, _, symDocs, _ := inspectProjectMarkdownDocs(context.Background(), project.Project{RepoPath: symDirRepo}, false)
	if !accSym || len(symDocs) != 2 {
		t.Fatalf("expected 2 skipped docs for symlinked docs/ dir, got acc=%v docs=%+v", accSym, symDocs)
	}
	for _, sd := range symDocs {
		if sd.Status != DocStatusSkipped || sd.Reason != "symlink_blocked" {
			t.Fatalf("expected symlink_blocked for %s, got %+v", sd.RelPath, sd)
		}
	}
}

func TestServiceBuild_ScopePartitioningAndJoin(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	personalRepo := filepath.Join(base, "personal-app")
	workRepo := filepath.Join(base, "work-app")
	initTestRepo(t, personalRepo)
	initTestRepo(t, workRepo)

	if err := os.WriteFile(filepath.Join(personalRepo, "TODO.md"), []byte("# Phase 2\n- [ ] Build board\n- [x] Write spec\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workRepo, "TASKS.md"), []byte("- [ ] Work item\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	store, err := project.NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	hSvc, err := handoff.NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	bSvc, err := NewService(store, hSvc)
	if err != nil {
		t.Fatal(err)
	}

	pProj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopePersonal,
		Name:                  "personal-app",
		RepoPath:              personalRepo,
		DefaultClassification: "personal",
		AllowedAgents:         []string{"claude-code", "codex-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}
	wProj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopeWork,
		Name:                  "work-app",
		RepoPath:              workRepo,
		DefaultClassification: "internal",
		AllowedAgents:         []string{"kiro-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}

	notes := handoff.UnknownAdvisoryNotes()
	notes.Objective = "Implement read-only task board"
	chk, err := hSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID:     pProj.ID,
		TaskRef:       "PHASE-2A",
		AdvisoryNotes: &notes,
	}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}

	// Raise work task classification to sensitive via handoff preview.
	if _, err := hSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID: wProj.ID,
		TaskRef:   "SEC-99",
	}, project.ScopeWork); err != nil {
		t.Fatal(err)
	}
	if _, err := hSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID:      wProj.ID,
		TaskRef:        "SEC-99",
		SourceAgent:    "kiro-cli",
		TargetAgent:    "kiro-cli",
		Classification: "sensitive",
	}, project.ScopeWork); err != nil {
		t.Fatal(err)
	}

	// Personal-only query must not leak work scope.
	personalBoard, err := bSvc.Build(context.Background(), QueryOptions{}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if len(personalBoard.Projects) != 1 || personalBoard.Projects[0].ProjectID != pProj.ID {
		t.Fatalf("expected only personal project, got %+v", personalBoard.Projects)
	}
	if personalBoard.Summary.ChecklistOpen != 1 || personalBoard.Summary.ChecklistDone != 1 || personalBoard.Summary.TrackedTaskCount != 1 {
		t.Fatalf("unexpected personal summary: %+v", personalBoard.Summary)
	}
	tt := personalBoard.Projects[0].TrackedTasks[0]
	if tt.ExternalRef != "PHASE-2A" || tt.LatestCheckpoint == nil || tt.LatestCheckpoint.ID != chk.ID || tt.LatestCheckpoint.Objective != "Implement read-only task board" {
		t.Fatalf("unexpected tracked task: %+v", tt)
	}

	// Cross-scope project filter must return ErrNotFound.
	if _, err := bSvc.Build(context.Background(), QueryOptions{ProjectID: wProj.ID}, project.ScopePersonal); !errors.Is(err, project.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for work project in personal scope, got %v", err)
	}

	// Invalid project ID fails closed with ErrInvalidInput.
	if _, err := bSvc.Build(context.Background(), QueryOptions{ProjectID: "../bad"}, project.ScopePersonal); !errors.Is(err, project.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for bad project_id, got %v", err)
	}

	// Work-only query preserves monotonic sensitive task classification floor.
	workBoard, err := bSvc.Build(context.Background(), QueryOptions{}, project.ScopeWork)
	if err != nil {
		t.Fatal(err)
	}
	if len(workBoard.Projects) != 1 || len(workBoard.Projects[0].TrackedTasks) != 1 {
		t.Fatalf("unexpected work board: %+v", workBoard)
	}
	wt := workBoard.Projects[0].TrackedTasks[0]
	if wt.Classification != "sensitive" || wt.HandoffCount != 1 || wt.LatestHandoff == nil {
		t.Fatalf("expected sensitive work task with 1 handoff, got %+v", wt)
	}
	recordPath := filepath.Join(stateDir, "work", "handoffs", wProj.ID, wt.TaskID, wt.LatestHandoff.ID+".json")
	raw, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	var record handoff.Handoff
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"", "personal", "invalid"} {
		record.Classification = invalid
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(recordPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := bSvc.Build(context.Background(), QueryOptions{}, project.ScopeWork); !errors.Is(err, project.ErrUnsupportedSchema) {
			t.Fatalf("historical classification %q: got %v", invalid, err)
		}
	}

}

func TestDriftUsesExactChecklistReferencesAndBoundedStatus(t *testing.T) {
	root := t.TempDir()
	initTestRepo(t, root)
	proj := project.Project{RepoPath: root, GitCommonDir: filepath.Join(root, ".git")}
	if err := os.Rename(filepath.Join(root, "README.md"), filepath.Join(root, "new  name")); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "add", "-A")
	body := "- [x] Move `README.md` to `./new  name`\n- [ ] Ignore README.md and `../README.md` and ``README.md``\n"
	if err := os.WriteFile(filepath.Join(root, "TODO.md"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	scan := func(drift bool) ([]ChecklistItem, string) {
		t.Helper()
		_, _, docs, status := inspectProjectMarkdownDocs(context.Background(), proj, drift)
		if len(docs) != 1 {
			t.Fatalf("unexpected docs: %v", docs)
		}
		return docs[0].Items, status
	}
	items, status := scan(false)
	if status != "" || len(items[0].ChangedPaths) != 0 {
		t.Fatal("ordinary board included drift")
	}
	items, status = scan(true)
	if status != "complete" || !slices.Equal(items[0].ChangedPaths, []string{"README.md", "new  name"}) || len(items[1].ChangedPaths) != 0 {
		t.Fatalf("unexpected drift %s %+v", status, items)
	}
	for i := range 201 {
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("extra-%d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, status = scan(true); status != "incomplete" {
		t.Fatal("truncated status reported complete")
	}
	proj.GitCommonDir = filepath.Join(root, "other")
	items, status = scan(true)
	if status != "incomplete" || len(items[0].ChangedPaths) != 0 {
		t.Fatal("identity mismatch reported evidence")
	}
}

func TestDriftDeduplicatesChangedPathsAndNilCtx(t *testing.T) {
	root := t.TempDir()
	initTestRepo(t, root)
	if err := os.WriteFile(filepath.Join(root, "TODO.md"), []byte("- [ ] Sync `README.md` with `./README.md` and `README.md`\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "README.md"), []byte("# updated\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := project.NewStore(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	hSvc, err := handoff.NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	bSvc, err := NewService(store, hSvc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddProject(project.AddProjectInput{
		Scope:         project.ScopePersonal,
		Name:          "dedup-demo",
		RepoPath:      root,
		AllowedAgents: []string{"claude-code"},
	}); err != nil {
		t.Fatal(err)
	}

	// nil context with Drift: true must not panic and must deduplicate changed_paths.
	var nilCtx context.Context
	b, err := bSvc.Build(nilCtx, QueryOptions{Drift: true}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Projects) != 1 || len(b.Projects[0].ChecklistDocs) != 1 || len(b.Projects[0].ChecklistDocs[0].Items) != 1 {
		t.Fatalf("unexpected board result: %+v", b)
	}
	gotPaths := b.Projects[0].ChecklistDocs[0].Items[0].ChangedPaths
	if !slices.Equal(gotPaths, []string{"README.md"}) {
		t.Fatalf("expected deduplicated [README.md], got %v", gotPaths)
	}

	// Ancestor symlink reports repo_symlink_blocked.
	parent := t.TempDir()
	realBase := filepath.Join(parent, "real")
	symBase := filepath.Join(parent, "sym")
	if err := os.MkdirAll(filepath.Join(realBase, "repo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realBase, symBase); err != nil {
		t.Fatal(err)
	}
	acc, warn, _, _ := inspectProjectMarkdownDocs(context.Background(), project.Project{RepoPath: filepath.Join(symBase, "repo")}, false)
	if acc || warn != "repo_symlink_blocked" {
		t.Fatalf("expected repo_symlink_blocked for ancestor symlink, got acc=%v warn=%q", acc, warn)
	}
}
