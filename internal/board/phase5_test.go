package board

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/agent-workbench/agent-workbench/internal/gitops"
	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

func TestSpecDocsDiscoveryBoundsSymlinksAndUTF8(t *testing.T) {
	tmp := t.TempDir()
	store, err := project.NewStore(filepath.Join(tmp, "state"))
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

	repo := filepath.Join(tmp, "repo")
	initTestRepo(t, repo)
	if err := os.MkdirAll(filepath.Join(repo, "docs", "specs", "2026-12-01-feat"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Valid spec in docs/ with > **Status:** syntax and a split multi-byte UTF-8 rune at byte 4096.
	prefix := "# Phase 5 Spec\n\n> **Status:** Approved\n\n"
	pad := strings.Repeat("a", specDocPrefixBytes-len(prefix)-1) + "é" + "\nStatus: IgnoredAfter4KiB\n"
	if err := os.WriteFile(filepath.Join(repo, "docs", "phase-5-spec.md"), []byte(prefix+pad), 0o644); err != nil {
		t.Fatal(err)
	}
	// Valid spec under docs/specs/<one-dir>/.
	if err := os.WriteFile(filepath.Join(repo, "docs", "specs", "2026-12-01-feat", "spec.md"), []byte("# Feature Spec\nStatus: Draft\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Unrelated docs file (does not contain "spec") must be ignored.
	if err := os.WriteFile(filepath.Join(repo, "docs", "notes.md"), []byte("# Notes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Invalid UTF-8 spec must be skipped.
	if err := os.WriteFile(filepath.Join(repo, "docs", "bad-spec.md"), []byte("# Bad \xff\xfe\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Symlinked leaf and symlinked subdir must be skipped.
	outside := filepath.Join(tmp, "outside-spec.md")
	if err := os.WriteFile(outside, []byte("# Outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(repo, "docs", "link-spec.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(tmp, filepath.Join(repo, "docs", "specs", "link-dir")); err != nil {
		t.Fatal(err)
	}
	// FIFO named *spec*.md must be skipped safely without blocking.
	if err := syscall.Mkfifo(filepath.Join(repo, "docs", "fifo-spec.md"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := store.AddProject(project.AddProjectInput{
		Scope:         project.ScopePersonal,
		Name:          "spec-demo",
		RepoPath:      repo,
		AllowedAgents: []string{"codex-cli"},
	}); err != nil {
		t.Fatal(err)
	}

	// Default Build (IncludeSpecDocs: false) keeps MCP/search surface unchanged.
	plainBoard, err := bSvc.Build(context.Background(), QueryOptions{}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if len(plainBoard.Projects[0].SpecDocs) != 0 {
		t.Fatalf("expected no spec_docs when IncludeSpecDocs=false, got %+v", plainBoard.Projects[0].SpecDocs)
	}

	b, err := bSvc.Build(context.Background(), QueryOptions{IncludeSpecDocs: true}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	got := b.Projects[0].SpecDocs
	if len(got) != 2 {
		t.Fatalf("expected 2 valid spec docs, got %d: %+v", len(got), got)
	}
	if got[0].RelPath != "docs/phase-5-spec.md" || got[0].Title != "Phase 5 Spec" || got[0].StatusHint != "Approved" {
		t.Fatalf("unexpected spec[0]: %+v", got[0])
	}
	if got[1].RelPath != "docs/specs/2026-12-01-feat/spec.md" || got[1].Title != "Feature Spec" || got[1].StatusHint != "Draft" {
		t.Fatalf("unexpected spec[1]: %+v", got[1])
	}

	// Over-cap (> MaxSpecDocs) sets spec_docs_incomplete = true deterministically.
	for _, rmName := range []string{"bad-spec.md", "fifo-spec.md", "link-spec.md"} {
		_ = os.Remove(filepath.Join(repo, "docs", rmName))
	}
	for i := 0; i < MaxSpecDocs+2; i++ {
		name := fmt.Sprintf("extra-%02d-spec.md", i)
		if err := os.WriteFile(filepath.Join(repo, "docs", name), []byte("# Extra\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	capped, err := bSvc.Build(context.Background(), QueryOptions{IncludeSpecDocs: true}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if !capped.Projects[0].SpecDocsIncomplete || len(capped.Projects[0].SpecDocs) != MaxSpecDocs {
		t.Fatalf("expected capped=%d incomplete=true, got len=%d incomplete=%v", MaxSpecDocs, len(capped.Projects[0].SpecDocs), capped.Projects[0].SpecDocsIncomplete)
	}

	// Empty docs/ and empty docs/specs/ must NOT set spec_docs_incomplete.
	emptyRepo := filepath.Join(tmp, "empty-docs-repo")
	initTestRepo(t, emptyRepo)
	if err := os.MkdirAll(filepath.Join(emptyRepo, "docs", "specs"), 0o755); err != nil {
		t.Fatal(err)
	}
	emptyProj, err := store.AddProject(project.AddProjectInput{
		Scope:         project.ScopePersonal,
		Name:          "empty-docs",
		RepoPath:      emptyRepo,
		AllowedAgents: []string{"codex-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}
	emptyRes, err := bSvc.Build(context.Background(), QueryOptions{ProjectID: emptyProj.ID, IncludeSpecDocs: true}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if emptyRes.Projects[0].SpecDocsIncomplete || len(emptyRes.Projects[0].SpecDocs) != 0 {
		t.Fatalf("empty docs/ must not be incomplete: %+v", emptyRes.Projects[0])
	}

	// 16 child dirs under docs/specs/ + trailing non-dir file must NOT trigger incomplete; 17th dir DOES.
	for i := 0; i < maxSpecSubdirs; i++ {
		if err := os.MkdirAll(filepath.Join(emptyRepo, "docs", "specs", fmt.Sprintf("d-%02d", i)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(emptyRepo, "docs", "specs", "z-readme.md"), []byte("# Not a dir\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sub16, err := bSvc.Build(context.Background(), QueryOptions{ProjectID: emptyProj.ID, IncludeSpecDocs: true}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if sub16.Projects[0].SpecDocsIncomplete {
		t.Fatalf("16 subdirs + trailing file must not be marked incomplete")
	}
	if err := os.MkdirAll(filepath.Join(emptyRepo, "docs", "specs", "d-16"), 0o755); err != nil {
		t.Fatal(err)
	}
	sub17, err := bSvc.Build(context.Background(), QueryOptions{ProjectID: emptyProj.ID, IncludeSpecDocs: true}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if !sub17.Projects[0].SpecDocsIncomplete {
		t.Fatalf("17 subdirs must set spec_docs_incomplete=true")
	}

	// > 256 entries in docs/ sets spec_docs_incomplete=true.
	wideRepo := filepath.Join(tmp, "wide-docs-repo")
	initTestRepo(t, wideRepo)
	if err := os.MkdirAll(filepath.Join(wideRepo, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= maxSpecDirEntries; i++ {
		if err := os.WriteFile(filepath.Join(wideRepo, "docs", fmt.Sprintf("note-%03d.md", i)), []byte("# Note\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	wideProj, err := store.AddProject(project.AddProjectInput{
		Scope:         project.ScopePersonal,
		Name:          "wide-docs",
		RepoPath:      wideRepo,
		AllowedAgents: []string{"codex-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}
	wideRes, err := bSvc.Build(context.Background(), QueryOptions{ProjectID: wideProj.ID, IncludeSpecDocs: true}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if !wideRes.Projects[0].SpecDocsIncomplete {
		t.Fatalf("> %d entries in docs/ must set spec_docs_incomplete=true", maxSpecDirEntries)
	}

	// Symlinked docs/ ancestor is skipped fail-closed.
	symRepo := filepath.Join(tmp, "sym-docs-repo")
	initTestRepo(t, symRepo)
	outsideDir := filepath.Join(tmp, "outside-docs-dir")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "secret-spec.md"), []byte("# Secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(symRepo, "docs")); err != nil {
		t.Fatal(err)
	}
	symProj, err := store.AddProject(project.AddProjectInput{
		Scope:         project.ScopePersonal,
		Name:          "sym-docs",
		RepoPath:      symRepo,
		AllowedAgents: []string{"codex-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}
	symRes, err := bSvc.Build(context.Background(), QueryOptions{ProjectID: symProj.ID, IncludeSpecDocs: true}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if len(symRes.Projects[0].SpecDocs) != 0 {
		t.Fatalf("symlinked docs/ ancestor must be skipped, got %+v", symRes.Projects[0].SpecDocs)
	}
}

func TestBoardGitSummaryModesDeadlineConcurrentWriterAndRebindDiscard(t *testing.T) {
	tmp := t.TempDir()
	store, err := project.NewStore(filepath.Join(tmp, "state"))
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

	repo := filepath.Join(tmp, "repo")
	initTestRepo(t, repo)
	if err := os.MkdirAll(filepath.Join(repo, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "docs", "demo-spec.md"), []byte("# Demo Spec\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "TODO.md"), []byte("- [ ] Update `README.md`\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# dirty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	proj, err := store.AddProject(project.AddProjectInput{
		Scope:         project.ScopePersonal,
		Name:          "git-demo",
		RepoPath:      repo,
		AllowedAgents: []string{"codex-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Ordinary Build performs zero Git calls.
	gitCalls := 0
	bSvc.gitInspect = func(ctx context.Context, dir string, opts gitops.BoardGitOptions) (gitops.BoardGitResult, error) {
		gitCalls++
		return gitops.InspectBoardGit(ctx, dir, opts)
	}
	plain, err := bSvc.Build(context.Background(), QueryOptions{IncludeSpecDocs: true}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if gitCalls != 0 || plain.Projects[0].GitSummary != nil || plain.Projects[0].DriftStatus != "" {
		t.Fatalf("expected 0 git calls on ordinary Build, got calls=%d", gitCalls)
	}

	// 2. git=1 alone returns branch, sha, subject, dirty_count=3 (docs/, TODO.md, README.md), no drift.
	gitOnly, err := bSvc.Build(context.Background(), QueryOptions{Git: true, IncludeSpecDocs: true}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	gs := gitOnly.Projects[0].GitSummary
	if gs == nil || gs.Status != "complete" || gs.HeadState != "branch" || gs.Branch != "main" || gs.HeadShortSHA == "" || gs.DirtyCount == nil || *gs.DirtyCount != 3 {
		t.Fatalf("unexpected git=1 summary: %+v", gs)
	}
	if gitOnly.Projects[0].DriftStatus != "" {
		t.Fatalf("expected empty drift_status when Drift=false, got %q", gitOnly.Projects[0].DriftStatus)
	}

	// 3. drift=1 alone returns drift without git_summary.
	driftOnly, err := bSvc.Build(context.Background(), QueryOptions{Drift: true}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if driftOnly.Projects[0].DriftStatus != "complete" || driftOnly.Projects[0].GitSummary != nil {
		t.Fatalf("unexpected drift=1 result: drift=%q summary=%+v", driftOnly.Projects[0].DriftStatus, driftOnly.Projects[0].GitSummary)
	}

	// 4. git=1 + drift=1 shares ONE Git inspection call per project and ONE context deadline.
	gitCalls = 0
	var hasDeadline bool
	bSvc.gitInspect = func(ctx context.Context, dir string, opts gitops.BoardGitOptions) (gitops.BoardGitResult, error) {
		gitCalls++
		_, hasDeadline = ctx.Deadline()
		return gitops.InspectBoardGit(ctx, dir, opts)
	}
	both, err := bSvc.Build(context.Background(), QueryOptions{Git: true, Drift: true}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if gitCalls != 1 || !hasDeadline || both.Projects[0].GitSummary == nil || both.Projects[0].DriftStatus != "complete" {
		t.Fatalf("expected 1 shared git call with deadline, got calls=%d deadline=%v", gitCalls, hasDeadline)
	}

	// 5. Detached HEAD and unborn HEAD states.
	runGit(t, repo, "checkout", "--detach")
	det, err := bSvc.Build(context.Background(), QueryOptions{Git: true}, project.ScopePersonal)
	if err != nil || det.Projects[0].GitSummary == nil || det.Projects[0].GitSummary.HeadState != "detached" {
		t.Fatalf("expected detached head_state, got %+v (%v)", det.Projects[0].GitSummary, err)
	}

	unbornRepo := filepath.Join(tmp, "unborn")
	if err := os.MkdirAll(unbornRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, unbornRepo, "init", "-b", "main")
	unbornProj, err := store.AddProject(project.AddProjectInput{
		Scope:         project.ScopePersonal,
		Name:          "unborn",
		RepoPath:      unbornRepo,
		AllowedAgents: []string{"codex-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}
	unbornBoard, err := bSvc.Build(context.Background(), QueryOptions{ProjectID: unbornProj.ID, Git: true}, project.ScopePersonal)
	if err != nil || unbornBoard.Projects[0].GitSummary == nil || unbornBoard.Projects[0].GitSummary.HeadState != "unborn" || unbornBoard.Projects[0].GitSummary.HeadShortSHA != "" {
		t.Fatalf("expected unborn head_state without sha, got %+v (%v)", unbornBoard.Projects[0].GitSummary, err)
	}

	// 6. Blocked Git inspection lets concurrent writer rebind project, and final recheck discards spec_docs + git_summary.
	reboundRepo := filepath.Join(tmp, "rebound")
	initTestRepo(t, reboundRepo)
	started := make(chan struct{})
	release := make(chan struct{})
	bSvc.gitInspect = func(ctx context.Context, dir string, opts gitops.BoardGitOptions) (gitops.BoardGitResult, error) {
		close(started)
		<-release
		dirty := 1
		return gitops.BoardGitResult{
			Summary: &gitops.BoardGitSummary{HeadState: "branch", Branch: "stale", DirtyCount: &dirty, Status: "complete"},
		}, nil
	}
	done := make(chan ProjectBoard, 1)
	go func() {
		res, berr := bSvc.Build(context.Background(), QueryOptions{ProjectID: proj.ID, Git: true, IncludeSpecDocs: true}, project.ScopePersonal)
		if berr != nil {
			t.Errorf("Build: %v", berr)
			return
		}
		done <- res.Projects[0]
	}()
	<-started
	if _, err := store.RebindProject(project.RebindProjectInput{
		ID:               proj.ID,
		NewRepoPath:      reboundRepo,
		ExpectedRevision: proj.RegistrationRevision,
	}); err != nil {
		t.Fatal(err)
	}
	close(release)
	pb := <-done
	if pb.RepoWarning != "project_rebound" || len(pb.SpecDocs) != 0 || pb.GitSummary == nil || pb.GitSummary.Status != "incomplete" || pb.GitSummary.HeadState != "" {
		t.Fatalf("expected rebound project to discard spec_docs and git_summary, got %+v", pb)
	}
}
