package handoff

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agent-workbench/agent-workbench/internal/project"
)

func newFindingsEnv(t *testing.T, scope project.Scope, class string) (*Service, *project.Store, project.Project, string) {
	t.Helper()
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	repo := initTestGitRepo(t, filepath.Join(base, "repo-a"))
	proj, err := store.AddProject(project.AddProjectInput{
		Scope: scope, Name: "a", RepoPath: repo,
		AllowedAgents: []string{"codex-cli", "kiro-cli"}, DefaultClassification: class,
	})
	if err != nil {
		t.Fatal(err)
	}
	return svc, store, proj, base
}

func TestTaskClassificationFloorPersists(t *testing.T) {
	svc, _, proj, _ := newFindingsEnv(t, project.ScopeWork, "internal")
	ctx := context.Background()
	chk, err := svc.CreateCheckpoint(ctx, CreateCheckpointInput{ProjectID: proj.ID, TaskRef: "T-1"})
	if err != nil {
		t.Fatal(err)
	}
	in := HandoffPreviewInput{ProjectID: proj.ID, TaskRef: "T-1", SourceCheckpointID: chk.ID, SourceAgent: "codex-cli", TargetAgent: "kiro-cli", Classification: "sensitive"}
	h1, err := svc.GenerateHandoffPreview(ctx, in)
	if err != nil || h1.Classification != "sensitive" {
		t.Fatalf("first preview: %v %+v", err, h1.Classification)
	}
	in.Classification = ""
	h2, err := svc.GenerateHandoffPreview(ctx, in)
	if err != nil || h2.Classification != "sensitive" {
		t.Fatalf("repeat preview must stay sensitive, got %q err=%v", h2.Classification, err)
	}
	rec, err := svc.RecoverHandoff(ctx, RecoverHandoffInput{ProjectID: proj.ID, TaskRef: "T-1", SourceAgent: "codex-cli", TargetAgent: "kiro-cli"})
	if err != nil || rec.Classification != "sensitive" {
		t.Fatalf("recovery must stay sensitive, got %q err=%v", rec.Classification, err)
	}
	in.Classification = "internal"
	if _, err := svc.GenerateHandoffPreview(ctx, in); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("downgrade err = %v, want ErrPolicyDenied", err)
	}
}

func TestRebindDoesNotMisattributeCheckpointEvidence(t *testing.T) {
	svc, store, proj, base := newFindingsEnv(t, project.ScopePersonal, "")
	ctx := context.Background()
	chkA, err := svc.CreateCheckpoint(ctx, CreateCheckpointInput{ProjectID: proj.ID, TaskRef: "T-1"})
	if err != nil {
		t.Fatal(err)
	}
	if chkA.RepoPath != proj.RepoPath || chkA.RegistrationRevision != 1 || chkA.GitCommonDir == "" {
		t.Fatalf("checkpoint identity not captured: %+v", chkA)
	}
	repoB := initTestGitRepo(t, filepath.Join(base, "repo-b"))
	if err := os.WriteFile(filepath.Join(repoB, "other.go"), []byte("package b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RebindProject(project.RebindProjectInput{ID: proj.ID, NewRepoPath: repoB, ExpectedRevision: 1}); err != nil {
		t.Fatal(err)
	}
	h, err := svc.GenerateHandoffPreview(ctx, HandoffPreviewInput{ProjectID: proj.ID, TaskRef: "T-1", SourceCheckpointID: chkA.ID, SourceAgent: "codex-cli", TargetAgent: "kiro-cli"})
	if err != nil {
		t.Fatal(err)
	}
	mv := h.MachineVerified
	if mv.RepoPath != proj.RepoPath || mv.RegistrationRevision != 1 || mv.GitState.Head != chkA.GitState.Head {
		t.Fatalf("handoff must carry captured identity, got %+v", mv)
	}
	if strings.Contains(h.MarkdownPreview, repoB) || !strings.Contains(h.MarkdownPreview, proj.RepoPath) {
		t.Fatalf("markdown must name captured repo only:\n%s", h.MarkdownPreview)
	}
}

func TestDefaultPreviewUsesLatestCheckpointEvidence(t *testing.T) {
	svc, _, proj, _ := newFindingsEnv(t, project.ScopePersonal, "")
	ctx := context.Background()
	notes := AdvisoryNotes{
		Objective:          "older notes",
		Requirements:       StructuredList{ListState: ListStateConfirmedEmpty},
		AcceptanceCriteria: StructuredList{ListState: ListStateConfirmedEmpty},
		Constraints:        StructuredList{ListState: ListStateConfirmedEmpty},
	}
	chk1, err := svc.CreateCheckpoint(ctx, CreateCheckpointInput{ProjectID: proj.ID, TaskRef: "T-1", AdvisoryNotes: &notes})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj.RepoPath, "new.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	chk2, err := svc.CreateCheckpoint(ctx, CreateCheckpointInput{ProjectID: proj.ID, TaskRef: "T-1"})
	if err != nil {
		t.Fatal(err)
	}
	h, err := svc.GenerateHandoffPreview(ctx, HandoffPreviewInput{ProjectID: proj.ID, TaskRef: "T-1", SourceAgent: "codex-cli", TargetAgent: "kiro-cli"})
	if err != nil {
		t.Fatal(err)
	}
	if h.SourceCheckpointID != chk2.ID || h.MachineVerified.GitState.UntrackedCount != chk2.GitState.UntrackedCount || h.MachineVerified.WorktreeFingerprint != chk2.WorktreeFingerprint {
		t.Fatalf("machine evidence must come from latest checkpoint %s, got %+v", chk2.ID, h.SourceCheckpointID)
	}
	if h.NotesCheckpointID != chk1.ID || h.AdvisoryAgentNotes.Objective != "older notes" {
		t.Fatalf("older notes must be carried forward with separate source, got notes_checkpoint=%q", h.NotesCheckpointID)
	}
	if !strings.Contains(h.MarkdownPreview, "carried forward") {
		t.Fatalf("markdown must identify carried-forward notes:\n%s", h.MarkdownPreview)
	}
}
