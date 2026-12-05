package handoff

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/agent-workbench/agent-workbench/internal/project"
)

func TestRemovedProjectBlocksMutationsAndExcludesActiveHandoffs(t *testing.T) {
	tmp := t.TempDir()
	store, err := project.NewStore(filepath.Join(tmp, "state"))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	repo := initTestGitRepo(t, filepath.Join(tmp, "repo"))
	proj, err := store.AddProject(project.AddProjectInput{
		Scope:         project.ScopePersonal,
		Name:          "demo",
		RepoPath:      repo,
		AllowedAgents: []string{"codex-cli", "agy-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	chk, err := svc.CreateCheckpoint(ctx, CreateCheckpointInput{
		ProjectID: proj.ID,
		TaskRef:   "TASK-1",
	}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	hof, err := svc.GenerateHandoffPreview(ctx, HandoffPreviewInput{
		ProjectID:          proj.ID,
		TaskRef:            "TASK-1",
		SourceCheckpointID: chk.ID,
		SourceAgent:        "codex-cli",
		TargetAgent:        "agy-cli",
	}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}

	// Remove the project; historical handoff file must remain on disk.
	if _, err := store.RemoveProject(proj.ID); err != nil {
		t.Fatal(err)
	}
	hofPath := filepath.Join(store.StateDir(), string(project.ScopePersonal), "handoffs", proj.ID, hof.TaskID, hof.ID+".json")
	if _, err := os.Stat(hofPath); err != nil {
		t.Fatalf("expected retained handoff file on disk: %v", err)
	}

	// Active listing excludes removed project's handoffs.
	list, err := svc.ListHandoffs("", project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("expected 0 active handoffs after project removal, got %d", len(list))
	}

	// Notes update and handoff mutations fail closed against removed project.
	if _, err := svc.UpdateCheckpointNotes(UpdateNotesInput{
		CheckpointID:          chk.ID,
		ExpectedNotesRevision: 0,
		AdvisoryNotes:         AdvisoryNotes{Objective: "stale"},
	}, project.ScopePersonal); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on UpdateCheckpointNotes for removed project, got %v", err)
	}
	if _, err := svc.GenerateHandoffPreview(ctx, HandoffPreviewInput{
		ProjectID:   proj.ID,
		TaskRef:     "TASK-1",
		SourceAgent: "codex-cli",
		TargetAgent: "agy-cli",
	}, project.ScopePersonal); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on GenerateHandoffPreview for removed project, got %v", err)
	}
	if _, err := svc.RecoverHandoff(ctx, RecoverHandoffInput{
		ProjectID:   proj.ID,
		TaskRef:     "TASK-1",
		SourceAgent: "codex-cli",
		TargetAgent: "agy-cli",
	}, project.ScopePersonal); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on RecoverHandoff for removed project, got %v", err)
	}
}
