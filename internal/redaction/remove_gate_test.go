package redaction

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

func TestRemovedProjectBlocksPreviewRedactionAndExportHandoff(t *testing.T) {
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	hofSvc, err := handoff.NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	redSvc, err := NewService(store, hofSvc)
	if err != nil {
		t.Fatal(err)
	}

	repo := initTestRepo(t, filepath.Join(base, "repo"))
	proj, err := store.AddProject(project.AddProjectInput{
		Scope:         project.ScopePersonal,
		Name:          "red-rem",
		RepoPath:      repo,
		AllowedAgents: []string{"codex-cli", "agy-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	chk, err := hofSvc.CreateCheckpoint(ctx, handoff.CreateCheckpointInput{
		ProjectID: proj.ID,
		TaskRef:   "RED-1",
	}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	hof, err := hofSvc.GenerateHandoffPreview(ctx, handoff.HandoffPreviewInput{
		ProjectID:          proj.ID,
		TaskRef:            "RED-1",
		SourceCheckpointID: chk.ID,
		SourceAgent:        "codex-cli",
		TargetAgent:        "agy-cli",
	}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := redSvc.PreviewRedaction(PreviewInput{
		HandoffID:       hof.ID,
		TargetAgent:     "agy-cli",
		DeliveryChannel: ChannelFile,
	}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := store.RemoveProject(proj.ID); err != nil {
		t.Fatal(err)
	}

	// Historical handoff and redaction report remain on disk.
	repPath := filepath.Join(store.StateDir(), string(project.ScopePersonal), "redactions", proj.ID, hof.TaskID, rep.ID+".json")
	if _, err := os.Stat(repPath); err != nil {
		t.Fatalf("expected retained redaction report on disk: %v", err)
	}

	if _, err := redSvc.PreviewRedaction(PreviewInput{
		HandoffID:       hof.ID,
		TargetAgent:     "agy-cli",
		DeliveryChannel: ChannelFile,
	}, project.ScopePersonal); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on PreviewRedaction after removal, got %v", err)
	}

	if _, err := redSvc.ExportHandoff(ExportInput{
		HandoffID:       hof.ID,
		ReportID:        rep.ID,
		DeliveryChannel: ChannelFile,
		TargetAgent:     "agy-cli",
		Approve:         true,
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on ExportHandoff after removal, got %v", err)
	}
}
