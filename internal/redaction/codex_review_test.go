package redaction

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

func TestPostApprovalObservedTestInvalidatesExportApproval(t *testing.T) {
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

	repo := initTestRepo(t, filepath.Join(base, "repo-obs"))
	proj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopeWork,
		Name:                  "obs-proj",
		RepoPath:              repo,
		AllowedAgents:         []string{"kiro-cli", "codex-cli"},
		DefaultClassification: "internal",
	})
	if err != nil {
		t.Fatal(err)
	}

	chk, err := hofSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID: proj.ID,
		TaskRef:   "TASK-OBS-1",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Attach a passing observation before creating handoff and approving export.
	observedAt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := hofSvc.AttachObservedTest(handoff.AttachObservedTestInput{
		CheckpointID:                 chk.ID,
		ExpectedProjectID:            proj.ID,
		ExpectedScope:                proj.Scope,
		ExpectedRegistrationRevision: proj.RegistrationRevision,
		ExpectedWorktreeFingerprint:  chk.WorktreeFingerprint,
		Test: handoff.ObservedTest{
			Status:                  "passed",
			CommandRef:              "unit:helper#0123456789abcdef",
			ExitCode:                0,
			DurationMS:              12,
			ObservedAt:              observedAt,
			TestWorktreeFingerprint: chk.WorktreeFingerprint,
		},
	}, proj.Scope); err != nil {
		t.Fatal(err)
	}

	hof, err := hofSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID:   proj.ID,
		TaskRef:     "TASK-OBS-1",
		SourceAgent: "kiro-cli",
		TargetAgent: "codex-cli",
		Mode:        handoff.ModeQuick,
	})
	if err != nil {
		t.Fatal(err)
	}

	rep, err := redSvc.PreviewRedaction(PreviewInput{
		HandoffID:       hof.ID,
		TargetAgent:     "codex-cli",
		DeliveryChannel: ChannelFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.EvidenceObservedTestsDigest == "" {
		t.Fatalf("expected non-empty EvidenceObservedTestsDigest on report")
	}
	if _, err := redSvc.ApproveRedaction(ApproveInput{ReportID: rep.ID}); err != nil {
		t.Fatal(err)
	}

	// Attach a subsequent failed observation to the same checkpoint without touching notes revision.
	if _, err := hofSvc.AttachObservedTest(handoff.AttachObservedTestInput{
		CheckpointID:                 chk.ID,
		ExpectedProjectID:            proj.ID,
		ExpectedScope:                proj.Scope,
		ExpectedRegistrationRevision: proj.RegistrationRevision,
		ExpectedWorktreeFingerprint:  chk.WorktreeFingerprint,
		Test: handoff.ObservedTest{
			Status:                  "failed",
			CommandRef:              "unit:helper#0123456789abcdef",
			ExitCode:                1,
			DurationMS:              19,
			ObservedAt:              time.Now().UTC(),
			TestWorktreeFingerprint: chk.WorktreeFingerprint,
		},
	}, proj.Scope); err != nil {
		t.Fatal(err)
	}

	// Export must fail closed with ErrApprovalInvalid and deliver zero files.
	if _, err := redSvc.ExportHandoff(ExportInput{
		HandoffID:       hof.ID,
		ReportID:        rep.ID,
		DeliveryChannel: ChannelFile,
		TargetAgent:     "codex-cli",
	}); !errors.Is(err, ErrApprovalInvalid) {
		t.Fatalf("expected ErrApprovalInvalid after post-approval failed observation, got %v", err)
	}

	exportsDir := filepath.Join(base, "state", "work", "exports", proj.ID, hof.TaskID)
	if entries, err := os.ReadDir(exportsDir); err == nil && len(entries) > 0 {
		t.Fatalf("expected zero delivered export files, found %d", len(entries))
	}

	// Preview against the stale handoff must also fail with ErrConflict.
	if _, err := redSvc.PreviewRedaction(PreviewInput{
		HandoffID:       hof.ID,
		TargetAgent:     "codex-cli",
		DeliveryChannel: ChannelFile,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on PreviewRedaction for stale handoff, got %v", err)
	}

	// A timestamp accepted on read can still be impossible to encode in an evidence digest.
	checkpointPath := filepath.Join(base, "state", "work", "checkpoints", proj.ID, chk.TaskID, chk.ID+".json")
	raw, err := os.ReadFile(checkpointPath)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(observedAt.Format(time.RFC3339)), []byte("2026-01-01T00:00:00+24:00"), 1)
	if err := os.WriteFile(checkpointPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := redSvc.PreviewRedaction(PreviewInput{HandoffID: hof.ID, TargetAgent: "codex-cli", DeliveryChannel: ChannelFile}); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("preview with invalid timestamp: %v", err)
	}
	if _, err := redSvc.ApproveRedaction(ApproveInput{ReportID: rep.ID}); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("approval with invalid timestamp: %v", err)
	}
	if _, err := redSvc.ExportHandoff(ExportInput{HandoffID: hof.ID, ReportID: rep.ID, TargetAgent: "codex-cli", DeliveryChannel: ChannelFile}); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("export with invalid timestamp: %v", err)
	}
}

func TestCheckedEmptyClassificationFloorFailsClosed(t *testing.T) {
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

	repo := initTestRepo(t, filepath.Join(base, "repo-floor"))
	proj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopeWork,
		Name:                  "floor-proj",
		RepoPath:              repo,
		AllowedAgents:         []string{"kiro-cli", "codex-cli"},
		DefaultClassification: "internal",
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := hofSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID: proj.ID,
		TaskRef:   "TASK-FLOOR-1",
	}); err != nil {
		t.Fatal(err)
	}
	hof, err := hofSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID:      proj.ID,
		TaskRef:        "TASK-FLOOR-1",
		SourceAgent:    "kiro-cli",
		TargetAgent:    "kiro-cli",
		Classification: "sensitive",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Corrupt tasks.json to inconsistent state: empty classification with classification_history_checked=true.
	tasksPath := filepath.Join(base, "state", "work", "registry", "tasks.json")
	raw, err := os.ReadFile(tasksPath)
	if err != nil {
		t.Fatal(err)
	}
	var ts project.TaskStore
	if err := json.Unmarshal(raw, &ts); err != nil {
		t.Fatal(err)
	}
	if len(ts.Tasks) != 1 {
		t.Fatalf("expected 1 task mapping, got %d", len(ts.Tasks))
	}
	ts.Tasks[0].Classification = ""
	ts.Tasks[0].ClassificationHistoryChecked = true
	corrupt, err := json.MarshalIndent(ts, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tasksPath, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := hofSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID:   proj.ID,
		TaskRef:     "TASK-FLOOR-1",
		SourceAgent: "kiro-cli",
		TargetAgent: "codex-cli",
	}); !errors.Is(err, handoff.ErrUnsupportedSchema) {
		t.Fatalf("expected handoff.ErrUnsupportedSchema on checked empty floor, got %v", err)
	}

	if _, err := redSvc.PreviewRedaction(PreviewInput{
		HandoffID:       hof.ID,
		TargetAgent:     "codex-cli",
		DeliveryChannel: ChannelFile,
	}); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("expected redaction.ErrUnsupportedSchema on checked empty floor, got %v", err)
	}
}

func TestRedactTextMergesOverlappingSecretSpans(t *testing.T) {
	// Intersecting spans: generic_secret_assignment matches `password=12345678/https:`
	// while credential_url starts inside that span and extends further into the URL authority.
	tail := "SuperSecretPass99"
	input := `prefix password=12345678/https://alice:` + tail + `@db.internal.example/prod suffix`
	spans := collectMatchSpans(input, false)
	if len(spans) < 2 {
		t.Fatalf("expected >= 2 overlapping spans to exercise merge branch, got %d (%+v)", len(spans), spans)
	}
	out := RedactText(input)
	if strings.Contains(out, tail) || strings.Contains(out, "alice:") || strings.Contains(out, "@db.internal.example") || strings.Contains(out, "12345678") {
		t.Fatalf("overlapping secret tail leaked in redacted output: %q", out)
	}
	if !strings.Contains(out, "prefix ") || !strings.Contains(out, " suffix") {
		t.Fatalf("expected surrounding non-secret text preserved, got: %q", out)
	}
}

func TestUnencodableObservedTestsCannotMatchEmptyEvidence(t *testing.T) {
	hof := handoff.Handoff{LiveCheckpointID: "checkpoint"}
	hof.MachineVerified.ObservedTests = []handoff.ObservedTest{{ObservedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.FixedZone("invalid", 24*3600))}}
	if err := validateHandoffNotesFreshness(hof, 0, 0, "", ErrApprovalInvalid); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("invalid observation timestamp: %v", err)
	}
}
