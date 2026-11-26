package handoff

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestRecoveryInheritsConcurrentRaiseAtPublication(t *testing.T) {
	svc, _, proj, _ := newFindingsEnv(t, project.ScopeWork, "internal")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ready, resume := make(chan struct{}), make(chan struct{})
	slow := *svc
	slow.now = func() time.Time {
		close(ready)
		select {
		case <-resume:
		case <-ctx.Done():
		}
		return svc.now()
	}
	done := make(chan error, 1)
	go func() {
		h, err := slow.RecoverHandoff(ctx, RecoverHandoffInput{ProjectID: proj.ID, TaskRef: "T", SourceAgent: "codex-cli", TargetAgent: "kiro-cli"})
		if err == nil && (h.Classification != "sensitive" || !strings.Contains(h.MarkdownPreview, "`sensitive`")) {
			err = errors.New("recovery did not inherit published floor in JSON and Markdown")
		}
		done <- err
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("recovery stopped early: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	_, err := svc.GenerateHandoffPreview(ctx, HandoffPreviewInput{ProjectID: proj.ID, TaskRef: "T", SourceAgent: "codex-cli", TargetAgent: "kiro-cli", Classification: "sensitive"})
	close(resume)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestUpgradeKeepsLegacyCheckpointAndHistoricalFloor(t *testing.T) {
	svc, _, proj, base := newFindingsEnv(t, project.ScopeWork, "internal")
	ctx := context.Background()
	input := CreateCheckpointInput{ProjectID: proj.ID, TaskRef: "T"}
	old, err := svc.CreateCheckpoint(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	preview := HandoffPreviewInput{ProjectID: proj.ID, TaskRef: "T", SourceAgent: "codex-cli", TargetAgent: "kiro-cli", Classification: "sensitive"}
	if _, err := svc.GenerateHandoffPreview(ctx, preview); err != nil {
		t.Fatal(err)
	}
	scopeDir := filepath.Join(base, "state", "work")
	// Recreate the schema-v1 shape written before capture identity and durable task floors.
	checkpointFile := filepath.Join(scopeDir, "checkpoints", proj.ID, old.TaskID, old.ID+".json")
	var record map[string]json.RawMessage
	readFixtureJSON(t, checkpointFile, &record)
	for _, key := range []string{"repo_path", "git_common_dir", "registration_revision"} {
		delete(record, key)
	}
	writeFixtureJSON(t, checkpointFile, record)
	tasksFile := filepath.Join(scopeDir, "registry", "tasks.json")
	var tasks project.TaskStore
	readFixtureJSON(t, tasksFile, &tasks)
	tasks.Tasks[0].Classification = ""
	tasks.Tasks[0].ClassificationHistoryChecked = false
	writeFixtureJSON(t, tasksFile, tasks)
	fresh, err := svc.CreateCheckpoint(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	preview.SourceCheckpointID = fresh.ID
	preview.Classification = ""
	h, err := svc.GenerateHandoffPreview(ctx, preview)
	if err != nil || h.Classification != "sensitive" || h.MachineVerified.RepoPath != proj.RepoPath {
		t.Fatalf("new checkpoint after upgrade: %v, class=%s repo=%s", err, h.Classification, h.MachineVerified.RepoPath)
	}
	preview.SourceCheckpointID = old.ID
	h, err = svc.GenerateHandoffPreview(ctx, preview)
	if err != nil || h.MachineVerified.CaptureComplete || h.MachineVerified.RepoPath != "" || !strings.Contains(h.MarkdownPreview, "repository identity unknown") {
		t.Fatalf("legacy identity: err=%v, machine=%+v", err, h.MachineVerified)
	}
}

func readFixtureJSON(t *testing.T, path string, dst any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, dst); err != nil {
		t.Fatal(err)
	}
}
func writeFixtureJSON(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestEmptyHistoricalHandoffClassificationFailsClosedAndPreservesUncheckedMapping(t *testing.T) {
	svc, _, proj, base := newFindingsEnv(t, project.ScopeWork, "internal")
	ctx := context.Background()
	chk, err := svc.CreateCheckpoint(ctx, CreateCheckpointInput{ProjectID: proj.ID, TaskRef: "EMPTY-HIST"})
	if err != nil {
		t.Fatal(err)
	}
	hof, err := svc.GenerateHandoffPreview(ctx, HandoffPreviewInput{
		ProjectID: proj.ID, TaskRef: "EMPTY-HIST", SourceCheckpointID: chk.ID,
		SourceAgent: "codex-cli", TargetAgent: "kiro-cli",
	})
	if err != nil {
		t.Fatal(err)
	}

	scopeDir := filepath.Join(base, "state", "work")
	hofFile := filepath.Join(scopeDir, "handoffs", proj.ID, hof.TaskID, hof.ID+".json")
	var hRec map[string]any
	readFixtureJSON(t, hofFile, &hRec)
	hRec["classification"] = ""
	writeFixtureJSON(t, hofFile, hRec)

	tasksFile := filepath.Join(scopeDir, "registry", "tasks.json")
	var tasks project.TaskStore
	readFixtureJSON(t, tasksFile, &tasks)
	tasks.Tasks[0].Classification = ""
	tasks.Tasks[0].ClassificationHistoryChecked = false
	writeFixtureJSON(t, tasksFile, tasks)

	if _, err := svc.GenerateHandoffPreview(ctx, HandoffPreviewInput{
		ProjectID: proj.ID, TaskRef: "EMPTY-HIST", SourceCheckpointID: chk.ID,
		SourceAgent: "codex-cli", TargetAgent: "kiro-cli",
	}); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("GenerateHandoffPreview on empty historical classification err = %v, want ErrUnsupportedSchema", err)
	}

	var tasksAfter project.TaskStore
	readFixtureJSON(t, tasksFile, &tasksAfter)
	if tasksAfter.Tasks[0].ClassificationHistoryChecked || tasksAfter.Tasks[0].Classification != "" {
		t.Fatalf("tasks.json mutated after fail-closed rejection: %+v", tasksAfter.Tasks[0])
	}
}
