package handoff

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/agent-workbench/agent-workbench/internal/project"
)

func initTestGitRepo(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.name", "Test"},
		{"config", "user.email", "test@example.com"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"add", "main.go"},
		{"commit", "-m", "init"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func TestCheckpointLifecycleHostileTaskRefAndOptimisticNotes(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	store, err := project.NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}

	repo := initTestGitRepo(t, filepath.Join(base, "repo-alpha"))
	proj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopeWork,
		Name:                  "alpha",
		RepoPath:              repo,
		AllowedAgents:         []string{"codex-cli", "kiro-cli"},
		DefaultClassification: "sensitive",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Hostile task_ref must map to opaque task_<16-hex> storage directory and never escape.
	hostileRef := "../../etc/passwd"
	chk, err := svc.CreateCheckpoint(context.Background(), CreateCheckpointInput{
		ProjectID: proj.ID,
		TaskRef:   hostileRef,
	})
	if err != nil {
		t.Fatalf("CreateCheckpoint: %v", err)
	}
	if !IsValidCheckpointID(chk.ID) || !project.IsValidTaskID(chk.TaskID) || chk.TaskRef != hostileRef {
		t.Fatalf("unexpected checkpoint ids: %+v", chk)
	}
	if len(chk.ObservedTests) != 0 {
		t.Fatalf("expected empty observed_tests when unexecuted, got %+v", chk.ObservedTests)
	}
	if chk.Notes != nil {
		t.Fatalf("expected nil notes when omitted, got %+v", chk.Notes)
	}

	// Verify 0700 dirs & 0600 checkpoint file.
	chkFile := filepath.Join(stateDir, "work", "checkpoints", proj.ID, chk.TaskID, chk.ID+".json")
	info, err := os.Stat(chkFile)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("checkpoint file stat=(%v, %v), want 0600", info, err)
	}

	// Update notes from rev=0 -> rev=1.
	notes := AdvisoryNotes{
		Objective: "Finish milestone 3",
		Requirements: StructuredList{
			ListState: ListStateProvided,
			Items:     []ProvenanceItem{{Text: "Enforce sensitive non-downgrade", Provenance: "user"}},
		},
		AcceptanceCriteria: StructuredList{ListState: ListStateConfirmedEmpty},
		Constraints:        StructuredList{ListState: ListStateUnknown},
		ReportedTests: []ReportedTest{
			{Command: "go test ./...", Outcome: "passed", Summary: "agent claimed pass", Provenance: "agent"},
		},
	}
	updated, err := svc.UpdateCheckpointNotes(UpdateNotesInput{
		CheckpointID:          chk.ID,
		ExpectedNotesRevision: 0,
		AdvisoryNotes:         notes,
	})
	if err != nil {
		t.Fatalf("UpdateCheckpointNotes 0->1: %v", err)
	}
	if updated.Notes == nil || updated.Notes.NotesRevision != 1 {
		t.Fatalf("unexpected notes revision: %+v", updated.Notes)
	}

	// Stale revision must fail with ErrConflict.
	if _, err := svc.UpdateCheckpointNotes(UpdateNotesInput{
		CheckpointID:          chk.ID,
		ExpectedNotesRevision: 0,
		AdvisoryNotes:         notes,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on stale notes revision, got %v", err)
	}

	// Invalid list_state/items combination must fail with ErrInvalidInput.
	badNotes := notes
	badNotes.Requirements = StructuredList{ListState: ListStateConfirmedEmpty, Items: []ProvenanceItem{{Text: "oops", Provenance: "user"}}}
	if _, err := svc.UpdateCheckpointNotes(UpdateNotesInput{
		CheckpointID:          chk.ID,
		ExpectedNotesRevision: 1,
		AdvisoryNotes:         badNotes,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on confirmed_empty with items, got %v", err)
	}
}

func TestClassificationPolicyRecoveryBudgetAndFreshness(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	store, err := project.NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}

	repo := initTestGitRepo(t, filepath.Join(base, "repo-beta"))
	proj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopeWork,
		Name:                  "beta",
		RepoPath:              repo,
		AllowedAgents:         []string{"codex-cli", "kiro-cli"},
		DefaultClassification: "sensitive",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Recovery BEFORE any normal handoff or checkpoint exists must succeed and mark missing reasoning "unknown".
	recHof, err := svc.RecoverHandoff(context.Background(), RecoverHandoffInput{
		ProjectID:   proj.ID,
		TaskRef:     "TASK-99",
		SourceAgent: "codex-cli",
		TargetAgent: "kiro-cli",
		Mode:        ModeStandard,
	})
	if err != nil {
		t.Fatalf("RecoverHandoff: %v", err)
	}
	if recHof.HandoffKind != HandoffKindRecovery || recHof.LiveCheckpointID == "" || recHof.SourceCheckpointID != "" {
		t.Fatalf("unexpected recovery linkage: %+v", recHof)
	}
	if recHof.Classification != "sensitive" || recHof.AdvisoryAgentNotes.Objective != "unknown" || recHof.AdvisoryAgentNotes.Requirements.ListState != ListStateUnknown {
		t.Fatalf("expected sensitive classification and explicit unknown markers: %+v", recHof)
	}
	if !strings.Contains(recHof.MarkdownPreview, "Independently inspect repository files") || !strings.Contains(recHof.MarkdownPreview, "none observed") {
		t.Fatalf("markdown missing verification contract or none-observed marker:\n%s", recHof.MarkdownPreview)
	}

	// 2. Downgrading sensitive classification -> ErrPolicyDenied; disallowed agent -> ErrPolicyDenied.
	if _, err := svc.RecoverHandoff(context.Background(), RecoverHandoffInput{
		ProjectID:      proj.ID,
		TaskRef:        "TASK-99",
		SourceAgent:    "codex-cli",
		TargetAgent:    "kiro-cli",
		Classification: "internal",
	}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("expected ErrPolicyDenied on sensitive downgrade, got %v", err)
	}
	if _, err := svc.RecoverHandoff(context.Background(), RecoverHandoffInput{
		ProjectID:   proj.ID,
		TaskRef:     "TASK-99",
		SourceAgent: "codex-cli",
		TargetAgent: "agy-cli",
	}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("expected ErrPolicyDenied on unauthorized target agent, got %v", err)
	}

	// 3. Normal handoff with oversized notes trims optional sections into omitted_sections within quick 8 KiB ceiling.
	bigItem := strings.Repeat("assumption-detail-", 300)
	bigNotes := AdvisoryNotes{
		Objective:          "Trim to quick budget",
		Requirements:       StructuredList{ListState: ListStateConfirmedEmpty},
		AcceptanceCriteria: StructuredList{ListState: ListStateConfirmedEmpty},
		Constraints:        StructuredList{ListState: ListStateConfirmedEmpty},
		Assumptions:        []string{bigItem},
		Decisions:          []string{bigItem},
		Completed:          []string{bigItem},
	}
	chk2, err := svc.CreateCheckpoint(context.Background(), CreateCheckpointInput{
		ProjectID:     proj.ID,
		TaskRef:       "TASK-99",
		AdvisoryNotes: &bigNotes,
	})
	if err != nil {
		t.Fatal(err)
	}
	normHof, err := svc.GenerateHandoffPreview(context.Background(), HandoffPreviewInput{
		ProjectID:          proj.ID,
		TaskRef:            "TASK-99",
		SourceCheckpointID: chk2.ID,
		SourceAgent:        "codex-cli",
		TargetAgent:        "kiro-cli",
		Mode:               ModeQuick,
	})
	if err != nil {
		t.Fatalf("GenerateHandoffPreview: %v", err)
	}
	if len(normHof.MarkdownPreview) > QuickMaxBytes || len(normHof.OmittedSections) == 0 {
		t.Fatalf("expected trimmed markdown <= %d with omitted_sections, got len=%d omitted=%v", QuickMaxBytes, len(normHof.MarkdownPreview), normHof.OmittedSections)
	}
	if strings.Contains(normHof.MarkdownPreview, "<script>") {
		t.Fatalf("unexpected raw script tag")
	}

	// 4. Freshness rules: incomplete/changed -> unknown; untracked or fingerprint mismatch -> stale.
	sample := []ObservedTest{{Status: "observed", CommandRef: "go test", ExitCode: 0, ObservedAt: time.Now().UTC(), TestWorktreeFingerprint: "sha256:abc"}}
	if got := EvaluateObservedTestFreshness(sample, false, false, "sha256:abc", 0); got[0].Status != "unknown" {
		t.Fatalf("incomplete capture status = %s, want unknown", got[0].Status)
	}
	if got := EvaluateObservedTestFreshness(sample, true, true, "sha256:abc", 0); got[0].Status != "unknown" {
		t.Fatalf("changed_during_capture status = %s, want unknown", got[0].Status)
	}
	if got := EvaluateObservedTestFreshness(sample, true, false, "sha256:abc", 1); got[0].Status != "stale" {
		t.Fatalf("untracked file status = %s, want stale", got[0].Status)
	}
	if got := EvaluateObservedTestFreshness(sample, true, false, "sha256:def", 0); got[0].Status != "stale" {
		t.Fatalf("fingerprint mismatch status = %s, want stale", got[0].Status)
	}
	if got := EvaluateObservedTestFreshness(sample, true, false, "sha256:abc", 0); got[0].Status != "observed" {
		t.Fatalf("fresh status = %s, want observed", got[0].Status)
	}

	// 5. Cross-scope tampered handoff file fails closed on ListHandoffs.
	hofFile := filepath.Join(stateDir, "work", "handoffs", proj.ID, normHof.TaskID, normHof.ID+".json")
	if err := os.WriteFile(hofFile, []byte(`{"schema_version":1,"id":"`+normHof.ID+`","scope":"personal"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ListHandoffs(proj.ID, project.ScopeWork); !errors.Is(err, ErrCrossScopeConflict) {
		t.Fatalf("expected ErrCrossScopeConflict on tampered scope, got %v", err)
	}
}

func TestUTF8BudgetReservationPathMatchAndMissingLock(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	store, err := project.NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}

	repo := initTestGitRepo(t, filepath.Join(base, "repo-gamma"))
	proj, err := store.AddProject(project.AddProjectInput{
		Scope:         project.ScopePersonal,
		Name:          "gamma",
		RepoPath:      repo,
		AllowedAgents: []string{"codex-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Dirty tracked file so ChangedFiles and DiffStat are populated.
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Oversized multi-byte UTF-8 objective/requirements in quick mode preserves valid UTF-8 and MinVerificationContract.
	utf8Chunk := strings.Repeat("日本語テスト·🚀", 800)
	chk, err := svc.CreateCheckpoint(context.Background(), CreateCheckpointInput{
		ProjectID: proj.ID,
		TaskRef:   "TASK-UTF8",
		AdvisoryNotes: &AdvisoryNotes{
			Objective: utf8Chunk,
			Requirements: StructuredList{
				ListState: ListStateProvided,
				Items:     []ProvenanceItem{{Text: utf8Chunk, Provenance: "user"}},
			},
			AcceptanceCriteria: StructuredList{ListState: ListStateConfirmedEmpty},
			Constraints:        StructuredList{ListState: ListStateConfirmedEmpty},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(chk.ChangedFiles) == 0 || chk.DiffStat == "" {
		t.Fatalf("expected ChangedFiles and DiffStat on checkpoint, got %+v", chk)
	}

	hof, err := svc.GenerateHandoffPreview(context.Background(), HandoffPreviewInput{
		ProjectID:   proj.ID,
		TaskRef:     "TASK-UTF8",
		SourceAgent: "codex-cli",
		TargetAgent: "codex-cli",
		Mode:        ModeQuick,
	})
	if err != nil {
		t.Fatalf("GenerateHandoffPreview UTF-8: %v", err)
	}
	if len(hof.MarkdownPreview) > QuickMaxBytes || !utf8.ValidString(hof.MarkdownPreview) {
		t.Fatalf("invalid UTF-8 or exceeded QuickMaxBytes: len=%d valid=%t", len(hof.MarkdownPreview), utf8.ValidString(hof.MarkdownPreview))
	}
	if !strings.Contains(hof.MarkdownPreview, MinVerificationContract) {
		t.Fatalf("MinVerificationContract truncated away:\n%s", hof.MarkdownPreview)
	}

	// 2. Consecutive recovery preserves prior checkpoint notes even after an empty live checkpoint exists.
	rec1, err := svc.RecoverHandoff(context.Background(), RecoverHandoffInput{
		ProjectID:   proj.ID,
		TaskRef:     "TASK-UTF8",
		SourceAgent: "codex-cli",
		TargetAgent: "codex-cli",
	})
	if err != nil || rec1.SourceNotesRevision != 1 {
		t.Fatalf("rec1 expected SourceNotesRevision=1, got err=%v hof=%+v", err, rec1)
	}
	rec2, err := svc.RecoverHandoff(context.Background(), RecoverHandoffInput{
		ProjectID:   proj.ID,
		TaskRef:     "TASK-UTF8",
		SourceAgent: "codex-cli",
		TargetAgent: "codex-cli",
	})
	if err != nil || rec2.SourceNotesRevision != 1 {
		t.Fatalf("rec2 expected preserved SourceNotesRevision=1, got err=%v hof=%+v", err, rec2)
	}

	// 3. Single-segment validation on exported project helpers.
	if _, _, err := project.OpenDirAtReadOnly(int(os.Stdin.Fd()), "../bad"); !errors.Is(err, project.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on traversal segment, got %v", err)
	}

	// 4. Record path mismatch (wrong task_id) fails closed.
	chkPath := filepath.Join(stateDir, "personal", "checkpoints", proj.ID, chk.TaskID, chk.ID+".json")
	if err := os.WriteFile(chkPath, []byte(`{"schema_version":1,"id":"`+chk.ID+`","project_id":"`+proj.ID+`","task_id":"task_0000000000000000","scope":"personal"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ListCheckpoints(proj.ID, project.ScopePersonal); !errors.Is(err, ErrCrossScopeConflict) {
		t.Fatalf("expected ErrCrossScopeConflict on task_id mismatch, got %v", err)
	}

	// 5. Populated checkpoints dir with missing .lock (and empty registry) fails closed.
	_ = os.RemoveAll(filepath.Join(stateDir, "personal", "registry"))
	_ = os.Remove(filepath.Join(stateDir, "personal", ".lock"))
	if _, err := svc.ListCheckpoints(proj.ID, project.ScopePersonal); !errors.Is(err, project.ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions when .lock missing with populated checkpoints, got %v", err)
	}
}
