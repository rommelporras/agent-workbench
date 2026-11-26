package redaction

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

func initTestRepo(t *testing.T, dir string) string {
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

func TestFullArtifactScannerMasksSecretsAcrossBodyAndMetadata(t *testing.T) {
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

	repo := initTestRepo(t, filepath.Join(base, "repo-sec"))
	// Branch name and untracked filename both contain synthetic secrets (built via concat so repo privacy scan stays clean).
	fakeAWS := "AKIA" + "IOSFODNN7EXAMPL1"
	fakeGH := "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
	fakePEM := "-----BEGIN " + "RSA PRIVATE" + " KEY-----"
	branchName := "feat/" + fakeAWS
	cmd := exec.Command("git", "checkout", "-b", branchName)
	cmd.Dir = repo
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git checkout: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(repo, fakeGH+".txt"), []byte("clean\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	proj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopeWork,
		Name:                  "sec",
		RepoPath:              repo,
		AllowedAgents:         []string{"kiro-cli", "codex-cli"},
		DefaultClassification: "internal",
	})
	if err != nil {
		t.Fatal(err)
	}
	notes := handoff.AdvisoryNotes{
		Objective:          "Check key " + fakePEM,
		Requirements:       handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
		AcceptanceCriteria: handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
		Constraints:        handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
	}
	chk, err := hofSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID:     proj.ID,
		TaskRef:       "SEC-1",
		AdvisoryNotes: &notes,
	})
	if err != nil {
		t.Fatal(err)
	}
	hof, err := hofSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID:          proj.ID,
		TaskRef:            "SEC-1",
		SourceCheckpointID: chk.ID,
		SourceAgent:        "codex-cli",
		TargetAgent:        "kiro-cli",
	})
	if err != nil {
		t.Fatal(err)
	}

	rep, err := redSvc.PreviewRedaction(PreviewInput{HandoffID: hof.ID})
	if err != nil {
		t.Fatalf("PreviewRedaction: %v", err)
	}
	if rep.ScanOutcome != OutcomeFailed || len(rep.Findings) < 3 {
		t.Fatalf("expected failed scan with >=3 findings (branch, filename, objective), got outcome=%s findings=%+v", rep.ScanOutcome, rep.Findings)
	}
	for _, f := range rep.Findings {
		if strings.Contains(f.RedactedPreview, fakeAWS) || strings.Contains(f.RedactedPreview, fakeGH) || strings.Contains(f.RedactedPreview, fakePEM) {
			t.Fatalf("redacted_preview leaked raw secret: %+v", f)
		}
		if !strings.Contains(f.RedactedPreview, "[REDACTED:") {
			t.Fatalf("expected [REDACTED:...] marker in %+v", f)
		}
	}
	if _, err := redSvc.ApproveRedaction(ApproveInput{ReportID: rep.ID}); !errors.Is(err, ErrScanFailed) {
		t.Fatalf("approving failed scan err = %v, want ErrScanFailed", err)
	}
}

func TestSensitivePolicyBlockingApprovalInvalidationAndAtomicExport(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	store, err := project.NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	hofSvc, err := handoff.NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 26, 2, 0, 0, 0, time.UTC)
	var clipOut string
	redSvc, err := NewService(store, hofSvc)
	if err != nil {
		t.Fatal(err)
	}
	redSvc = redSvc.WithNow(func() time.Time { return now }).WithClipboard(func(s string) error {
		clipOut = s
		return nil
	})

	repo := initTestRepo(t, filepath.Join(base, "repo-pol"))
	proj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopeWork,
		Name:                  "pol",
		RepoPath:              repo,
		AllowedAgents:         []string{"kiro-cli", "codex-cli"},
		DefaultClassification: "sensitive",
	})
	if err != nil {
		t.Fatal(err)
	}
	notes := handoff.AdvisoryNotes{
		Objective:          "Clean sensitive handoff",
		Requirements:       handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
		AcceptanceCriteria: handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
		Constraints:        handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
	}
	chk, err := hofSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID:     proj.ID,
		TaskRef:       "POL-1",
		AdvisoryNotes: &notes,
	})
	if err != nil {
		t.Fatal(err)
	}
	hof, err := hofSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID:          proj.ID,
		TaskRef:            "POL-1",
		SourceCheckpointID: chk.ID,
		SourceAgent:        "codex-cli",
		TargetAgent:        "kiro-cli",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Sensitive work task blocked for personal agent (codex-cli) and for clipboard channel.
	blockedAgent, err := redSvc.PreviewRedaction(PreviewInput{HandoffID: hof.ID, TargetAgent: "codex-cli", DeliveryChannel: ChannelFile})
	if err != nil || !blockedAgent.BlockedByPolicy {
		t.Fatalf("expected blocked_by_policy for codex-cli on sensitive work task, err=%v rep=%+v", err, blockedAgent)
	}
	if _, err := redSvc.ApproveRedaction(ApproveInput{ReportID: blockedAgent.ID}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("approving policy-blocked report err = %v, want ErrPolicyDenied", err)
	}

	blockedClip, err := redSvc.PreviewRedaction(PreviewInput{HandoffID: hof.ID, TargetAgent: "kiro-cli", DeliveryChannel: ChannelClipboard})
	if err != nil || !blockedClip.BlockedByPolicy {
		t.Fatalf("expected blocked_by_policy for clipboard on sensitive task, err=%v rep=%+v", err, blockedClip)
	}

	// 2. Clean kiro-cli + file report succeeds, approves, and rejects channel/agent/scanner/expiry/notes drift.
	rep, err := redSvc.PreviewRedaction(PreviewInput{HandoffID: hof.ID, TargetAgent: "kiro-cli", DeliveryChannel: ChannelFile})
	if err != nil || rep.ScanOutcome != OutcomePassed || rep.BlockedByPolicy {
		t.Fatalf("expected clean eligible report, err=%v rep=%+v", err, rep)
	}
	// Unapproved export fails closed.
	if _, err := redSvc.ExportHandoff(ExportInput{HandoffID: hof.ID, ReportID: rep.ID}); !errors.Is(err, ErrApprovalInvalid) {
		t.Fatalf("unapproved export err = %v, want ErrApprovalInvalid", err)
	}
	if _, err := redSvc.ApproveRedaction(ApproveInput{ReportID: rep.ID}); err != nil {
		t.Fatal(err)
	}

	// Channel mismatch -> ErrApprovalInvalid (or ErrPolicyDenied for sensitive clipboard).
	if _, err := redSvc.ExportHandoff(ExportInput{HandoffID: hof.ID, ReportID: rep.ID, DeliveryChannel: ChannelClipboard}); err == nil {
		t.Fatalf("expected channel mismatch / policy denial on export")
	}
	// Target agent mismatch -> ErrPolicyDenied or ErrApprovalInvalid.
	if _, err := redSvc.ExportHandoff(ExportInput{HandoffID: hof.ID, ReportID: rep.ID, TargetAgent: "kiro-ide"}); err == nil {
		t.Fatalf("expected target agent mismatch error")
	}
	// Scanner revision bump -> ErrApprovalInvalid.
	if _, err := redSvc.WithScannerRevision(DefaultScannerRevision + 1).ExportHandoff(ExportInput{HandoffID: hof.ID, ReportID: rep.ID}); !errors.Is(err, ErrApprovalInvalid) {
		t.Fatalf("scanner revision drift err = %v, want ErrApprovalInvalid", err)
	}
	// Expired approval -> ErrApprovalInvalid.
	if _, err := redSvc.WithNow(func() time.Time { return now.Add(DefaultApprovalTTL + time.Minute) }).ExportHandoff(ExportInput{HandoffID: hof.ID, ReportID: rep.ID}); !errors.Is(err, ErrApprovalInvalid) {
		t.Fatalf("expired approval err = %v, want ErrApprovalInvalid", err)
	}

	// Valid export succeeds, writes 0600 file under <scope>/exports/<proj>/<task>/<exp>.md, never inside repo.
	res, err := redSvc.ExportHandoff(ExportInput{HandoffID: hof.ID, ReportID: rep.ID})
	if err != nil {
		t.Fatalf("ExportHandoff: %v", err)
	}
	if !strings.HasPrefix(res.ExportPath, filepath.Join(stateDir, "work", "exports", proj.ID, hof.TaskID)) || clipOut != "" {
		t.Fatalf("unexpected export path %q or clipOut %q", res.ExportPath, clipOut)
	}
	info, err := os.Stat(res.ExportPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("export file stat=(%v, %v), want 0600", info, err)
	}

	// Editing checkpoint notes invalidates prior approval via notes_revision drift.
	notes.Objective = "Updated objective after approval"
	if _, err := hofSvc.UpdateCheckpointNotes(handoff.UpdateNotesInput{
		CheckpointID:          chk.ID,
		ExpectedNotesRevision: 1,
		AdvisoryNotes:         notes,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := redSvc.ExportHandoff(ExportInput{HandoffID: hof.ID, ReportID: rep.ID}); !errors.Is(err, ErrApprovalInvalid) {
		t.Fatalf("notes_revision drift err = %v, want ErrApprovalInvalid", err)
	}

	// Missing .lock with populated exports/redactions fails closed.
	_ = os.Remove(filepath.Join(stateDir, "work", ".lock"))
	if _, err := redSvc.GetReport(rep.ID); !errors.Is(err, project.ErrInsecurePermissions) {
		t.Fatalf("missing lock err = %v, want ErrInsecurePermissions", err)
	}
}

func TestRedactionAuditFixesAdjacentSecretsStaleHandoffAndBindingOrder(t *testing.T) {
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

	// 1. Adjacent secrets + multi-byte UTF-8 runes never leak neighboring secrets or split UTF-8.
	s1 := "AKIA" + "IOSFODNN7EXAMPL2"
	s2 := "ghp_" + "ZYXWVUTSRQPONMLKJIHGFEDCBA123456"
	payload := "prefix-日本語-" + s1 + "," + s2 + "-日本語-suffix"
	findings := ScanArtifact(handoff.Handoff{}, payload)
	if len(findings) < 2 {
		t.Fatalf("expected >=2 findings, got %+v", findings)
	}
	for _, f := range findings {
		if strings.Contains(f.RedactedPreview, s1) || strings.Contains(f.RedactedPreview, s2) {
			t.Fatalf("adjacent secret leaked in preview: %+v", f)
		}
	}

	// 2. Stale handoff notes_revision cannot bypass PreviewRedaction or ExportHandoff;
	// and failed ExportHandoff with Approve:true must not persist ApprovedByUser=true.
	repo := initTestRepo(t, filepath.Join(base, "repo-audit"))
	proj, err := store.AddProject(project.AddProjectInput{
		Scope: project.ScopeWork, Name: "aud", RepoPath: repo,
		AllowedAgents: []string{"kiro-cli", "kiro-ide"}, DefaultClassification: "internal",
	})
	if err != nil {
		t.Fatal(err)
	}
	notes := handoff.AdvisoryNotes{
		Objective:          "v1",
		Requirements:       handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
		AcceptanceCriteria: handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
		Constraints:        handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
	}
	chk, err := hofSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID: proj.ID, TaskRef: "AUD-1", AdvisoryNotes: &notes,
	})
	if err != nil {
		t.Fatal(err)
	}
	hof, err := hofSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID: proj.ID, TaskRef: "AUD-1", SourceCheckpointID: chk.ID,
		SourceAgent: "kiro-cli", TargetAgent: "kiro-cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := redSvc.PreviewRedaction(PreviewInput{HandoffID: hof.ID, TargetAgent: "kiro-cli", DeliveryChannel: ChannelFile})
	if err != nil {
		t.Fatal(err)
	}

	// Mismatched target_agent with Approve:true must fail AND keep ApprovedByUser == false on disk.
	if _, err := redSvc.ExportHandoff(ExportInput{HandoffID: hof.ID, ReportID: rep.ID, TargetAgent: "kiro-ide", Approve: true}); !errors.Is(err, ErrApprovalInvalid) {
		t.Fatalf("mismatched agent err = %v, want ErrApprovalInvalid", err)
	}
	reloaded, err := redSvc.GetReport(rep.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.ApprovedByUser {
		t.Fatalf("ApprovedByUser must remain false when binding checks fail")
	}

	// Updating checkpoint notes invalidates PreviewRedaction on stale hof_1.
	notes.Objective = "v2"
	if _, err := hofSvc.UpdateCheckpointNotes(handoff.UpdateNotesInput{
		CheckpointID: chk.ID, ExpectedNotesRevision: 1, AdvisoryNotes: notes,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := redSvc.PreviewRedaction(PreviewInput{HandoffID: hof.ID}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale handoff PreviewRedaction err = %v, want ErrConflict", err)
	}
}

func TestCodexM4FindingsLegacyFloorPayloadAlignmentCarriedForwardApproveAndPEM(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	store, err := project.NewStore(stateDir)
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

	// Finding 5: PEM header followed by body bytes must never expose body bytes in redacted_preview.
	pemPayload := "-----BEGIN " + "RSA PRIVATE" + " KEY-----\nMIIEowIBAAKCAQEAsecretbody"
	pemFindings := ScanArtifact(handoff.Handoff{}, pemPayload)
	if len(pemFindings) != 1 || pemFindings[0].RedactedPreview != "[REDACTED:private_key_header]" {
		t.Fatalf("unexpected PEM finding: %+v", pemFindings)
	}

	repo := initTestRepo(t, filepath.Join(base, "repo-codex"))
	proj, err := store.AddProject(project.AddProjectInput{
		Scope: project.ScopeWork, Name: "codex-m4", RepoPath: repo,
		AllowedAgents: []string{"kiro-cli", "kiro-ide"}, DefaultClassification: "internal",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Finding 1 & 2: Legacy internal handoff + subsequent sensitive handoff + tasks.json reset to pre-upgrade.
	chkA, err := hofSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID: proj.ID, TaskRef: "CM4-1",
		AdvisoryNotes: &handoff.AdvisoryNotes{
			Objective:          "A notes",
			Requirements:       handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
			AcceptanceCriteria: handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
			Constraints:        handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	oldInternalHof, err := hofSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID: proj.ID, TaskRef: "CM4-1", SourceCheckpointID: chkA.ID,
		SourceAgent: "kiro-cli", TargetAgent: "kiro-cli", Classification: "internal",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hofSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID: proj.ID, TaskRef: "CM4-1", SourceCheckpointID: chkA.ID,
		SourceAgent: "kiro-cli", TargetAgent: "kiro-cli", Classification: "sensitive",
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate 93fc314 tasks.json lacking persisted classification floor.
	tasksPath := filepath.Join(stateDir, "work", "registry", "tasks.json")
	rawTasks, err := os.ReadFile(tasksPath)
	if err != nil {
		t.Fatal(err)
	}
	patchedTasks := strings.ReplaceAll(string(rawTasks), `"classification": "sensitive"`, `"classification": ""`)
	patchedTasks = strings.ReplaceAll(patchedTasks, `"classification_history_checked": true`, `"classification_history_checked": false`)
	if err := os.WriteFile(tasksPath, []byte(patchedTasks), 0o600); err != nil {
		t.Fatal(err)
	}

	// Finding 1: PreviewRedaction on older internal handoff reconciles historical sensitive floor & blocks clipboard.
	clipRep, err := redSvc.PreviewRedaction(PreviewInput{
		HandoffID: oldInternalHof.ID, DeliveryChannel: ChannelClipboard,
	})
	if err != nil {
		t.Fatalf("PreviewRedaction legacy floor: %v", err)
	}
	if clipRep.EffectiveClassification != "sensitive" || !clipRep.BlockedByPolicy {
		t.Fatalf("expected sensitive & blocked clipboard, got class=%s blocked=%v", clipRep.EffectiveClassification, clipRep.BlockedByPolicy)
	}

	// Finding 2: Exporting oldInternalHof (which had internal & kiro-cli) with target kiro-ide produces
	// delivered Markdown naming both `sensitive` and `kiro-ide`, matching report & result.
	fileRep, err := redSvc.PreviewRedaction(PreviewInput{
		HandoffID: oldInternalHof.ID, TargetAgent: "kiro-ide", DeliveryChannel: ChannelFile,
	})
	if err != nil || fileRep.EffectiveClassification != "sensitive" || fileRep.BlockedByPolicy {
		t.Fatalf("expected eligible sensitive file report, err=%v rep=%+v", err, fileRep)
	}
	expRes, err := redSvc.ExportHandoff(ExportInput{HandoffID: oldInternalHof.ID, ReportID: fileRep.ID, Approve: true})
	if err != nil {
		t.Fatalf("ExportHandoff aligned payload: %v", err)
	}
	exportedBytes, err := os.ReadFile(expRes.ExportPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(exportedBytes), "`sensitive`") || !strings.Contains(string(exportedBytes), "`kiro-ide`") {
		t.Fatalf("delivered markdown mismatched approved metadata:\n%s", string(exportedBytes))
	}

	// Finding 3: Carried-forward notes (chkB has no notes, notes carried from chkA).
	// Adding notes to chkB invalidates carried-forward approval!
	chkB, err := hofSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID: proj.ID, TaskRef: "CM4-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	carriedHof, err := hofSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID: proj.ID, TaskRef: "CM4-1", SourceAgent: "kiro-cli", TargetAgent: "kiro-cli",
	})
	if err != nil || carriedHof.NotesCheckpointID != chkA.ID || carriedHof.SourceCheckpointID != chkB.ID {
		t.Fatalf("expected carried-forward handoff from chkA->chkB, err=%v hof=%+v", err, carriedHof)
	}
	carriedRep, err := redSvc.PreviewRedaction(PreviewInput{HandoffID: carriedHof.ID, TargetAgent: "kiro-cli", DeliveryChannel: ChannelFile})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := redSvc.ApproveRedaction(ApproveInput{ReportID: carriedRep.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := hofSvc.UpdateCheckpointNotes(handoff.UpdateNotesInput{
		CheckpointID: chkB.ID, ExpectedNotesRevision: 0,
		AdvisoryNotes: handoff.AdvisoryNotes{
			Objective:          "B now has notes",
			Requirements:       handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
			AcceptanceCriteria: handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
			Constraints:        handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := redSvc.ExportHandoff(ExportInput{HandoffID: carriedHof.ID, ReportID: carriedRep.ID}); !errors.Is(err, ErrApprovalInvalid) {
		t.Fatalf("carried-forward evidence notes drift err = %v, want ErrApprovalInvalid", err)
	}

	// Finding 4: Standalone ApproveRedaction rejects stale report and leaves ApprovedByUser == false.
	freshHof, err := hofSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID: proj.ID, TaskRef: "CM4-1", SourceCheckpointID: chkB.ID,
		SourceAgent: "kiro-cli", TargetAgent: "kiro-cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	staleRep, err := redSvc.PreviewRedaction(PreviewInput{HandoffID: freshHof.ID, TargetAgent: "kiro-cli", DeliveryChannel: ChannelFile})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hofSvc.UpdateCheckpointNotes(handoff.UpdateNotesInput{
		CheckpointID: chkB.ID, ExpectedNotesRevision: 1,
		AdvisoryNotes: handoff.AdvisoryNotes{
			Objective:          "B edited after preview",
			Requirements:       handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
			AcceptanceCriteria: handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
			Constraints:        handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := redSvc.ApproveRedaction(ApproveInput{ReportID: staleRep.ID}); !errors.Is(err, ErrApprovalInvalid) {
		t.Fatalf("standalone ApproveRedaction on stale report err = %v, want ErrApprovalInvalid", err)
	}
	reloaded, err := redSvc.GetReport(staleRep.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.ApprovedByUser {
		t.Fatalf("ApproveRedaction must not persist ApprovedByUser=true for stale report")
	}
}

func TestLegacy93fc314HandoffRebindExportTreatsIdentityUnknown(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	store, err := project.NewStore(stateDir)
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

	repoA := initTestRepo(t, filepath.Join(base, "repo-a"))
	repoB := initTestRepo(t, filepath.Join(base, "repo-b"))
	proj, err := store.AddProject(project.AddProjectInput{
		Scope: project.ScopeWork, Name: "legacy-rebind", RepoPath: repoA,
		AllowedAgents: []string{"kiro-cli"}, DefaultClassification: "internal",
	})
	if err != nil {
		t.Fatal(err)
	}
	chkA, err := hofSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID: proj.ID, TaskRef: "LEG-1",
		AdvisoryNotes: &handoff.AdvisoryNotes{
			Objective:          "Legacy 93fc314 handoff",
			Requirements:       handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
			AcceptanceCriteria: handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
			Constraints:        handoff.StructuredList{ListState: handoff.ListStateConfirmedEmpty},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Rebind project from A to B, then simulate a 93fc314-written handoff that paired repoB's path
	// with repoA's HEAD, registration_revision=0, empty git_common_dir, and capture_complete=true.
	if _, err := store.RebindProject(project.RebindProjectInput{
		ID: proj.ID, NewRepoPath: repoB, ExpectedRevision: 1,
	}); err != nil {
		t.Fatal(err)
	}
	legacyHof, err := hofSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID: proj.ID, TaskRef: "LEG-1", SourceCheckpointID: chkA.ID,
		SourceAgent: "kiro-cli", TargetAgent: "kiro-cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	legacyHof.MachineVerified.RepoPath = repoB
	legacyHof.MachineVerified.GitCommonDir = ""
	legacyHof.MachineVerified.RegistrationRevision = 0
	legacyHof.MachineVerified.CaptureComplete = true
	hofPath := filepath.Join(stateDir, "work", "handoffs", proj.ID, legacyHof.TaskID, legacyHof.ID+".json")
	if err := os.WriteFile(hofPath, mustMarshalJSON(t, legacyHof), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := redSvc.PreviewRedaction(PreviewInput{HandoffID: legacyHof.ID, DeliveryChannel: ChannelFile})
	if err != nil {
		t.Fatalf("PreviewRedaction: %v", err)
	}
	res, err := redSvc.ExportHandoff(ExportInput{HandoffID: legacyHof.ID, ReportID: rep.ID, Approve: true})
	if err != nil {
		t.Fatalf("ExportHandoff: %v", err)
	}
	exported, err := os.ReadFile(res.ExportPath)
	if err != nil {
		t.Fatal(err)
	}
	md := string(exported)
	if strings.Contains(md, repoB) {
		t.Fatalf("exported markdown leaked rebound repoB path:\n%s", md)
	}
	if !strings.Contains(md, "- **Repository:** unknown") || !strings.Contains(md, "- **Capture Complete:** `false`") {
		t.Fatalf("exported markdown must mark repository unknown and capture_complete false:\n%s", md)
	}
}

func TestEmptyHistoricalHandoffClassificationFailsClosedInRedaction(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	store, err := project.NewStore(stateDir)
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
		Scope: project.ScopeWork, Name: "empty-hist", RepoPath: repo,
		AllowedAgents: []string{"kiro-cli"}, DefaultClassification: "internal",
	})
	if err != nil {
		t.Fatal(err)
	}
	chk, err := hofSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID: proj.ID, TaskRef: "HIST-EMPTY",
	})
	if err != nil {
		t.Fatal(err)
	}
	h1, err := hofSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID: proj.ID, TaskRef: "HIST-EMPTY", SourceCheckpointID: chk.ID,
		SourceAgent: "kiro-cli", TargetAgent: "kiro-cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	h2, err := hofSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID: proj.ID, TaskRef: "HIST-EMPTY", SourceCheckpointID: chk.ID,
		SourceAgent: "kiro-cli", TargetAgent: "kiro-cli",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Corrupt h1 classification to empty "" and mark task unchecked; PreviewRedaction on h2 must fail closed
	// with ErrUnsupportedSchema and MUST NOT mark ClassificationHistoryChecked = true.
	h1Path := filepath.Join(stateDir, "work", "handoffs", proj.ID, h1.TaskID, h1.ID+".json")
	rawH1, err := os.ReadFile(h1Path)
	if err != nil {
		t.Fatal(err)
	}
	var h1Map map[string]any
	if err := json.Unmarshal(rawH1, &h1Map); err != nil {
		t.Fatal(err)
	}
	h1Map["classification"] = ""
	if err := os.WriteFile(h1Path, mustMarshalJSON(t, h1Map), 0o600); err != nil {
		t.Fatal(err)
	}

	tasksPath := filepath.Join(stateDir, "work", "registry", "tasks.json")
	rawTasks, err := os.ReadFile(tasksPath)
	if err != nil {
		t.Fatal(err)
	}
	var tasks project.TaskStore
	if err := json.Unmarshal(rawTasks, &tasks); err != nil {
		t.Fatal(err)
	}
	tasks.Tasks[0].Classification = ""
	tasks.Tasks[0].ClassificationHistoryChecked = false
	if err := os.WriteFile(tasksPath, mustMarshalJSON(t, tasks), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := redSvc.PreviewRedaction(PreviewInput{HandoffID: h2.ID, DeliveryChannel: ChannelFile}); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("PreviewRedaction on empty historical classification err = %v, want ErrUnsupportedSchema", err)
	}

	rawAfter, err := os.ReadFile(tasksPath)
	if err != nil {
		t.Fatal(err)
	}
	var tasksAfter project.TaskStore
	if err := json.Unmarshal(rawAfter, &tasksAfter); err != nil {
		t.Fatal(err)
	}
	if tasksAfter.Tasks[0].ClassificationHistoryChecked || tasksAfter.Tasks[0].Classification != "" {
		t.Fatalf("tasks.json mutated after fail-closed redaction preview: %+v", tasksAfter.Tasks[0])
	}

	// Even when ClassificationHistoryChecked is true, empty target handoff classification must fail closed.
	h2Path := filepath.Join(stateDir, "work", "handoffs", proj.ID, h2.TaskID, h2.ID+".json")
	rawH2, err := os.ReadFile(h2Path)
	if err != nil {
		t.Fatal(err)
	}
	var h2Map map[string]any
	if err := json.Unmarshal(rawH2, &h2Map); err != nil {
		t.Fatal(err)
	}
	h2Map["classification"] = ""
	if err := os.WriteFile(h2Path, mustMarshalJSON(t, h2Map), 0o600); err != nil {
		t.Fatal(err)
	}
	tasksAfter.Tasks[0].Classification = "internal"
	tasksAfter.Tasks[0].ClassificationHistoryChecked = true
	if err := os.WriteFile(tasksPath, mustMarshalJSON(t, tasksAfter), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := redSvc.PreviewRedaction(PreviewInput{HandoffID: h2.ID, DeliveryChannel: ChannelFile}); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("PreviewRedaction on checked task with empty target classification err = %v, want ErrUnsupportedSchema", err)
	}
}

func TestScannerRevision2RulesObservedTestsAndPriorApprovalInvalidation(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	store, err := project.NewStore(stateDir)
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

	// 1. Standalone 12-digit AWS account IDs redact only the digit span without matching Git SHAs or >12 digit numbers.
	// Concatenated literals keep privacy-scan.sh clean on tracked test files.
	acct1 := "123456" + "789012"
	acct2 := "111122" + "223333"
	acct3 := "444455" + "556666"
	fakeSHA := "012345" + "678901abcdef9876543210987654321012"
	longNum := "123456" + "7890123"
	red := RedactText("acct-" + acct1 + " ids " + acct2 + "," + acct3 + " sha=" + fakeSHA + " long=" + longNum)
	if !strings.Contains(red, "acct-[REDACTED:aws_account_id] ids [REDACTED:aws_account_id],[REDACTED:aws_account_id]") {
		t.Fatalf("unexpected 12-digit redaction result: %q", red)
	}
	if !strings.Contains(red, "sha="+fakeSHA) {
		t.Fatalf("Git SHA falsely redacted as aws_account_id: %q", red)
	}
	if !strings.Contains(red, "long="+longNum) {
		t.Fatalf("13-digit number falsely redacted as aws_account_id: %q", red)
	}

	// 2. Quoted generic_secret_assignment catches secrets containing spaces and symbols.
	quotedFindings := ScanText("notes", `password="p@ss word! #42" api_key='tok$n space 1'`)
	if len(quotedFindings) != 2 || quotedFindings[0].RuleID != "generic_secret_assignment" || quotedFindings[1].RuleID != "generic_secret_assignment" {
		t.Fatalf("expected 2 generic_secret_assignment findings, got %+v", quotedFindings)
	}

	// 3. ObservedTests[].CommandRef is scanned even under quick byte budget where Markdown omits ObservedTests.
	fakeAWS := "AKIA" + "IOSFODNN7EXAMPLE"
	hQuick := handoff.Handoff{
		Mode: handoff.ModeQuick,
		AdvisoryAgentNotes: handoff.AdvisoryNotes{
			Objective: "verify observed test command_ref scan under tight budget",
		},
		MachineVerified: handoff.MachineVerifiedState{
			RepoPath:             "/tmp/repo",
			GitCommonDir:         "/tmp/repo/.git",
			RegistrationRevision: 1,
			DiffStat:             strings.Repeat("d", handoff.QuickMaxBytes),
			ObservedTests: []handoff.ObservedTest{{
				CommandRef: "AWS_ACCESS_KEY_ID=" + fakeAWS + " go test ./...",
				Status:     "passed",
			}},
		},
	}
	_, payloadQuick, _ := BuildExportPayload(hQuick, "internal", "kiro-cli")
	if strings.Contains(payloadQuick, fakeAWS) {
		t.Fatalf("expected quick-budget markdown to omit ObservedTests secret, got %q", payloadQuick)
	}
	quickFindings := ScanArtifact(hQuick, payloadQuick)
	foundCmdRef := false
	for _, f := range quickFindings {
		if f.Location == "machine_verified.observed_tests[0].command_ref" && f.RuleID == "aws_access_key" {
			foundCmdRef = true
			break
		}
	}
	if !foundCmdRef {
		t.Fatalf("expected ScanArtifact finding for ObservedTests[0].CommandRef under quick mode, got %+v", quickFindings)
	}

	// 4. Persisted scanner_revision=1 approval fails export under DefaultScannerRevision=2.
	repo := initTestRepo(t, filepath.Join(base, "repo"))
	proj, err := store.AddProject(project.AddProjectInput{
		Scope: project.ScopeWork, Name: "rev-drift", RepoPath: repo,
		AllowedAgents: []string{"kiro-cli"}, DefaultClassification: "internal",
	})
	if err != nil {
		t.Fatal(err)
	}
	chk, err := hofSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID: proj.ID, TaskRef: "REV-2",
	})
	if err != nil {
		t.Fatal(err)
	}
	hof, err := hofSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID: proj.ID, TaskRef: "REV-2", SourceCheckpointID: chk.ID,
		SourceAgent: "kiro-cli", TargetAgent: "kiro-cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	repV1, err := redSvc.WithScannerRevision(1).PreviewRedaction(PreviewInput{HandoffID: hof.ID, DeliveryChannel: ChannelFile})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := redSvc.WithScannerRevision(1).ApproveRedaction(ApproveInput{ReportID: repV1.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := redSvc.ExportHandoff(ExportInput{HandoffID: hof.ID, ReportID: repV1.ID}); !errors.Is(err, ErrApprovalInvalid) {
		t.Fatalf("exporting rev=1 approval under rev=%d err = %v, want ErrApprovalInvalid", DefaultScannerRevision, err)
	}
}

func mustMarshalJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}
