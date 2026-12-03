package analytics

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/project"
)

func TestAnalyticsService_ConfinementAggregationAndZeroPromptLeak(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	pLogs := filepath.Join(base, "personal-logs")
	wLogs := filepath.Join(base, "work-logs")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{pLogs, wLogs, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	promptCanary := "TOP_SECRET_PROMPT_CANARY_DO_NOT_EMIT"
	sessionCanary := "sess-secret-id-999"

	// Valid JSONL with recent and old events + malformed line + prompt canary.
	jsonlBody := strings.Join([]string{
		fmt.Sprintf(`{"timestamp":"2026-12-03T10:00:00Z","session_id":%q,"model":"claude-sonnet-4","prompt":%q,"usage":{"input_tokens":100,"output_tokens":50,"cache_read_input_tokens":20,"cache_creation_input_tokens":10}}`, sessionCanary, promptCanary),
		`{"timestamp":"2026-12-02T10:00:00Z","session_id":"sess-2","model":"claude-sonnet-4","usage":{"input_tokens":40,"output_tokens":10}}`,
		`{"timestamp":"2025-01-01T00:00:00Z","session_id":"old","model":"claude-sonnet-4","usage":{"input_tokens":999,"output_tokens":999}}`,
		`{not-valid-json`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(pLogs, "session.jsonl"), []byte(jsonlBody), 0o644); err != nil {
		t.Fatal(err)
	}

	// Symlink and FIFO inside log dir must be skipped fail-closed.
	if err := os.WriteFile(filepath.Join(outside, "leak.jsonl"), []byte(`{"usage":{"input_tokens":5000}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "leak.jsonl"), filepath.Join(pLogs, "link.jsonl")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(pLogs, "pipe.jsonl"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Oversized file (>4 MiB) skipped fail-closed.
	if err := os.WriteFile(filepath.Join(pLogs, "huge.jsonl"), make([]byte, MaxFileBytes+1), 0o644); err != nil {
		t.Fatal(err)
	}

	// Work log with distinct numbers.
	if err := os.WriteFile(filepath.Join(wLogs, "work.json"), []byte(`[{"timestamp":"2026-12-03T08:00:00Z","model":"gpt-5","usage":{"prompt_tokens":300,"completion_tokens":75}}]`), 0o644); err != nil {
		t.Fatal(err)
	}

	store, err := project.NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	svc.now = func() time.Time { return now }

	pRoot, err := svc.AddRoot(AddRootInput{
		Scope: project.ScopePersonal,
		Tool:  "claude-code",
		Path:  pLogs,
		Label: "personal-claude",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AddRoot(AddRootInput{
		Scope: project.ScopeWork,
		Tool:  "codex-cli",
		Path:  wLogs,
	}); err != nil {
		t.Fatal(err)
	}

	// Cross-scope overlap must fail closed.
	if _, err := svc.AddRoot(AddRootInput{
		Scope: project.ScopeWork,
		Tool:  "codex-cli",
		Path:  pLogs,
	}); !errors.Is(err, project.ErrCrossScopeConflict) {
		t.Fatalf("expected ErrCrossScopeConflict, got %v", err)
	}

	// Personal-only summary must exclude work data, old events, symlinked/oversized files, and raw prompts.
	rep, err := svc.Summarize(QueryOptions{Days: 7}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.RootCount != 1 || rep.Summary.FilesScanned != 1 || rep.Summary.FilesSkipped != 3 || rep.Summary.MalformedLines != 1 {
		t.Fatalf("unexpected scan summary: %+v", rep.Summary)
	}
	if rep.Summary.Sessions != 2 || rep.Summary.Requests != 2 || rep.Summary.InputTokens != 140 || rep.Summary.OutputTokens != 60 || rep.Summary.CacheReadTokens != 20 || rep.Summary.CacheWriteTokens != 10 {
		t.Fatalf("unexpected token summary: %+v", rep.Summary)
	}

	rawJSON, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{promptCanary, sessionCanary, pLogs, "work-logs", "gpt-5"} {
		if strings.Contains(string(rawJSON), forbidden) {
			t.Fatalf("report JSON leaked forbidden string %q: %s", forbidden, rawJSON)
		}
	}

	// Invalid days fails closed.
	if _, err := svc.Summarize(QueryOptions{Days: 999}, project.ScopePersonal); !errors.Is(err, project.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for days=999, got %v", err)
	}

	// Disabling root stops scanning it.
	dis, err := svc.DisableRoot(pRoot.ID)
	if err != nil || !dis.Disabled || dis.RegistrationRevision != 2 {
		t.Fatalf("unexpected disable result: %+v err=%v", dis, err)
	}
	repAfter, err := svc.Summarize(QueryOptions{Days: 7}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if repAfter.Summary.ActiveRootCount != 0 || repAfter.Summary.Requests != 0 {
		t.Fatalf("expected disabled root to yield 0 requests, got %+v", repAfter.Summary)
	}

	// Cross-scope ConfigRoot <-> UsageRoot conflict (both directions).
	cfgDir := filepath.Join(base, "work-cfg")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopeWork,
		Tool:         "kiro-cli",
		Path:         cfgDir,
		IncludeGlobs: []string{"**"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AddRoot(AddRootInput{
		Scope: project.ScopePersonal,
		Tool:  "kiro-cli",
		Path:  cfgDir,
	}); !errors.Is(err, project.ErrCrossScopeConflict) {
		t.Fatalf("expected ErrCrossScopeConflict against work ConfigRoot, got %v", err)
	}
	if _, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopeWork,
		Tool:         "claude-code",
		Path:         pLogs,
		IncludeGlobs: []string{"**"},
	}); !errors.Is(err, project.ErrCrossScopeConflict) {
		t.Fatalf("expected ErrCrossScopeConflict for ConfigRoot overlapping personal UsageRoot, got %v", err)
	}

	// Oversized JSONL lines count toward MaxRootBytes truncation.
	bigDir := filepath.Join(base, "big-logs")
	if err := os.MkdirAll(bigDir, 0o755); err != nil {
		t.Fatal(err)
	}
	bigLine := strings.Repeat("x", MaxLineBytes+64) + "\n"
	for i := range 65 {
		if err := os.WriteFile(filepath.Join(bigDir, fmt.Sprintf("f%02d.jsonl", i)), []byte(bigLine), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.AddRoot(AddRootInput{Scope: project.ScopePersonal, Tool: "generic-jsonl", Path: bigDir}); err != nil {
		t.Fatal(err)
	}
	bigRep, err := svc.Summarize(QueryOptions{Days: 7}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if !bigRep.Summary.Truncated {
		t.Fatalf("expected oversized-line root to trigger MaxRootBytes truncation, got %+v", bigRep.Summary)
	}
}
