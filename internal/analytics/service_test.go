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

func TestAnalytics_AuditHardening(t *testing.T) {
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

	// #8: Wide directory bounded enumeration -> truncated: true.
	wideDir := filepath.Join(base, "wide-logs")
	if err := os.MkdirAll(wideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxEntriesPerRoot+10; i++ {
		name := fmt.Sprintf("ignored-%04d.txt", i)
		if err := os.WriteFile(filepath.Join(wideDir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.AddRoot(AddRootInput{Scope: project.ScopePersonal, Tool: "generic-jsonl", Path: wideDir}); err != nil {
		t.Fatal(err)
	}
	rep, err := svc.Summarize(QueryOptions{Days: 30}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Summary.Truncated {
		t.Fatalf("expected truncated=true for wide directory, got %+v", rep.Summary)
	}

	// #9, #11, #17: Just-over-limit terminated line + valid event, strict model validation, trailing garbage.
	edgeDir := filepath.Join(base, "edge-logs")
	if err := os.MkdirAll(edgeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	nowTS := time.Now().UTC().Format(time.RFC3339)
	overLimitTerminated := `{"model":"x","pad":"` + strings.Repeat("a", MaxLineBytes+10) + `"}` + "\n"
	trailingGarbage := `{"timestamp":"` + nowTS + `","model":"claude-sonnet-4","usage":{"input_tokens":50,"output_tokens":10}} trailing` + "\n"
	badModelPath := `{"timestamp":"` + nowTS + `","model":"/etc/passwd","usage":{"input_tokens":10,"output_tokens":5}}` + "\n"
	badModelSpace := `{"timestamp":"` + nowTS + `","model":"has space","usage":{"input_tokens":10,"output_tokens":5}}` + "\n"
	badModelLong := `{"timestamp":"` + nowTS + `","model":"` + strings.Repeat("m", 65) + `","usage":{"input_tokens":10,"output_tokens":5}}` + "\n"
	validLine := `{"timestamp":"` + nowTS + `","model":"gpt-5.1","usage":{"input_tokens":20,"output_tokens":10}}` + "\n"
	if err := os.WriteFile(filepath.Join(edgeDir, "events.jsonl"),
		[]byte(overLimitTerminated+trailingGarbage+badModelPath+badModelSpace+badModelLong+validLine), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AddRoot(AddRootInput{Scope: project.ScopePersonal, Tool: "codex-cli", Path: edgeDir}); err != nil {
		t.Fatal(err)
	}
	rep, err = svc.Summarize(QueryOptions{Days: 30}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.MalformedLines != 2 || rep.Summary.Requests != 4 || rep.Summary.InputTokens != 50 {
		t.Fatalf("unexpected summary after #9/#17: %+v", rep.Summary)
	}
	for _, tu := range rep.ByTool {
		if tu.Tool == "codex-cli" {
			for _, m := range tu.Models {
				if m != "unknown" && m != "gpt-5.1" {
					t.Fatalf("sanitizeModel leaked invalid model %q", m)
				}
			}
		}
	}

	// #12: Overlapping active usage root is rejected by AddRoot, and preexisting nested roots deduplicate files.
	nestedDir := filepath.Join(edgeDir, "nested")
	if err := os.MkdirAll(nestedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AddRoot(AddRootInput{Scope: project.ScopePersonal, Tool: "claude-code", Path: nestedDir}); !errors.Is(err, project.ErrConflict) {
		t.Fatalf("expected ErrConflict for overlapping usage root, got %v", err)
	}

	// Simulate preexisting nested roots on disk and verify file deduplication.
	if err := os.WriteFile(filepath.Join(nestedDir, "sub.jsonl"),
		[]byte(`{"timestamp":"`+nowTS+`","model":"gpt-5.1","usage":{"input_tokens":7,"output_tokens":3}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.WithScopeWriteLock(project.ScopePersonal, func(scopeDir *os.File) error {
		regDir, _, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), "registry")
		if err != nil {
			return err
		}
		defer regDir.Close()
		st, err := readUsageRootsAt(regDir, project.ScopePersonal)
		if err != nil {
			return err
		}
		st.Roots = append(st.Roots, UsageRoot{
			SchemaVersion:        SchemaVersion,
			ID:                   "use_0011223344556677",
			Scope:                project.ScopePersonal,
			Tool:                 "claude-code",
			ResolvedPath:         nestedDir,
			RegistrationRevision: 1,
			CreatedAt:            time.Now().UTC(),
			UpdatedAt:            time.Now().UTC(),
		})
		return project.WriteJSONAtomicAt(regDir, usageRootsFileName, st)
	}); err != nil {
		t.Fatal(err)
	}
	rep, err = svc.Summarize(QueryOptions{Days: 30}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	// sub.jsonl must be counted once (50 + 7 = 57), not twice (64).
	if rep.Summary.InputTokens != 57 {
		t.Fatalf("expected deduplicated InputTokens=57 across preexisting nested roots, got %d", rep.Summary.InputTokens)
	}

	// #12 concurrent disable: disabling the first overlapping root during scan preserves counts from the surviving root.
	var firstRootID string
	roots, err := svc.ListRoots(project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range roots {
		if r.ResolvedPath == edgeDir {
			firstRootID = r.ID
			break
		}
	}
	svc.beforeReverifyHook = func() {
		svc.beforeReverifyHook = nil
		if _, err := svc.DisableRoot(firstRootID); err != nil {
			t.Errorf("DisableRoot: %v", err)
		}
	}
	rep, err = svc.Summarize(QueryOptions{Days: 30}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	// Surviving nestedDir root still contributes sub.jsonl (7 input tokens).
	if rep.Summary.InputTokens != 7 {
		t.Fatalf("expected surviving overlapping root to contribute InputTokens=7 after concurrent disable, got %d", rep.Summary.InputTokens)
	}

	// #8 deterministic wide-dir nested log + #11 whitespace-padded models:
	// Replace wideDir contents with a-fill/ (MaxEntriesPerRoot-12 dummy files) + b-wide/ (12 subdirs each with events.jsonl).
	// Regardless of kernel readdir order, b-wide/ always hits remaining=10 < 12 (truncated=true) and every retained entry is a subdir with events.jsonl.
	detWideDir := filepath.Join(base, "det-wide-logs")
	aFill := filepath.Join(detWideDir, "a-fill")
	bWide := filepath.Join(detWideDir, "b-wide")
	if err := os.MkdirAll(aFill, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(bWide, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxEntriesPerRoot-12; i++ {
		if err := os.WriteFile(filepath.Join(aFill, fmt.Sprintf("f-%04d.txt", i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 12; i++ {
		sub := filepath.Join(bWide, fmt.Sprintf("d-%02d", i))
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sub, "events.jsonl"),
			[]byte(`{"timestamp":"`+nowTS+`","model":" gpt-5.1","usage":{"input_tokens":2,"output_tokens":1}}`+"\n"+
				`{"timestamp":"`+nowTS+`","model":"gpt-5.1 ","usage":{"input_tokens":3,"output_tokens":1}}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.DisableRoot(wideRootID(t, svc, wideDir)); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AddRoot(AddRootInput{Scope: project.ScopePersonal, Tool: "generic-jsonl", Path: detWideDir}); err != nil {
		t.Fatal(err)
	}
	rep, err = svc.Summarize(QueryOptions{Days: 30}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Summary.Truncated || rep.Summary.InputTokens <= 7 {
		t.Fatalf("expected deterministic wide dir to scan retained nested logs with truncated=true, got %+v", rep.Summary)
	}
	for _, tu := range rep.ByTool {
		if tu.Tool == "generic-jsonl" {
			for _, m := range tu.Models {
				if m != "unknown" {
					t.Fatalf("padded model should yield unknown, got %q", m)
				}
			}
		}
	}

	// #12 parent-only log still contributes when legacy child root fills MaxFilesPerRoot (200) shared logs.
	capStoreDir := filepath.Join(base, "cap-state")
	capStore, err := project.NewStore(capStoreDir)
	if err != nil {
		t.Fatal(err)
	}
	capSvc, err := NewService(capStore)
	if err != nil {
		t.Fatal(err)
	}
	parentRoot := filepath.Join(base, "cap-parent")
	childRoot := filepath.Join(parentRoot, "child")
	if err := os.MkdirAll(childRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxFilesPerRoot; i++ {
		if err := os.WriteFile(filepath.Join(childRoot, fmt.Sprintf("a-%03d.jsonl", i)),
			[]byte(`{"timestamp":"`+nowTS+`","model":"gpt-5.1","usage":{"input_tokens":1,"output_tokens":1}}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(parentRoot, "z-parent-only.jsonl"),
		[]byte(`{"timestamp":"`+nowTS+`","model":"gpt-5.1","usage":{"input_tokens":100,"output_tokens":10}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := capStore.WithScopeWriteLock(project.ScopePersonal, func(scopeDir *os.File) error {
		regDir, err := project.EnsurePrivateDirAt(int(scopeDir.Fd()), "registry")
		if err != nil {
			return err
		}
		defer regDir.Close()
		st := UsageRootStore{
			SchemaVersion: SchemaVersion,
			Roots: []UsageRoot{
				{SchemaVersion: SchemaVersion, ID: "use_1111111111111111", Scope: project.ScopePersonal, Tool: "codex-cli", ResolvedPath: childRoot, RegistrationRevision: 1, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()},
				{SchemaVersion: SchemaVersion, ID: "use_2222222222222222", Scope: project.ScopePersonal, Tool: "codex-cli", ResolvedPath: parentRoot, RegistrationRevision: 1, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()},
			},
		}
		return project.WriteJSONAtomicAt(regDir, usageRootsFileName, st)
	}); err != nil {
		t.Fatal(err)
	}
	capRep, err := capSvc.Summarize(QueryOptions{Days: 30}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	// 200 shared files (1 token each) + z-parent-only.jsonl (100 tokens) = 300 input tokens, 201 files scanned.
	if capRep.Summary.InputTokens != 300 || capRep.Summary.FilesScanned != 201 {
		t.Fatalf("expected parent-only log + deduplicated 200 shared files (300 tokens, 201 files), got %+v", capRep.Summary)
	}

	// Hard-linked .jsonl and .json aliases across two roots: disabling root 1 during scan
	// must allow root 2 to parse alias.json as JSON array instead of reusing root 1's .jsonl parse.
	linkStoreDir := filepath.Join(base, "link-state")
	linkStore, err := project.NewStore(linkStoreDir)
	if err != nil {
		t.Fatal(err)
	}
	linkSvc, err := NewService(linkStore)
	if err != nil {
		t.Fatal(err)
	}
	r1Dir := filepath.Join(base, "link-r1")
	r2Dir := filepath.Join(base, "link-r2")
	for _, d := range []string{r1Dir, r2Dir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	jsonArrayPayload := `[{"timestamp":"` + nowTS + `","model":"gpt-5.1","usage":{"input_tokens":42,"output_tokens":8}}]` + "\n"
	alias1 := filepath.Join(r1Dir, "alias.jsonl")
	alias2 := filepath.Join(r2Dir, "alias.json")
	if err := os.WriteFile(alias1, []byte(jsonArrayPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(alias1, alias2); err != nil {
		t.Fatal(err)
	}
	r1, err := linkSvc.AddRoot(AddRootInput{Scope: project.ScopePersonal, Tool: "codex-cli", Path: r1Dir})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := linkSvc.AddRoot(AddRootInput{Scope: project.ScopePersonal, Tool: "claude-code", Path: r2Dir}); err != nil {
		t.Fatal(err)
	}
	linkSvc.beforeReverifyHook = func() {
		linkSvc.beforeReverifyHook = nil
		if _, err := linkSvc.DisableRoot(r1.ID); err != nil {
			t.Errorf("DisableRoot: %v", err)
		}
	}
	linkRep, err := linkSvc.Summarize(QueryOptions{Days: 30}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if linkRep.Summary.InputTokens != 42 || linkRep.Summary.OutputTokens != 8 || linkRep.Summary.MalformedLines != 0 {
		t.Fatalf("expected alias.json to parse as JSON array (42 in / 8 out, 0 malformed), got %+v", linkRep.Summary)
	}
}

func wideRootID(t *testing.T, svc *Service, path string) string {
	t.Helper()
	roots, err := svc.ListRoots(project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range roots {
		if r.ResolvedPath == path {
			return r.ID
		}
	}
	t.Fatalf("root %s not found", path)
	return ""
}
