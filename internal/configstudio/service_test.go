package configstudio

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/agent-workbench/agent-workbench/internal/project"
)

func runGitTest(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func TestMandatoryExclusionsSymlinksSpecialFilesAndTraversal(t *testing.T) {
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	svc = svc.WithStatFS(func(int) string { return "ext4" })

	rootDir := filepath.Join(base, "kiro-home")
	for _, d := range []string{"agents", "sessions", "logs"} {
		if err := os.MkdirAll(filepath.Join(rootDir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(rootDir, "agents", "helper.md"), []byte("# helper\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "agents", "settings.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "sessions", "s1.json"), []byte("secret-session\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, ".env"), []byte("TOKEN=123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Outside file + escaping symlink + symlink cycle + dangling symlink + FIFO.
	outside := filepath.Join(base, "outside.txt")
	if err := os.WriteFile(outside, []byte("outside-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(rootDir, "agents", "escape.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("cycle-b.md", filepath.Join(rootDir, "agents", "cycle-a.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("cycle-a.md", filepath.Join(rootDir, "agents", "cycle-b.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "missing-target"), filepath.Join(rootDir, "agents", "dangling.md")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(rootDir, "agents", "pipe.fifo"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopePersonal,
		Tool:         "kiro-cli",
		Surface:      project.SurfaceWSLCLI,
		Path:         rootDir,
		IncludeGlobs: []string{"**"}, // Intentionally broad; mandatory exclusions must still win!
	})
	if err != nil {
		t.Fatal(err)
	}

	insp, err := svc.InspectRoot(cfg.ID)
	if err != nil {
		t.Fatalf("InspectRoot: %v", err)
	}
	byID := make(map[string]FileEntry, len(insp.Files))
	for _, f := range insp.Files {
		byID[f.FileID] = f
	}
	if f := byID["agents/helper.md"]; !f.BrowseAllowed || f.Ownership.WritePolicy != PolicyEligibleForRestore {
		t.Fatalf("expected eligible agents/helper.md, got %+v", f)
	}
	if f := byID["agents/settings.json"]; !f.BrowseAllowed || f.Ownership.WritePolicy != PolicyReadOnly {
		t.Fatalf("expected read_only settings.json, got %+v", f)
	}
	for _, blocked := range []string{"sessions/s1.json", ".env", "agents/escape.md", "agents/cycle-a.md", "agents/dangling.md", "agents/pipe.fifo"} {
		f, ok := byID[blocked]
		if !ok {
			t.Fatalf("missing entry %s", blocked)
		}
		if f.BrowseAllowed || f.Ownership.WritePolicy != PolicyBlocked {
			t.Fatalf("expected %s blocked, got %+v", blocked, f)
		}
	}

	// ReadFile & DiffFile must reject mandatory exclusions, symlinks, FIFOs, and traversal.
	for _, tc := range []struct {
		fileID string
		want   error
	}{
		{"sessions/s1.json", ErrExcluded},
		{".env", ErrExcluded},
		{"agents/escape.md", ErrPathEscape},
		{"agents/cycle-a.md", ErrPathEscape},
		{"agents/dangling.md", ErrPathEscape},
		{"agents/pipe.fifo", ErrUnsupportedFile},
		{"../outside.txt", ErrPathEscape},
	} {
		if _, err := svc.ReadFile(cfg.ID, tc.fileID); !errors.Is(err, tc.want) {
			t.Fatalf("ReadFile(%s) err = %v, want %v", tc.fileID, err, tc.want)
		}
		if _, err := svc.DiffFile(cfg.ID, tc.fileID); !errors.Is(err, tc.want) {
			t.Fatalf("DiffFile(%s) err = %v, want %v", tc.fileID, err, tc.want)
		}
	}

	// Valid read succeeds.
	content, err := svc.ReadFile(cfg.ID, "agents/helper.md")
	if err != nil || content.Content != "# helper\n" {
		t.Fatalf("ReadFile(agents/helper.md) = (%+v, %v)", content, err)
	}
}

func TestWindowsMountFSTypeGitDiffSizeCapAndOptionalMissingRoot(t *testing.T) {
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Tracked git config dir with modified file and oversize file.
	gitDir := filepath.Join(base, "git-cfg")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, gitDir, "init", "-b", "main")
	runGitTest(t, gitDir, "config", "user.name", "Test")
	runGitTest(t, gitDir, "config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(gitDir, "prompt.md"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, gitDir, "add", "prompt.md")
	runGitTest(t, gitDir, "commit", "-m", "init")
	if err := os.WriteFile(filepath.Join(gitDir, "prompt.md"), []byte("v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "huge.md"), []byte(strings.Repeat("a", MaxBrowseFileBytes+1)), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopePersonal,
		Tool:         "codex-cli",
		Surface:      project.SurfaceWindowsDesktop,
		Path:         gitDir,
		IncludeGlobs: []string{"*.md"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate 9p mount: files must be read_only, never eligible_for_restore.
	winSvc := svc.WithStatFS(func(int) string { return "9p" })
	insp, err := winSvc.InspectRoot(cfg.ID)
	if err != nil {
		t.Fatal(err)
	}
	if insp.FSType != "9p" {
		t.Fatalf("FSType = %q, want 9p", insp.FSType)
	}
	if insp.Files[0].Ownership.WritePolicy != PolicyReadOnly {
		t.Fatalf("9p file WritePolicy = %q, want read_only", insp.Files[0].Ownership.WritePolicy)
	}

	// Tracked file diff works cleanly.
	diff, err := winSvc.DiffFile(cfg.ID, "prompt.md")
	if err != nil || !diff.HasDiff || !strings.Contains(diff.Diff, "+v2") {
		t.Fatalf("DiffFile = (%+v, %v)", diff, err)
	}

	// Oversize file fails closed with ErrLimitExceeded.
	if _, err := winSvc.ReadFile(cfg.ID, "huge.md"); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("oversize ReadFile err = %v, want ErrLimitExceeded", err)
	}

	// 2. Missing optional root yields missing-optional badge without error.
	optPath := filepath.Join(base, "absent-optional")
	optCfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:    project.ScopePersonal,
		Tool:     "claude-code",
		Surface:  project.SurfaceWSLCLI,
		Path:     optPath,
		Optional: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	optInsp, err := svc.InspectRoot(optCfg.ID)
	if err != nil || optInsp.RootOwnership.UIBadge != BadgeMissingOptional {
		t.Fatalf("optional absent root = (%+v, %v)", optInsp, err)
	}
}

func TestAuditFixesCaseInsensitiveDirsRegularRootsEscapeStatusAndFilterHardening(t *testing.T) {
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	svc = svc.WithStatFS(func(int) string { return "ext4" })

	// 1. Subdirectories like secrets/, credentials/, tokens/, .ENV, Credentials.JSON, and escaping symlink resolution_status.
	rootDir := filepath.Join(base, "hardened-root")
	for _, d := range []string{"secrets", "credentials", "tokens", "ok"} {
		if err := os.MkdirAll(filepath.Join(rootDir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(rootDir, "secrets", "api.json"), []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "credentials", "aws.json"), []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "tokens", "oauth.json"), []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "ok", "Credentials.JSON"), []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "ok", ".ENV"), []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "ok", "good.md"), []byte("good\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(base, "outside.md")
	if err := os.WriteFile(outside, []byte("outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(rootDir, "ok", "escape.md")); err != nil {
		t.Fatal(err)
	}

	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope: project.ScopePersonal, Tool: "kiro-cli", Surface: project.SurfaceWSLCLI,
		Path: rootDir, IncludeGlobs: []string{"**"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Empty IncludeGlobs & ".." must be rejected by EvaluateEligibility.
	if ok, _, _ := EvaluateEligibility(project.ConfigRoot{}, "ok/good.md"); ok {
		t.Fatalf("empty IncludeGlobs must not allow browse")
	}
	if ok, _, _ := EvaluateEligibility(cfg, ".."); ok {
		t.Fatalf("EvaluateEligibility must reject '..'")
	}

	insp, err := svc.InspectRoot(cfg.ID)
	if err != nil {
		t.Fatal(err)
	}
	byID := make(map[string]FileEntry, len(insp.Files))
	for _, f := range insp.Files {
		byID[f.FileID] = f
	}
	if got := byID["ok/escape.md"].Ownership.ResolutionStatus; got != ResolutionOutsideRoot {
		t.Fatalf("escaping symlink ResolutionStatus = %q, want %q", got, ResolutionOutsideRoot)
	}
	for _, blocked := range []string{"secrets/api.json", "credentials/aws.json", "tokens/oauth.json", "ok/Credentials.JSON", "ok/.ENV"} {
		if byID[blocked].BrowseAllowed {
			t.Fatalf("expected %s blocked", blocked)
		}
		if _, err := svc.ReadFile(cfg.ID, blocked); !errors.Is(err, ErrExcluded) {
			t.Fatalf("ReadFile(%s) err = %v, want ErrExcluded", blocked, err)
		}
	}

	// 2. Single regular_file ConfigRoot must inspect and read cleanly.
	regFile := filepath.Join(base, "single.json")
	if err := os.WriteFile(regFile, []byte(`{"ok":true}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	regCfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope: project.ScopePersonal, Tool: "codex-cli", Surface: project.SurfaceWSLCLI,
		Path: regFile, IncludeGlobs: []string{"*.json"},
	})
	if err != nil {
		t.Fatal(err)
	}
	regInsp, err := svc.InspectRoot(regCfg.ID)
	if err != nil || len(regInsp.Files) != 1 || regInsp.Files[0].FileID != "single.json" {
		t.Fatalf("regular_file InspectRoot = (%+v, %v)", regInsp, err)
	}
	regContent, err := svc.ReadFile(regCfg.ID, "single.json")
	if err != nil || !strings.Contains(regContent.Content, `"ok":true`) {
		t.Fatalf("regular_file ReadFile = (%+v, %v)", regContent, err)
	}

	// 3. Git diff must ignore configured custom filter drivers (never execute them).
	gitRoot := filepath.Join(base, "filter-repo")
	if err := os.MkdirAll(gitRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, gitRoot, "init", "-b", "main")
	runGitTest(t, gitRoot, "config", "user.name", "Test")
	runGitTest(t, gitRoot, "config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(gitRoot, "cfg.md"), []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, gitRoot, "add", "cfg.md")
	runGitTest(t, gitRoot, "commit", "-m", "init")
	marker := filepath.Join(base, "filter-ran")
	runGitTest(t, gitRoot, "config", "filter.evil.clean", "touch "+marker)
	runGitTest(t, gitRoot, "config", "filter.evil.smudge", "touch "+marker)
	if err := os.WriteFile(filepath.Join(gitRoot, ".gitattributes"), []byte("*.md filter=evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitRoot, "cfg.md"), []byte("b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitCfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope: project.ScopePersonal, Tool: "kiro-cli", Surface: project.SurfaceWSLCLI,
		Path: gitRoot, IncludeGlobs: []string{"*.md"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DiffFile(gitCfg.ID, "cfg.md"); err != nil {
		t.Fatalf("DiffFile with filter config: %v", err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("git filter driver executed unexpectedly during DiffFile!")
	}
}

func TestCodexM5FindingsConfinementSymlinkAlias9pSnapshotGitFailAndDangling(t *testing.T) {
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	svc = svc.WithStatFS(func(int) string { return "ext4" })

	// 1. openDirNoFollowAbs rejects replaced intermediate ancestor symlink.
	realSub := filepath.Join(base, "real-parent", "child")
	if err := os.MkdirAll(realSub, 0o755); err != nil {
		t.Fatal(err)
	}
	altSub := filepath.Join(base, "alt-parent", "child")
	if err := os.MkdirAll(altSub, 0o755); err != nil {
		t.Fatal(err)
	}
	symParent := filepath.Join(base, "sym-parent")
	if err := os.Symlink(filepath.Join(base, "real-parent"), symParent); err != nil {
		t.Fatal(err)
	}
	if _, err := openDirNoFollowAbs(filepath.Join(symParent, "child")); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("openDirNoFollowAbs via symlink ancestor err = %v, want ErrPathEscape", err)
	}

	// 2. Registered symlink-to-regular_file ("good.md" -> ".env") must be excluded under BOTH aliases.
	envTarget := filepath.Join(base, ".env")
	if err := os.WriteFile(envTarget, []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symLink := filepath.Join(base, "good.md")
	if err := os.Symlink(envTarget, symLink); err != nil {
		t.Fatal(err)
	}
	symCfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope: project.ScopePersonal, Tool: "kiro-cli", Surface: project.SurfaceWSLCLI,
		Path: symLink, IncludeGlobs: []string{"**"},
	})
	if err != nil {
		t.Fatal(err)
	}
	symInsp, err := svc.InspectRoot(symCfg.ID)
	if err != nil || symInsp.Files[0].BrowseAllowed {
		t.Fatalf("expected symlink->.env excluded in InspectRoot, got (%+v, %v)", symInsp.Files, err)
	}
	if _, err := svc.ReadFile(symCfg.ID, ".env"); !errors.Is(err, ErrExcluded) {
		t.Fatalf("ReadFile(.env) err = %v, want ErrExcluded", err)
	}
	if _, err := svc.ReadFile(symCfg.ID, "good.md"); !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrExcluded) {
		t.Fatalf("ReadFile(good.md) err = %v, want ErrNotFound/ErrExcluded", err)
	}
	if _, err := svc.DiffFile(symCfg.ID, ".env"); !errors.Is(err, ErrExcluded) {
		t.Fatalf("DiffFile(.env) err = %v, want ErrExcluded", err)
	}

	// 3. Dangling symlink root clears ObservedResolvedPath to nil in InspectRoot.
	if err := os.Remove(envTarget); err != nil {
		t.Fatal(err)
	}
	dangInsp, err := svc.InspectRoot(symCfg.ID)
	if err != nil {
		t.Fatal(err)
	}
	if dangInsp.Root.ObservedResolvedPath != nil || dangInsp.RootOwnership.ResolutionStatus != ResolutionDangling {
		t.Fatalf("dangling root ObservedResolvedPath = %v status=%s, want nil & dangling", dangInsp.Root.ObservedResolvedPath, dangInsp.RootOwnership.ResolutionStatus)
	}

	// 4. 9p filesystem forces snapshot_allowed=false on both directory and regular-file roots.
	winDir := filepath.Join(base, "win-dir")
	if err := os.MkdirAll(winDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(winDir, "a.md"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	winCfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope: project.ScopePersonal, Tool: "codex-cli", Surface: project.SurfaceWindowsDesktop,
		Path: winDir, IncludeGlobs: []string{"*.md"},
	})
	if err != nil {
		t.Fatal(err)
	}
	winInsp, err := svc.WithStatFS(func(int) string { return "9p" }).InspectRoot(winCfg.ID)
	if err != nil || winInsp.Files[0].SnapshotAllowed || winInsp.Files[0].Ownership.WritePolicy != PolicyReadOnly {
		t.Fatalf("9p dir SnapshotAllowed=%v policy=%s", winInsp.Files[0].SnapshotAllowed, winInsp.Files[0].Ownership.WritePolicy)
	}

	// 5. Corrupt .git/config (rev-parse error other than "not a git repository") fails closed to GitUnknown + PolicyBlocked.
	corruptGit := filepath.Join(base, "corrupt-git")
	if err := os.MkdirAll(corruptGit, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, corruptGit, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(corruptGit, ".git", "config"), []byte("[broken\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(corruptGit, "cfg.md"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	corruptCfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope: project.ScopePersonal, Tool: "kiro-cli", Surface: project.SurfaceWSLCLI,
		Path: corruptGit, IncludeGlobs: []string{"*.md"},
	})
	if err != nil {
		t.Fatal(err)
	}
	corruptInsp, err := svc.InspectRoot(corruptCfg.ID)
	if err != nil {
		t.Fatal(err)
	}
	if corruptInsp.Files[0].Ownership.GitProvenance != GitUnknown || corruptInsp.Files[0].Ownership.WritePolicy != PolicyBlocked {
		t.Fatalf("corrupt git ownership = %+v, want unknown + blocked", corruptInsp.Files[0].Ownership)
	}
}

func TestBrokenGitWorktreeFileFailsClosed(t *testing.T) {
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	svc = svc.WithStatFS(func(int) string { return "ext4" })

	wtDir := filepath.Join(base, "broken-worktree")
	if err := os.MkdirAll(wtDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtDir, ".git"), []byte("gitdir: /nonexistent/worktree\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtDir, "cfg.md"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope: project.ScopePersonal, Tool: "kiro-cli", Surface: project.SurfaceWSLCLI,
		Path: wtDir, IncludeGlobs: []string{"*.md"},
	})
	if err != nil {
		t.Fatal(err)
	}
	insp, err := svc.InspectRoot(cfg.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(insp.Files) != 1 {
		t.Fatalf("got %d files, want 1", len(insp.Files))
	}
	if insp.Files[0].Ownership.GitProvenance != GitUnknown || insp.Files[0].Ownership.WritePolicy != PolicyBlocked {
		t.Fatalf("broken worktree ownership = %+v, want unknown + blocked", insp.Files[0].Ownership)
	}
}

func TestDiffFilePreservesFinalNewlineDifference(t *testing.T) {
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	svc = svc.WithStatFS(func(int) string { return "ext4" })

	repo := filepath.Join(base, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "init", "-b", "main")
	runGitTest(t, repo, "config", "user.email", "test@example.com")
	runGitTest(t, repo, "config", "user.name", "Test")

	target := filepath.Join(repo, "cfg.md")
	if err := os.WriteFile(target, []byte("sample\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", "cfg.md")
	runGitTest(t, repo, "commit", "-m", "init")

	if err := os.WriteFile(target, []byte("sample"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope: project.ScopePersonal, Tool: "kiro-cli", Surface: project.SurfaceWSLCLI,
		Path: repo, IncludeGlobs: []string{"*.md"},
	})
	if err != nil {
		t.Fatal(err)
	}
	diff, err := svc.DiffFile(cfg.ID, "cfg.md")
	if err != nil {
		t.Fatal(err)
	}
	if !diff.HasDiff {
		t.Fatalf("expected HasDiff=true for missing trailing newline")
	}
	for _, want := range []string{"-sample\n", "+sample\n", "\\ No newline at end of file\n"} {
		if !strings.Contains(diff.Diff, want) {
			t.Fatalf("diff missing %q:\n%s", want, diff.Diff)
		}
	}
}

func TestWalkDirChecksStatFSPerLeafFileDescriptor(t *testing.T) {
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}

	rootDir := filepath.Join(base, "root")
	if err := os.MkdirAll(rootDir, 0o755); err != nil {
		t.Fatal(err)
	}
	leafPath := filepath.Join(rootDir, "mounted.md")
	if err := os.WriteFile(leafPath, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	leafInfo, err := os.Lstat(leafPath)
	if err != nil {
		t.Fatal(err)
	}
	leafDev, leafIno, ok := statDevIno(leafInfo)
	if !ok {
		t.Fatal("missing leaf dev/ino")
	}

	svc = svc.WithStatFS(func(fd int) string {
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err == nil {
			if uint64(st.Dev) == leafDev && uint64(st.Ino) == leafIno {
				return "9p"
			}
		}
		return "ext4"
	})

	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope: project.ScopePersonal, Tool: "kiro-cli", Surface: project.SurfaceWSLCLI,
		Path: rootDir, IncludeGlobs: []string{"*.md"},
	})
	if err != nil {
		t.Fatal(err)
	}
	insp, err := svc.InspectRoot(cfg.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(insp.Files) != 1 {
		t.Fatalf("got %d files, want 1", len(insp.Files))
	}
	got := insp.Files[0]
	if got.FSType != "9p" {
		t.Fatalf("FSType = %q, want 9p", got.FSType)
	}
	if got.SnapshotAllowed {
		t.Fatalf("expected SnapshotAllowed=false on 9p leaf")
	}
	if got.Ownership.WritePolicy != "read_only" {
		t.Fatalf("WritePolicy = %q, want read_only", got.Ownership.WritePolicy)
	}
}

func TestLinkedWorktreeDiffUsesOpenedIndex(t *testing.T) {
	base := t.TempDir()
	primary := filepath.Join(base, "primary")
	linked := filepath.Join(base, "linked")
	runGitTest(t, base, "init", primary)
	runGitTest(t, primary, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "--allow-empty", "-m", "init")
	runGitTest(t, primary, "worktree", "add", "--detach", linked)
	stage := func(data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(linked, "sample.md"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, linked, "add", "sample.md")
	}
	stage("original\n")
	repo, err := openDiffRepository(linked)
	if err != nil {
		t.Fatal(err)
	}
	defer repo.close()
	if err := repo.verify(); err != nil {
		t.Fatal(err)
	}

	// A normal git add publishes a new index by rename.
	stage("updated\n")
	got, err := repo.readGitIndexBlob("sample.md")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "original\n" {
		t.Fatalf("pinned baseline = %q", got)
	}
	if err := repo.verify(); err == nil {
		t.Fatal("expected index replacement to invalidate the diff")
	}
}

func TestCLISettingsJSONAlwaysReadOnlyOnRegularAndSymlinkRoots(t *testing.T) {
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	svc = svc.WithStatFS(func(int) string { return "ext4" })

	regularCLI := filepath.Join(base, "cli.json")
	if err := os.WriteFile(regularCLI, []byte(`{"ok":true}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	regCfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope: project.ScopePersonal, Tool: "kiro-cli", Surface: project.SurfaceWSLCLI,
		Path: regularCLI, IncludeGlobs: []string{"*"},
	})
	if err != nil {
		t.Fatal(err)
	}
	regInsp, err := svc.InspectRoot(regCfg.ID)
	if err != nil {
		t.Fatal(err)
	}
	if regInsp.RootOwnership.WritePolicy != PolicyReadOnly {
		t.Fatalf("regular cli.json WritePolicy = %q, want %q", regInsp.RootOwnership.WritePolicy, PolicyReadOnly)
	}

	targetFile := filepath.Join(base, "custom-target.json")
	if err := os.WriteFile(targetFile, []byte(`{"ok":true}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkCLI := filepath.Join(base, "alias-dir", "cli.json")
	if err := os.MkdirAll(filepath.Dir(symlinkCLI), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetFile, symlinkCLI); err != nil {
		t.Fatal(err)
	}
	symCfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope: project.ScopePersonal, Tool: "kiro-cli", Surface: project.SurfaceWSLCLI,
		Path: symlinkCLI, IncludeGlobs: []string{"*"},
	})
	if err != nil {
		t.Fatal(err)
	}
	symInsp, err := svc.InspectRoot(symCfg.ID)
	if err != nil {
		t.Fatal(err)
	}
	if symInsp.RootOwnership.WritePolicy != PolicyReadOnly || symInsp.RootOwnership.ConfigProvenance != ConfigGenerated || symInsp.RootOwnership.UIBadge != BadgeSymlinkToMaterialized {
		t.Fatalf("symlink cli.json RootOwnership = %+v, want read_only/generated/symlink badge", symInsp.RootOwnership)
	}
	symFile, err := svc.ReadFile(symCfg.ID, "custom-target.json")
	if err != nil {
		t.Fatal(err)
	}
	if symFile.Ownership.WritePolicy != PolicyReadOnly {
		t.Fatalf("ReadFile on symlink cli.json WritePolicy = %q, want %q", symFile.Ownership.WritePolicy, PolicyReadOnly)
	}
	symDiff, err := svc.DiffFile(symCfg.ID, "custom-target.json")
	if err != nil {
		t.Fatal(err)
	}
	if symDiff.Ownership.WritePolicy != PolicyReadOnly {
		t.Fatalf("DiffFile on symlink cli.json WritePolicy = %q, want %q", symDiff.Ownership.WritePolicy, PolicyReadOnly)
	}
}

func TestBuildUnifiedDiffContextHunksBinaryAndFallback(t *testing.T) {
	// 1. 1-line edit inside a 50-line file emits one compact 3-line context hunk.
	lines50 := make([]string, 50)
	for i := range lines50 {
		lines50[i] = "line-" + string(rune('a'+(i/26))) + string(rune('a'+(i%26))) + "\n"
	}
	old50 := []byte(strings.Join(lines50, ""))
	edited50 := append([]string(nil), lines50...)
	edited50[24] = "CHANGED_LINE_25\n"
	diffOne := buildUnifiedDiff("rule.md", old50, []byte(strings.Join(edited50, "")))
	if !strings.Contains(diffOne, "@@ -22,7 +22,7 @@\n") || !strings.Contains(diffOne, "-"+lines50[24]+"+CHANGED_LINE_25\n") {
		t.Fatalf("unexpected single-edit context hunk:\n%s", diffOne)
	}
	if strings.Contains(diffOne, lines50[0]) || strings.Contains(diffOne, lines50[49]) {
		t.Fatalf("distant unchanged lines leaked into single-edit hunk:\n%s", diffOne)
	}

	// 2. Two distant edits produce two separate hunks with accurate @@ headers.
	editedTwo := append([]string(nil), lines50...)
	editedTwo[4] = "EDIT_5\n"
	editedTwo[44] = "EDIT_45\n"
	diffTwo := buildUnifiedDiff("rule.md", old50, []byte(strings.Join(editedTwo, "")))
	if !strings.Contains(diffTwo, "@@ -2,7 +2,7 @@\n") || !strings.Contains(diffTwo, "@@ -42,7 +42,7 @@\n") {
		t.Fatalf("expected 2 separate context hunks, got:\n%s", diffTwo)
	}

	// 3. Binary NUL bytes and invalid UTF-8 produce summary instead of raw byte dump.
	binDiff := buildUnifiedDiff("bin.dat", []byte("a\x00b"), []byte("c\x00d\x00e"))
	if !strings.Contains(binDiff, "Binary or non-UTF-8 files differ (old=3 bytes, new=5 bytes)") {
		t.Fatalf("unexpected binary diff: %q", binDiff)
	}
	badUTF := buildUnifiedDiff("bad.txt", []byte("ok\n"), []byte{0xff, 0xfe, '\n'})
	if !strings.Contains(badUTF, "Binary or non-UTF-8 files differ (old=3 bytes, new=3 bytes)") {
		t.Fatalf("unexpected invalid UTF-8 diff: %q", badUTF)
	}

	// 4. Missing trailing newline preserves "\ No newline at end of file".
	noNL := buildUnifiedDiff("nonl.txt", []byte("alpha\nbeta"), []byte("alpha\ngamma"))
	if strings.Count(noNL, `\ No newline at end of file`) != 2 {
		t.Fatalf("expected 2 no-newline markers, got:\n%s", noNL)
	}

	// 5. > 250,000 trimmed DP cells exercises bounded fallback cleanly.
	bigOld := make([]string, 550)
	bigNew := make([]string, 550)
	for i := range bigOld {
		bigOld[i] = strings.Repeat("o", 3) + "\n"
		bigNew[i] = strings.Repeat("n", 3) + "\n"
	}
	bigOld[0] = "same-head\n"
	bigNew[0] = "same-head\n"
	bigOld[549] = "same-tail\n"
	bigNew[549] = "same-tail\n"
	diffBig := buildUnifiedDiff("big.md", []byte(strings.Join(bigOld, "")), []byte(strings.Join(bigNew, "")))
	if !strings.Contains(diffBig, "@@ -1,550 +1,550 @@\n") || !strings.Contains(diffBig, " same-head\n") || !strings.Contains(diffBig, " same-tail\n") {
		t.Fatalf("unexpected large-input fallback diff header:\n%s", diffBig[:min(len(diffBig), 300)])
	}
}
