package validators

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/gitops"
	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

func initTestRepo(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=/nonexistent",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=Test User",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test User",
			"GIT_COMMITTER_EMAIL=test@example.com",
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Validator Repo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "init")
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

// compileHelperBinary builds a small Go executable into outPath (outside any test repo)
// so validators never depend on /bin/sh scripts (which are policy-denied).
func compileHelperBinary(t *testing.T, outDir string) string {
	t.Helper()
	srcDir := filepath.Join(t.TempDir(), "helper-src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	src := `package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	mode := "pass"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	switch mode {
	case "pass":
		fmt.Println("all tests ok aws=" + "AKIA" + "IOSFODNN7EXAMPLE")
	case "fail":
		fmt.Fprintln(os.Stderr, "unit assertion failed")
		os.Exit(1)
	case "envcheck":
		for _, k := range []string{"AWS_ACCESS_KEY_ID", "SSH_AUTH_SOCK", "LD_PRELOAD"} {
			if _, ok := os.LookupEnv(k); ok {
				fmt.Fprintf(os.Stderr, "leaked:%s\n", k)
				os.Exit(3)
			}
		}
		home := os.Getenv("HOME")
		tmp := os.Getenv("TMPDIR")
		st, err := os.Stat(tmp)
		if err != nil || st.Mode().Perm() != 0o700 {
			fmt.Fprintf(os.Stderr, "bad tmpdir %q err=%v\n", tmp, err)
			os.Exit(4)
		}
		fmt.Printf("home=%s tmpdir=%s\n", home, tmp)
	case "sleep-child":
		// Spawn a grandchild sleep process that would hang if process group is not killed.
		child := exec.Command("/bin/sleep", "30")
		_ = child.Start()
		time.Sleep(10 * time.Second)
	case "flood":
		chunk := strings.Repeat("A", 8192)
		for range 32 {
			_, _ = os.Stdout.WriteString(chunk)
		}
	case "mutate-worktree":
		cwd, _ := os.Getwd()
		_ = os.WriteFile(filepath.Join(cwd, "README.md"), []byte("# Mutated\n"), 0o600)
	default:
		fmt.Println("unknown mode")
	}
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module helper\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(outDir, "agw-test-validator")
	cmd := exec.Command("go", "build", "-o", binPath, ".")
	cmd.Dir = srcDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile helper binary: %v\n%s", err, out)
	}
	if err := os.Chmod(binPath, 0o700); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(binPath)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func setupValidatorEnv(t *testing.T) (string, *project.Store, *handoff.Service, *Service, project.Project, string, string) {
	t.Helper()
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	hofSvc, err := handoff.NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	valSvc, err := NewService(store, hofSvc)
	if err != nil {
		t.Fatal(err)
	}
	repo := initTestRepo(t, filepath.Join(base, "repo"))
	proj, err := store.AddProject(project.AddProjectInput{
		Scope: project.ScopeWork, Name: "val-proj", RepoPath: repo,
		AllowedAgents: []string{"kiro-cli"}, DefaultClassification: "internal",
	})
	if err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(base, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	bin := compileHelperBinary(t, binDir)
	return base, store, hofSvc, valSvc, proj, repo, bin
}

func TestValidatorLifecycleScrubbedEnvSummaryAndCheckpointAttachment(t *testing.T) {
	base, store, hofSvc, valSvc, proj, _, bin := setupValidatorEnv(t)
	ctx := context.Background()

	t.Setenv("AWS_ACCESS_KEY_ID", "AKIA"+"IOSFODNN7EXAMPLE")
	t.Setenv("SSH_AUTH_SOCK", "/tmp/ssh.sock")
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")

	vPass, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID: proj.ID, Label: "unit-pass", ExecutablePath: bin, FixedArgv: []string{"pass"},
	})
	if err != nil {
		t.Fatalf("AddValidator pass: %v", err)
	}
	vEnv, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID: proj.ID, Label: "env-check", ExecutablePath: bin, FixedArgv: []string{"envcheck"},
	})
	if err != nil {
		t.Fatalf("AddValidator envcheck: %v", err)
	}
	vFail, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID: proj.ID, Label: "unit-fail", ExecutablePath: bin, FixedArgv: []string{"fail"},
	})
	if err != nil {
		t.Fatalf("AddValidator fail: %v", err)
	}

	chk, err := hofSvc.CreateCheckpoint(ctx, handoff.CreateCheckpointInput{ProjectID: proj.ID, TaskRef: "VAL-1"})
	if err != nil {
		t.Fatal(err)
	}

	// Run env-check validator: verifies scrubbed env and 0700 TMPDIR removal afterwards.
	envRes, err := valSvc.RunValidator(ctx, RunValidatorInput{
		ProjectID: proj.ID, ValidatorID: vEnv.ID, ConfirmExec: true,
		ExpectedProjectRevision: proj.RegistrationRevision, ExpectedDefinitionRevision: vEnv.DefinitionRevision,
	})
	if err != nil || envRes.ObservedTest.Status != "passed" {
		t.Fatalf("envcheck failed: res=%+v err=%v", envRes, err)
	}
	if !strings.Contains(envRes.Summary, "home=/nonexistent") {
		t.Fatalf("expected HOME=/nonexistent in summary, got %q", envRes.Summary)
	}
	// Extract tmpdir from summary and confirm it was cleaned up.
	fields := strings.Fields(envRes.Summary)
	for _, f := range fields {
		if after, ok := strings.CutPrefix(f, "tmpdir="); ok {
			if _, statErr := os.Stat(after); !os.IsNotExist(statErr) {
				t.Fatalf("validator TMPDIR %s was not cleaned up (err=%v)", after, statErr)
			}
		}
	}

	// Run pass validator with checkpoint attachment and verify ephemeral summary is redacted and no raw log files exist.
	resPass, err := valSvc.RunValidator(ctx, RunValidatorInput{
		ProjectID: proj.ID, ValidatorID: vPass.ID, CheckpointID: chk.ID, ConfirmExec: true,
		ExpectedProjectRevision: proj.RegistrationRevision, ExpectedDefinitionRevision: vPass.DefinitionRevision,
	})
	if err != nil {
		t.Fatalf("RunValidator pass: %v", err)
	}
	if resPass.ObservedTest.Status != "passed" || !resPass.AttachedToCheckpoint || resPass.ObservedTest.DurationMS <= 0 {
		t.Fatalf("unexpected pass result: %+v", resPass)
	}
	if strings.Contains(resPass.Summary, "AKIA") || !strings.Contains(resPass.Summary, "[REDACTED:aws_access_key]") {
		t.Fatalf("expected redacted summary, got %q", resPass.Summary)
	}
	if _, err := os.Stat(filepath.Join(base, "state", "work", "validators")); !os.IsNotExist(err) {
		t.Fatalf("unexpected persisted raw validator logs directory (err=%v)", err)
	}

	// Run failing validator -> status="failed", ExitCode=1.
	resFail, err := valSvc.RunValidator(ctx, RunValidatorInput{
		ProjectID: proj.ID, ValidatorID: vFail.ID, ConfirmExec: true,
		ExpectedProjectRevision: proj.RegistrationRevision, ExpectedDefinitionRevision: vFail.DefinitionRevision,
	})
	if err != nil || resFail.ObservedTest.Status != "failed" || resFail.ObservedTest.ExitCode != 1 {
		t.Fatalf("unexpected fail result: res=%+v err=%v", resFail, err)
	}

	updatedChk, err := hofSvc.GetCheckpoint(chk.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(updatedChk.ObservedTests) != 1 || updatedChk.ObservedTests[0].CommandRef != vPass.CommandRef {
		t.Fatalf("checkpoint missing attached observed test: %+v", updatedChk.ObservedTests)
	}

	// Verify ListValidators and DisableValidator.
	list, err := valSvc.ListValidators(proj.ID)
	if err != nil || len(list) != 3 {
		t.Fatalf("ListValidators got (%d, %v), want 3", len(list), err)
	}
	disabled, err := valSvc.DisableValidator(vPass.ID)
	if err != nil || !disabled.Disabled || disabled.DefinitionRevision != 2 {
		t.Fatalf("DisableValidator = (%+v, %v)", disabled, err)
	}
	_ = store
}

func TestValidatorNegativeSecurityGatesAndDrift(t *testing.T) {
	base, store, _, valSvc, proj, repo, bin := setupValidatorEnv(t)
	ctx := context.Background()

	// 1. Denied registrations: shell binary, repo-local binary, writable binary, os_confined_readonly, secret arg.
	if _, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID: proj.ID, Label: "bad-shell", ExecutablePath: "/bin/sh", FixedArgv: []string{"-c", "echo hi"},
	}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("shell binary err = %v, want ErrPolicyDenied", err)
	}

	repoBin := filepath.Join(repo, "repo-bin")
	rawBin, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(repoBin, rawBin, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID: proj.ID, Label: "bad-repo", ExecutablePath: repoBin,
	}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("repo-local binary err = %v, want ErrPolicyDenied", err)
	}
	_ = os.Remove(repoBin)

	repoSymBin := filepath.Join(repo, "repo-sym-bin")
	if err := os.Symlink(bin, repoSymBin); err != nil {
		t.Fatal(err)
	}
	if _, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID: proj.ID, Label: "bad-repo-sym", ExecutablePath: repoSymBin,
	}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("symlink-inside-repo binary err = %v, want ErrPolicyDenied", err)
	}
	_ = os.Remove(repoSymBin)

	badModeBin := filepath.Join(base, "writable-bin")
	if err := os.WriteFile(badModeBin, rawBin, 0o777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(badModeBin, 0o777)
	if _, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID: proj.ID, Label: "bad-mode", ExecutablePath: badModeBin,
	}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("world-writable binary err = %v, want ErrPolicyDenied", err)
	}

	if _, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID: proj.ID, Label: "bad-os-mode", Mode: ModeOSConfinedReadOnly, ExecutablePath: bin,
	}); !errors.Is(err, ErrUnsupportedMode) {
		t.Fatalf("os_confined_readonly err = %v, want ErrUnsupportedMode", err)
	}

	if _, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID: proj.ID, Label: "bad-secret", ExecutablePath: bin, FixedArgv: []string{"AKIA" + "IOSFODNN7EXAMPLE"},
	}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("secret arg err = %v, want ErrPolicyDenied", err)
	}

	// Register valid binary for runtime denial checks.
	val, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID: proj.ID, Label: "runtime-checks", ExecutablePath: bin, FixedArgv: []string{"pass"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 2. Missing confirmation & stale revisions.
	if _, err := valSvc.RunValidator(ctx, RunValidatorInput{
		ProjectID: proj.ID, ValidatorID: val.ID, ConfirmExec: false,
		ExpectedProjectRevision: proj.RegistrationRevision, ExpectedDefinitionRevision: val.DefinitionRevision,
	}); !errors.Is(err, ErrConfirmationRequired) {
		t.Fatalf("missing confirm err = %v, want ErrConfirmationRequired", err)
	}
	if _, err := valSvc.RunValidator(ctx, RunValidatorInput{
		ProjectID: proj.ID, ValidatorID: val.ID, ConfirmExec: true,
		ExpectedProjectRevision: proj.RegistrationRevision + 1, ExpectedDefinitionRevision: val.DefinitionRevision,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale project rev err = %v, want ErrConflict", err)
	}
	if _, err := valSvc.RunValidator(ctx, RunValidatorInput{
		ProjectID: proj.ID, ValidatorID: val.ID, ConfirmExec: true,
		ExpectedProjectRevision: proj.RegistrationRevision, ExpectedDefinitionRevision: val.DefinitionRevision + 1,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale definition rev err = %v, want ErrConflict", err)
	}

	// 3. Wrong-project / cross-scope reuse rejected.
	personalRepo := initTestRepo(t, filepath.Join(base, "personal-repo"))
	pProj, err := store.AddProject(project.AddProjectInput{
		Scope: project.ScopePersonal, Name: "p-proj", RepoPath: personalRepo,
		AllowedAgents: []string{"codex-cli"}, DefaultClassification: "personal",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := valSvc.RunValidator(ctx, RunValidatorInput{
		ProjectID: pProj.ID, ValidatorID: val.ID, ConfirmExec: true,
		ExpectedProjectRevision: 1, ExpectedDefinitionRevision: 1,
	}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("wrong-project reuse err = %v, want ErrPolicyDenied", err)
	}
	if _, err := valSvc.RunValidator(ctx, RunValidatorInput{
		ProjectID: proj.ID, ValidatorID: val.ID, ConfirmExec: true,
		ExpectedProjectRevision: proj.RegistrationRevision, ExpectedDefinitionRevision: val.DefinitionRevision,
	}, project.ScopePersonal); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-scope filter err = %v, want ErrNotFound", err)
	}

	// 4. Binary SHA-256 drift rejected with ErrBinaryDrift.
	if err := os.WriteFile(bin, append(rawBin, '\n'), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := valSvc.RunValidator(ctx, RunValidatorInput{
		ProjectID: proj.ID, ValidatorID: val.ID, ConfirmExec: true,
		ExpectedProjectRevision: proj.RegistrationRevision, ExpectedDefinitionRevision: val.DefinitionRevision,
	}); !errors.Is(err, ErrBinaryDrift) {
		t.Fatalf("binary drift err = %v, want ErrBinaryDrift", err)
	}
	if err := os.WriteFile(bin, rawBin, 0o700); err != nil {
		t.Fatal(err)
	}

	// 5. Disabled validator rejected with ErrPolicyDenied.
	if _, err := valSvc.DisableValidator(val.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := valSvc.RunValidator(ctx, RunValidatorInput{
		ProjectID: proj.ID, ValidatorID: val.ID, ConfirmExec: true,
		ExpectedProjectRevision: proj.RegistrationRevision, ExpectedDefinitionRevision: 2,
	}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("disabled validator err = %v, want ErrPolicyDenied", err)
	}

	// 6. Project rebind bumps RegistrationRevision and invalidates earlier active validator.
	reboundRepo := initTestRepo(t, filepath.Join(base, "rebound-repo"))
	vActive, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID: proj.ID, Label: "pre-rebind", ExecutablePath: bin, FixedArgv: []string{"pass"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RebindProject(project.RebindProjectInput{
		ID: proj.ID, NewRepoPath: reboundRepo, ExpectedRevision: proj.RegistrationRevision,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := valSvc.RunValidator(ctx, RunValidatorInput{
		ProjectID: proj.ID, ValidatorID: vActive.ID, ConfirmExec: true,
		ExpectedProjectRevision: 2, ExpectedDefinitionRevision: vActive.DefinitionRevision,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("validator after project rebind err = %v, want ErrConflict", err)
	}
}

func TestValidatorTimeoutTruncationDirtyWorktreeIncompleteAndOutsideLocks(t *testing.T) {
	_, store, hofSvc, valSvc, proj, repo, bin := setupValidatorEnv(t)
	ctx := context.Background()

	// 1. Timeout + grandchild group cleanup -> TimedOut=true, Status="untrusted".
	vSleep, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID: proj.ID, Label: "sleep-timeout", ExecutablePath: bin, FixedArgv: []string{"sleep-child"}, TimeoutSeconds: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Verify RunValidator does NOT hold scope lock while child runs.
	var mu sync.Mutex
	lockAcquiredDuringRun := false
	valSvc.beforeExecHook = func() error {
		return store.WithScopeWriteLock(proj.Scope, func(_ *os.File) error {
			mu.Lock()
			lockAcquiredDuringRun = true
			mu.Unlock()
			return nil
		})
	}
	start := time.Now()
	resTimeout, err := valSvc.RunValidator(ctx, RunValidatorInput{
		ProjectID: proj.ID, ValidatorID: vSleep.ID, ConfirmExec: true,
		ExpectedProjectRevision: proj.RegistrationRevision, ExpectedDefinitionRevision: vSleep.DefinitionRevision,
	})
	valSvc.beforeExecHook = nil
	if err != nil {
		t.Fatalf("RunValidator timeout: %v", err)
	}
	if !lockAcquiredDuringRun {
		t.Fatalf("expected scope write lock to be free before/outside validator execution")
	}
	if !resTimeout.TimedOut || resTimeout.ObservedTest.Status != "untrusted" || time.Since(start) > 4*time.Second {
		t.Fatalf("unexpected timeout result (elapsed=%v): %+v", time.Since(start), resTimeout)
	}

	// 2. Output truncation (> 64 KiB) -> OutputTruncated=true, Status="untrusted".
	vFlood, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID: proj.ID, Label: "flood", ExecutablePath: bin, FixedArgv: []string{"flood"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resFlood, err := valSvc.RunValidator(ctx, RunValidatorInput{
		ProjectID: proj.ID, ValidatorID: vFlood.ID, ConfirmExec: true,
		ExpectedProjectRevision: proj.RegistrationRevision, ExpectedDefinitionRevision: vFlood.DefinitionRevision,
	})
	if err != nil || !resFlood.OutputTruncated || resFlood.ObservedTest.Status != "untrusted" {
		t.Fatalf("unexpected flood truncation result: res=%+v err=%v", resFlood, err)
	}

	// 3. Worktree mutation during execution -> Status="stale", never "passed", and attaches as stale to checkpoint.
	chk, err := hofSvc.CreateCheckpoint(ctx, handoff.CreateCheckpointInput{ProjectID: proj.ID, TaskRef: "MUT-1"})
	if err != nil {
		t.Fatal(err)
	}
	vMut, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID: proj.ID, Label: "mutator", ExecutablePath: bin, FixedArgv: []string{"mutate-worktree"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resMut, err := valSvc.RunValidator(ctx, RunValidatorInput{
		ProjectID: proj.ID, ValidatorID: vMut.ID, ConfirmExec: true,
		ExpectedProjectRevision: proj.RegistrationRevision, ExpectedDefinitionRevision: vMut.DefinitionRevision,
	})
	if err != nil {
		t.Fatalf("RunValidator mutator: %v", err)
	}
	if !resMut.WorktreeChangedDuringRun || resMut.ObservedTest.Status != "stale" {
		t.Fatalf("expected WorktreeChangedDuringRun=true Status=stale, got %+v", resMut)
	}
	// Attempting to attach post-mutation test to pre-mutation checkpoint fails ErrConflict.
	if _, err := hofSvc.AttachObservedTest(handoff.AttachObservedTestInput{
		CheckpointID:                 chk.ID,
		ExpectedProjectID:            proj.ID,
		ExpectedScope:                proj.Scope,
		ExpectedRegistrationRevision: proj.RegistrationRevision,
		ExpectedWorktreeFingerprint:  resMut.PostWorktreeFingerprint,
		Test:                         resMut.ObservedTest,
	}); !errors.Is(err, handoff.ErrConflict) {
		t.Fatalf("attaching post-mutation result to old checkpoint err = %v, want handoff.ErrConflict", err)
	}
	// Reset README.md clean and verify incomplete capture downgrade -> Status="unknown".
	_ = os.WriteFile(filepath.Join(repo, "README.md"), []byte("# Validator Repo\n"), 0o600)
	tinyLimits := gitops.DefaultLimits()
	tinyLimits.MaxCommandOutputBytes = 16
	valTiny := valSvc.WithLimits(tinyLimits)
	vPass2, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID: proj.ID, Label: "tiny-incomplete", ExecutablePath: bin, FixedArgv: []string{"pass"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resInc, err := valTiny.RunValidator(ctx, RunValidatorInput{
		ProjectID: proj.ID, ValidatorID: vPass2.ID, ConfirmExec: true,
		ExpectedProjectRevision: proj.RegistrationRevision, ExpectedDefinitionRevision: vPass2.DefinitionRevision,
	})
	if err != nil {
		t.Fatalf("RunValidator tiny limits: %v", err)
	}
	if resInc.ObservedTest.Status != "unknown" {
		t.Fatalf("expected Status=unknown on incomplete capture, got %+v", resInc)
	}
	// Incomplete capture with CheckpointID fails closed instead of attaching with empty fingerprint.
	if _, err := valTiny.RunValidator(ctx, RunValidatorInput{
		ProjectID: proj.ID, ValidatorID: vPass2.ID, CheckpointID: chk.ID, ConfirmExec: true,
		ExpectedProjectRevision: proj.RegistrationRevision, ExpectedDefinitionRevision: vPass2.DefinitionRevision,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("attaching incomplete capture result err = %v, want ErrConflict", err)
	}

	// 4. Binary swap before spawn (via beforeSpawnHook after openVerifiedExecutableFD) still executes
	// verified original FD inode and fails post-exec check with ErrBinaryDrift without attaching.
	swapSrc := compileHelperBinary(t, t.TempDir())
	rawPassBin, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	valSvc.beforeSpawnHook = func() error {
		tmpSwap := bin + ".new"
		swapBytes, err := os.ReadFile(swapSrc)
		if err != nil {
			return err
		}
		if err := os.WriteFile(tmpSwap, append(swapBytes, '\n'), 0o700); err != nil {
			return err
		}
		return os.Rename(tmpSwap, bin)
	}
	_, swapErr := valSvc.RunValidator(ctx, RunValidatorInput{
		ProjectID: proj.ID, ValidatorID: vPass2.ID, CheckpointID: chk.ID, ConfirmExec: true,
		ExpectedProjectRevision: proj.RegistrationRevision, ExpectedDefinitionRevision: vPass2.DefinitionRevision,
	})
	valSvc.beforeSpawnHook = nil
	_ = os.WriteFile(bin, rawPassBin, 0o700)
	if !errors.Is(swapErr, ErrBinaryDrift) {
		t.Fatalf("binary rename swap before spawn err = %v, want ErrBinaryDrift", swapErr)
	}
	afterChk, err := hofSvc.GetCheckpoint(chk.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(afterChk.ObservedTests) != 0 {
		t.Fatalf("checkpoint mutated despite binary swap TOCTOU failure: %+v", afterChk.ObservedTests)
	}
}
