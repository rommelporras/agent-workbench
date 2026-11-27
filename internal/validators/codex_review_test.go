package validators

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

func compileCodexHelper(t *testing.T, outDir, name string) string {
	t.Helper()
	srcDir := filepath.Join(t.TempDir(), "codex-helper-src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	src := `package main

import (
	"fmt"
	"os"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

func main() {
	mode := "ok"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	switch mode {
	case "cwd-marker":
		var sig int32
		_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, syscall.PR_GET_PDEATHSIG, uintptr(unsafe.Pointer(&sig)), 0, 0, 0, 0)
		if errno != 0 || syscall.Signal(sig) != syscall.SIGKILL {
			fmt.Fprintf(os.Stderr, "unexpected parent-death signal %d (%v)", sig, errno)
			os.Exit(3)
		}
		b, err := os.ReadFile("marker.txt")
		if err != nil {
			fmt.Fprintf(os.Stderr, "read marker: %v\n", err)
			os.Exit(2)
		}
		fmt.Print(string(b))
	case "check-fd":
		fd, _ := strconv.Atoi(os.Args[2])
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err == nil {
			fmt.Fprintf(os.Stderr, "inherited fd %d still open\n", fd)
			os.Exit(9)
		}
		fmt.Printf("fd-%d-closed\n", fd)
	case "sleep":
		time.Sleep(5 * time.Second)
	case "version":
		fmt.Println("ORIGINAL_SEALED_VERSION")
	default:
		fmt.Println("ok")
	}
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(outDir, name)
	cmd := exec.Command("go", "build", "-o", outPath, filepath.Join(srcDir, "main.go"))
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build codex helper: %v\n%s", err, out)
	}
	if err := os.Chmod(outPath, 0o755); err != nil {
		t.Fatal(err)
	}
	return outPath
}

func TestValidatorPinnedDirFDSurvivesRenameBeforeSpawn(t *testing.T) {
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

	repo := initTestRepo(t, filepath.Join(base, "repo-dirpin"))
	origSub := filepath.Join(repo, "sub")
	if err := os.MkdirAll(origSub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(origSub, "marker.txt"), []byte("PINNED_ORIGINAL_DIR\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(base, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := compileCodexHelper(t, binDir, "dirpin-helper")

	proj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopePersonal,
		Name:                  "dirpin",
		RepoPath:              repo,
		AllowedAgents:         []string{"codex-cli"},
		DefaultClassification: "personal",
	})
	if err != nil {
		t.Fatal(err)
	}
	val, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID:         proj.ID,
		Label:             "dirpin",
		ExecutablePath:    exe,
		FixedArgv:         []string{"cwd-marker"},
		WorktreeRelSubdir: "sub",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Swap sub with a decoy directory right after openWorktreeDirFD and before spawn.
	valSvc.beforeSpawnHook = func() error {
		if err := os.Rename(origSub, filepath.Join(repo, "sub_moved")); err != nil {
			return err
		}
		if err := os.MkdirAll(origSub, 0o755); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(origSub, "marker.txt"), []byte("DECOY_SWAPPED_DIR\n"), 0o600)
	}

	res, err := valSvc.RunValidator(context.Background(), RunValidatorInput{
		ProjectID:                  proj.ID,
		ValidatorID:                val.ID,
		ConfirmExec:                true,
		ExpectedProjectRevision:    proj.RegistrationRevision,
		ExpectedDefinitionRevision: val.DefinitionRevision,
	})
	if err != nil {
		t.Fatalf("RunValidator: %v", err)
	}
	if !strings.Contains(res.Summary, "PINNED_ORIGINAL_DIR") {
		t.Fatalf("expected child to run in pinned original dir, got summary %q", res.Summary)
	}
	if strings.Contains(res.Summary, "DECOY_SWAPPED_DIR") {
		t.Fatalf("child executed in swapped decoy dir: %q", res.Summary)
	}
}

func TestValidatorLateDisableBeforeAttachRejectsAndPreservesNotes(t *testing.T) {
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

	repo := initTestRepo(t, filepath.Join(base, "repo-late-disable"))
	binDir := filepath.Join(base, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := compileCodexHelper(t, binDir, "late-helper")

	proj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopeWork,
		Name:                  "late-proj",
		RepoPath:              repo,
		AllowedAgents:         []string{"kiro-cli"},
		DefaultClassification: "internal",
	})
	if err != nil {
		t.Fatal(err)
	}
	chk, err := hofSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID: proj.ID,
		TaskRef:   "TASK-LATE-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	val, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID:      proj.ID,
		Label:          "late-check",
		ExecutablePath: exe,
		FixedArgv:      []string{"ok"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate concurrent notes update + validator disable right before final lock/attach.
	valSvc.beforeAttachHook = func() error {
		if _, err := hofSvc.UpdateCheckpointNotes(handoff.UpdateNotesInput{
			CheckpointID:          chk.ID,
			ExpectedNotesRevision: 0,
			AdvisoryNotes: handoff.AdvisoryNotes{
				Objective: "concurrent note preserved",
			},
		}, proj.Scope); err != nil {
			return err
		}
		_, err := valSvc.DisableValidator(val.ID, proj.Scope)
		return err
	}

	if _, err := valSvc.RunValidator(context.Background(), RunValidatorInput{
		ProjectID:                  proj.ID,
		ValidatorID:                val.ID,
		CheckpointID:               chk.ID,
		ConfirmExec:                true,
		ExpectedProjectRevision:    proj.RegistrationRevision,
		ExpectedDefinitionRevision: val.DefinitionRevision,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on late disable before attach, got %v", err)
	}

	afterChk, err := hofSvc.GetCheckpoint(chk.ID, proj.Scope)
	if err != nil {
		t.Fatal(err)
	}
	if len(afterChk.ObservedTests) != 0 {
		t.Fatalf("expected zero attached tests after late disable, got %+v", afterChk.ObservedTests)
	}
	if afterChk.Notes == nil || afterChk.Notes.AdvisoryNotes.Objective != "concurrent note preserved" {
		t.Fatalf("expected concurrent notes preserved, got %+v", afterChk.Notes)
	}
}

func TestValidatorClosesInheritedNonStdioFDs(t *testing.T) {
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

	repo := initTestRepo(t, filepath.Join(base, "repo-fd"))
	binDir := filepath.Join(base, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := compileCodexHelper(t, binDir, "fd-helper")

	// Create a pipe and clear FD_CLOEXEC on its read end to simulate an inherited launcher FD.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, r.Fd(), syscall.F_SETFD, 0); errno != 0 {
		t.Fatalf("clear FD_CLOEXEC: %v", errno)
	}

	proj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopePersonal,
		Name:                  "fd-proj",
		RepoPath:              repo,
		AllowedAgents:         []string{"codex-cli"},
		DefaultClassification: "personal",
	})
	if err != nil {
		t.Fatal(err)
	}
	val, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID:      proj.ID,
		Label:          "fd-check",
		ExecutablePath: exe,
		FixedArgv:      []string{"check-fd", strconv.Itoa(int(r.Fd()))},
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := valSvc.RunValidator(context.Background(), RunValidatorInput{
		ProjectID:                  proj.ID,
		ValidatorID:                val.ID,
		ConfirmExec:                true,
		ExpectedProjectRevision:    proj.RegistrationRevision,
		ExpectedDefinitionRevision: val.DefinitionRevision,
	})
	if err != nil {
		t.Fatalf("RunValidator: %v", err)
	}
	if res.ObservedTest.ExitCode != 0 || !strings.Contains(res.Summary, fmt.Sprintf("fd-%d-closed", r.Fd())) {
		t.Fatalf("expected inherited fd to be closed in child, got exit=%d summary=%q", res.ObservedTest.ExitCode, res.Summary)
	}
}

func TestValidatorCrossProcessProjectFlockRejectsOverlap(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	store1, err := project.NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	hof1, err := handoff.NewService(store1)
	if err != nil {
		t.Fatal(err)
	}
	val1, err := NewService(store1, hof1)
	if err != nil {
		t.Fatal(err)
	}

	// Second independent Service instance simulates a second CLI process (separate in-process map).
	store2, err := project.NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	hof2, err := handoff.NewService(store2)
	if err != nil {
		t.Fatal(err)
	}
	val2, err := NewService(store2, hof2)
	if err != nil {
		t.Fatal(err)
	}

	repo := initTestRepo(t, filepath.Join(base, "repo-flock"))
	binDir := filepath.Join(base, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := compileCodexHelper(t, binDir, "flock-helper")

	proj, err := store1.AddProject(project.AddProjectInput{
		Scope:                 project.ScopePersonal,
		Name:                  "flock-proj",
		RepoPath:              repo,
		AllowedAgents:         []string{"codex-cli"},
		DefaultClassification: "personal",
	})
	if err != nil {
		t.Fatal(err)
	}
	val, err := val1.AddValidator(AddValidatorInput{
		ProjectID:      proj.ID,
		Label:          "flock-check",
		ExecutablePath: exe,
		FixedArgv:      []string{"ok"},
	})
	if err != nil {
		t.Fatal(err)
	}

	release, err := val1.acquireProjectRunSlot(proj.Scope, proj.ID)
	if err != nil {
		t.Fatalf("acquireProjectRunSlot: %v", err)
	}
	defer release()

	if _, err := val2.RunValidator(context.Background(), RunValidatorInput{
		ProjectID:                  proj.ID,
		ValidatorID:                val.ID,
		ConfirmExec:                true,
		ExpectedProjectRevision:    proj.RegistrationRevision,
		ExpectedDefinitionRevision: val.DefinitionRevision,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict from second service instance when project flock is held, got %v", err)
	}
}

func TestValidatorSealedMemFDResistsInPlaceMutationAndLaunchErrorDoesNotAttach(t *testing.T) {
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

	repo := initTestRepo(t, filepath.Join(base, "repo-memfd"))
	binDir := filepath.Join(base, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := compileCodexHelper(t, binDir, "memfd-helper")

	proj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopePersonal,
		Name:                  "memfd-proj",
		RepoPath:              repo,
		AllowedAgents:         []string{"codex-cli"},
		DefaultClassification: "personal",
	})
	if err != nil {
		t.Fatal(err)
	}
	chk, err := hofSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID: proj.ID,
		TaskRef:   "TASK-MEMFD-1",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Subtest 1: In-place overwrite after sealing cannot alter executed bytes; post-run check still catches ErrBinaryDrift.
	val, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID:      proj.ID,
		Label:          "memfd-check",
		ExecutablePath: exe,
		FixedArgv:      []string{"version"},
	})
	if err != nil {
		t.Fatal(err)
	}
	valSvc.beforeSpawnHook = func() error {
		// Overwrite on-disk executable in place with invalid bytes after memfd was sealed.
		return os.WriteFile(exe, []byte("MUTATED_IN_PLACE_GARBAGE"), 0o755)
	}
	_, err = valSvc.RunValidator(context.Background(), RunValidatorInput{
		ProjectID:                  proj.ID,
		ValidatorID:                val.ID,
		CheckpointID:               chk.ID,
		ConfirmExec:                true,
		ExpectedProjectRevision:    proj.RegistrationRevision,
		ExpectedDefinitionRevision: val.DefinitionRevision,
	})
	if !errors.Is(err, ErrBinaryDrift) {
		t.Fatalf("expected ErrBinaryDrift after in-place on-disk mutation, got %v", err)
	}
	valSvc.beforeSpawnHook = nil

	// Subtest 2: Launch (Start) error on unsupported executable format returns error and attaches zero ObservedTests.
	badExe := filepath.Join(binDir, "bad-exec-format")
	if err := os.WriteFile(badExe, []byte("#!/nonexistent/missing-interpreter\necho nope\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	badVal, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID:      proj.ID,
		Label:          "bad-format",
		ExecutablePath: badExe,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := valSvc.RunValidator(context.Background(), RunValidatorInput{
		ProjectID:                  proj.ID,
		ValidatorID:                badVal.ID,
		CheckpointID:               chk.ID,
		ConfirmExec:                true,
		ExpectedProjectRevision:    proj.RegistrationRevision,
		ExpectedDefinitionRevision: badVal.DefinitionRevision,
	}); err == nil {
		t.Fatalf("expected launch error for unsupported executable format")
	}
	afterChk, err := hofSvc.GetCheckpoint(chk.ID, proj.Scope)
	if err != nil {
		t.Fatal(err)
	}
	if len(afterChk.ObservedTests) != 0 {
		t.Fatalf("expected zero attached tests on launch failure, got %+v", afterChk.ObservedTests)
	}
}

func TestValidatorContextCancelKillsChildPromptly(t *testing.T) {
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

	repo := initTestRepo(t, filepath.Join(base, "repo-cancel"))
	binDir := filepath.Join(base, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := compileCodexHelper(t, binDir, "cancel-helper")

	proj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopePersonal,
		Name:                  "cancel-proj",
		RepoPath:              repo,
		AllowedAgents:         []string{"codex-cli"},
		DefaultClassification: "personal",
	})
	if err != nil {
		t.Fatal(err)
	}
	val, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID:      proj.ID,
		Label:          "sleep-cancel",
		ExecutablePath: exe,
		FixedArgv:      []string{"sleep"},
		TimeoutSeconds: 30,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	res, err := valSvc.RunValidator(ctx, RunValidatorInput{
		ProjectID:                  proj.ID,
		ValidatorID:                val.ID,
		ConfirmExec:                true,
		ExpectedProjectRevision:    proj.RegistrationRevision,
		ExpectedDefinitionRevision: val.DefinitionRevision,
	})
	elapsed := time.Since(start)
	if elapsed > 3*time.Second {
		t.Fatalf("expected cancelled validator to terminate promptly, took %v", elapsed)
	}
	if err == nil && !res.TimedOut {
		t.Fatalf("expected cancelled run to error or report TimedOut=true, got %+v", res)
	}
}

func TestValidatorStoreRejectsTamperedPersistedRowsOnLoad(t *testing.T) {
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

	repo := initTestRepo(t, filepath.Join(base, "repo-tamper"))
	binDir := filepath.Join(base, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := compileCodexHelper(t, binDir, "tamper-helper")

	proj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopePersonal,
		Name:                  "tamper-proj",
		RepoPath:              repo,
		AllowedAgents:         []string{"codex-cli"},
		DefaultClassification: "personal",
	})
	if err != nil {
		t.Fatal(err)
	}
	val, err := valSvc.AddValidator(AddValidatorInput{
		ProjectID:      proj.ID,
		Label:          "tamper-check",
		ExecutablePath: exe,
		FixedArgv:      []string{"ok"},
	})
	if err != nil {
		t.Fatal(err)
	}

	valPath := filepath.Join(base, "state", "personal", "registry", "validators.json")
	raw, err := os.ReadFile(valPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = valSvc.AddValidator(AddValidatorInput{ProjectID: proj.ID, Label: "bad-argv", ExecutablePath: exe, FixedArgv: []string{"\xff"}})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("non-UTF-8 registration: %v", err)
	}
	rows, err := valSvc.ListValidators(proj.ID)
	if err != nil || len(rows) != 1 || rows[0].ID != val.ID {
		t.Fatalf("registry after rejected argv: %v, %v", rows, err)
	}
	var vs ValidatorStore
	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatal(err)
	}

	// Tamper fixed_argv without updating command_ref digest.
	vs.Validators[0].FixedArgv = []string{"tampered-arg"}
	corrupt, err := json.MarshalIndent(vs, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(valPath, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := valSvc.GetValidator(val.ID, proj.Scope); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("expected ErrUnsupportedSchema for tampered fixed_argv/command_ref, got %v", err)
	}

	// Restore fixed_argv and tamper worktree_rel_subdir with traversal.
	vs.Validators[0].FixedArgv = []string{"ok"}
	vs.Validators[0].WorktreeRelSubdir = "../escape"
	corrupt2, err := json.MarshalIndent(vs, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(valPath, corrupt2, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := valSvc.ListValidators(proj.ID, proj.Scope); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("expected ErrUnsupportedSchema for tampered worktree_rel_subdir, got %v", err)
	}
}

func TestSourceModeDeniesCallerExecution(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may execute any file with an execute bit")
	}
	file := filepath.Join(t.TempDir(), "validator")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o641); err != nil {
		t.Fatal(err)
	}
	if _, _, err := inspectPinnedExecutable(file, "", "", true); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("owner-denied mode: %v", err)
	}
}

func TestSourceMountDeniesExecution(t *testing.T) {
	for _, dir := range []string{"/dev/shm", "/run/lock", os.TempDir()} {
		var st syscall.Statfs_t
		if syscall.Statfs(dir, &st) != nil || st.Flags&0x8 == 0 {
			continue
		}
		f, err := os.CreateTemp(dir, "validator-*")
		if err != nil {
			continue
		}
		defer os.Remove(f.Name())
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(f.Name(), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, _, err := inspectPinnedExecutable(f.Name(), "", "", true); !errors.Is(err, ErrPolicyDenied) || !strings.Contains(err.Error(), "noexec") {
			t.Fatalf("executable on noexec mount: %v", err)
		}
		return
	}
	t.Skip("no writable noexec test mount")
}
