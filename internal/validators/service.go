package validators

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/agent-workbench/agent-workbench/internal/executil"
	"github.com/agent-workbench/agent-workbench/internal/gitops"
	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
	"github.com/agent-workbench/agent-workbench/internal/redaction"
)

const (
	registryDirName    = "registry"
	validatorsFileName = "validators.json"
)

var (
	validLabelRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

	disallowedExecutables = map[string]struct{}{
		"ash":     {},
		"bash":    {},
		"busybox": {},
		"csh":     {},
		"dash":    {},
		"env":     {},
		"eval":    {},
		"fish":    {},
		"ksh":     {},
		"nohup":   {},
		"sh":      {},
		"su":      {},
		"sudo":    {},
		"tcsh":    {},
		"timeout": {},
		"xargs":   {},
		"zsh":     {},
	}
)

// Service manages Phase 1.2 CLI-only validator registrations and bounded execution.
type Service struct {
	store    *project.Store
	handoffs *handoff.Service
	limits   gitops.Limits
	now      func() time.Time

	mu               sync.Mutex
	activeProjects   map[string]bool
	beforeExecHook   func() error
	beforeSpawnHook  func() error
	beforeAttachHook func() error
}

// NewService constructs a validator Service backed by store and hofSvc.
func NewService(store *project.Store, hofSvc *handoff.Service) (*Service, error) {
	if store == nil || hofSvc == nil {
		return nil, fmt.Errorf("%w: store and handoff service are required", ErrInvalidInput)
	}
	return &Service{
		store:          store,
		handoffs:       hofSvc,
		limits:         gitops.DefaultLimits(),
		now:            func() time.Time { return time.Now().UTC() },
		activeProjects: make(map[string]bool),
	}, nil
}

// WithLimits returns a shallow copy using custom Git inspection limits (for tests).
func (s *Service) WithLimits(limits gitops.Limits) *Service {
	return &Service{
		store:            s.store,
		handoffs:         s.handoffs,
		limits:           limits,
		now:              s.now,
		activeProjects:   make(map[string]bool),
		beforeExecHook:   s.beforeExecHook,
		beforeSpawnHook:  s.beforeSpawnHook,
		beforeAttachHook: s.beforeAttachHook,
	}
}

// AddValidator registers a pre-approved allowlisted validator binary and fixed argv for a project.
func (s *Service) AddValidator(input AddValidatorInput) (Validator, error) {
	if !project.IsValidProjectID(input.ProjectID) {
		return Validator{}, fmt.Errorf("%w: invalid project_id %q", ErrInvalidInput, input.ProjectID)
	}
	label := strings.TrimSpace(input.Label)
	if !validLabelRe.MatchString(label) {
		return Validator{}, fmt.Errorf("%w: label must match %s", ErrInvalidInput, validLabelRe.String())
	}

	mode, err := normalizeMode(input.Mode)
	if err != nil {
		return Validator{}, err
	}

	timeout := input.TimeoutSeconds
	if timeout == 0 {
		timeout = DefaultTimeoutSeconds
	}
	if timeout < 1 || timeout > MaxTimeoutSeconds {
		return Validator{}, fmt.Errorf("%w: timeout_seconds must be between 1 and %d", ErrInvalidInput, MaxTimeoutSeconds)
	}

	argv, cmdRefDigest, err := validateAndDigestArgv(input.FixedArgv)
	if err != nil {
		return Validator{}, err
	}

	relSubdir, err := cleanRelSubdir(input.WorktreeRelSubdir)
	if err != nil {
		return Validator{}, err
	}

	proj, err := s.store.GetProject(input.ProjectID)
	if err != nil {
		return Validator{}, mapProjectErr(err)
	}

	resolvedExe, exeSHA, err := inspectPinnedExecutable(input.ExecutablePath, proj.RepoPath, proj.GitCommonDir, true)
	if err != nil {
		return Validator{}, err
	}
	if wd, _, err := openWorktreeDirFD(proj.RepoPath, relSubdir); err != nil {
		return Validator{}, err
	} else {
		_ = wd.Close()
	}

	cmdRef := fmt.Sprintf("%s:%s#%s", label, filepath.Base(resolvedExe), cmdRefDigest)
	if err := scanRegistrationSecrets(label, argv, cmdRef); err != nil {
		return Validator{}, err
	}

	valID, err := project.NewOpaqueID("val_")
	if err != nil {
		return Validator{}, err
	}

	var created Validator
	err = s.store.WithScopeWriteLock(proj.Scope, func(scopeDir *os.File) error {
		lockedProj, err := s.store.GetProjectInScopeLocked(scopeDir, proj.Scope, proj.ID)
		if err != nil {
			return mapProjectErr(err)
		}
		if lockedProj.RegistrationRevision != proj.RegistrationRevision ||
			lockedProj.RepoPath != proj.RepoPath ||
			lockedProj.GitCommonDir != proj.GitCommonDir {
			return fmt.Errorf("%w: project %s registration changed during validator add", ErrConflict, proj.ID)
		}

		regDir, err := project.EnsurePrivateDirAt(int(scopeDir.Fd()), registryDirName)
		if err != nil {
			return err
		}
		defer regDir.Close()

		store, err := readValidatorsAt(regDir, proj.Scope)
		if err != nil {
			return err
		}
		for _, existing := range store.Validators {
			if existing.ProjectID == proj.ID && !existing.Disabled && existing.Label == label {
				return fmt.Errorf("%w: active validator with label %q already exists for project %s", ErrConflict, label, proj.ID)
			}
		}

		now := s.now()
		val := Validator{
			SchemaVersion:               SchemaVersion,
			ID:                          valID,
			ProjectID:                   proj.ID,
			Scope:                       proj.Scope,
			Label:                       label,
			Mode:                        mode,
			ExecutableResolvedPath:      resolvedExe,
			ExecutableSHA256:            exeSHA,
			FixedArgv:                   argv,
			CommandRef:                  cmdRef,
			WorktreeRelSubdir:           relSubdir,
			TimeoutSeconds:              timeout,
			ProjectRegistrationRevision: lockedProj.RegistrationRevision,
			DefinitionRevision:          1,
			CreatedAt:                   now,
			UpdatedAt:                   now,
		}
		store.Validators = append(store.Validators, val)
		if err := project.WriteJSONAtomicAt(regDir, validatorsFileName, store); err != nil {
			return err
		}
		created = val
		return nil
	})
	if err != nil {
		return Validator{}, err
	}
	return created, nil
}

// ListValidators lists registered validators filtered optionally by projectID and scopes.
func (s *Service) ListValidators(projectID string, allowedScopes ...project.Scope) ([]Validator, error) {
	if projectID != "" && !project.IsValidProjectID(projectID) {
		return nil, fmt.Errorf("%w: invalid project_id %q", ErrInvalidInput, projectID)
	}
	selected, err := project.NormalizeScopeList(allowedScopes)
	if err != nil {
		return nil, mapProjectErr(err)
	}

	out := []Validator{}
	for _, sc := range selected {
		err := s.store.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				return nil
			}
			regDir, regExists, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), registryDirName)
			if err != nil {
				return mapProjectErr(err)
			}
			if !regExists {
				return nil
			}
			defer regDir.Close()

			st, err := readValidatorsAt(regDir, sc)
			if err != nil {
				return err
			}
			for _, v := range st.Validators {
				if projectID == "" || v.ProjectID == projectID {
					out = append(out, v)
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// GetValidator returns a validator record by ID within allowedScopes.
func (s *Service) GetValidator(id string, allowedScopes ...project.Scope) (Validator, error) {
	if !IsValidValidatorID(id) {
		return Validator{}, fmt.Errorf("%w: invalid validator_id %q", ErrInvalidInput, id)
	}
	selected, err := project.NormalizeScopeList(allowedScopes)
	if err != nil {
		return Validator{}, mapProjectErr(err)
	}
	for _, sc := range selected {
		var found Validator
		var ok bool
		err := s.store.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				return nil
			}
			regDir, regExists, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), registryDirName)
			if err != nil {
				return mapProjectErr(err)
			}
			if !regExists {
				return nil
			}
			defer regDir.Close()

			st, err := readValidatorsAt(regDir, sc)
			if err != nil {
				return err
			}
			for _, v := range st.Validators {
				if v.ID == id {
					found = v
					ok = true
					return nil
				}
			}
			return nil
		})
		if err != nil {
			return Validator{}, err
		}
		if ok {
			return found, nil
		}
	}
	return Validator{}, fmt.Errorf("%w: validator %s", ErrNotFound, id)
}

// DisableValidator marks a registered validator disabled and increments its DefinitionRevision.
func (s *Service) DisableValidator(id string, allowedScopes ...project.Scope) (Validator, error) {
	if !IsValidValidatorID(id) {
		return Validator{}, fmt.Errorf("%w: invalid validator_id %q", ErrInvalidInput, id)
	}
	cur, err := s.GetValidator(id, allowedScopes...)
	if err != nil {
		return Validator{}, err
	}

	var updated Validator
	err = s.store.WithScopeWriteLock(cur.Scope, func(scopeDir *os.File) error {
		regDir, err := project.EnsurePrivateDirAt(int(scopeDir.Fd()), registryDirName)
		if err != nil {
			return err
		}
		defer regDir.Close()

		st, err := readValidatorsAt(regDir, cur.Scope)
		if err != nil {
			return err
		}
		idx := -1
		for i := range st.Validators {
			if st.Validators[i].ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("%w: validator %s", ErrNotFound, id)
		}
		if !st.Validators[idx].Disabled {
			st.Validators[idx].Disabled = true
			st.Validators[idx].DefinitionRevision++
			st.Validators[idx].UpdatedAt = s.now()
			if err := project.WriteJSONAtomicAt(regDir, validatorsFileName, st); err != nil {
				return err
			}
		}
		updated = st.Validators[idx]
		return nil
	})
	if err != nil {
		return Validator{}, err
	}
	return updated, nil
}

// RunValidator executes a confirmed pre-registered validator outside scope locks using a scrubbed
// environment, verifies binary SHA-256 and repo identity before running, captures pre/post Git
// fingerprints, and optionally attaches the result to CheckpointID.
func (s *Service) RunValidator(ctx context.Context, input RunValidatorInput, allowedScopes ...project.Scope) (RunResult, error) {
	if !project.IsValidProjectID(input.ProjectID) {
		return RunResult{}, fmt.Errorf("%w: invalid project_id %q", ErrInvalidInput, input.ProjectID)
	}
	if !IsValidValidatorID(input.ValidatorID) {
		return RunResult{}, fmt.Errorf("%w: invalid validator_id %q", ErrInvalidInput, input.ValidatorID)
	}
	if input.CheckpointID != "" && !handoff.IsValidCheckpointID(input.CheckpointID) {
		return RunResult{}, fmt.Errorf("%w: invalid checkpoint_id %q", ErrInvalidInput, input.CheckpointID)
	}
	if !input.ConfirmExec {
		return RunResult{}, fmt.Errorf("%w: pass explicit confirmation before executing validator", ErrConfirmationRequired)
	}
	selected, err := project.NormalizeScopeList(allowedScopes)
	if err != nil {
		return RunResult{}, mapProjectErr(err)
	}

	val, proj, err := s.loadValidatedForRun(input.ValidatorID, input.ProjectID, selected)
	if err != nil {
		return RunResult{}, err
	}
	if val.Disabled {
		return RunResult{}, fmt.Errorf("%w: validator %s is disabled", ErrPolicyDenied, val.ID)
	}
	if val.Mode != ModeTrustedRepoCLI {
		return RunResult{}, fmt.Errorf("%w: %s", ErrUnsupportedMode, val.Mode)
	}
	if val.ProjectRegistrationRevision != proj.RegistrationRevision {
		return RunResult{}, fmt.Errorf("%w: validator %s bound to project revision %d, current project revision is %d; re-register validator",
			ErrConflict, val.ID, val.ProjectRegistrationRevision, proj.RegistrationRevision)
	}
	if input.ExpectedProjectRevision != proj.RegistrationRevision {
		return RunResult{}, fmt.Errorf("%w: expected project revision %d, actual %d",
			ErrConflict, input.ExpectedProjectRevision, proj.RegistrationRevision)
	}
	if input.ExpectedDefinitionRevision != val.DefinitionRevision {
		return RunResult{}, fmt.Errorf("%w: expected validator definition revision %d, actual %d",
			ErrConflict, input.ExpectedDefinitionRevision, val.DefinitionRevision)
	}
	if val.TimeoutSeconds < 1 || val.TimeoutSeconds > MaxTimeoutSeconds {
		return RunResult{}, fmt.Errorf("%w: invalid validator timeout %d", ErrUnsupportedSchema, val.TimeoutSeconds)
	}

	var targetChk handoff.Checkpoint
	if input.CheckpointID != "" {
		chk, err := s.handoffs.GetCheckpoint(input.CheckpointID, proj.Scope)
		if err != nil {
			return RunResult{}, mapHandoffErr(err)
		}
		if chk.ProjectID != proj.ID || chk.Scope != proj.Scope {
			return RunResult{}, fmt.Errorf("%w: checkpoint %s does not belong to project %s in %s scope", ErrCrossScopeConflict, chk.ID, proj.ID, proj.Scope)
		}
		targetChk = chk
	}

	releaseSlot, err := s.acquireProjectRunSlot(proj.Scope, proj.ID)
	if err != nil {
		return RunResult{}, err
	}
	defer releaseSlot()

	// Re-verify Git repo identity, pinned binary integrity, and confined working directory
	// strictly outside scope locks.
	repoRes, err := project.ResolveGitRepo(proj.RepoPath)
	if err != nil {
		return RunResult{}, fmt.Errorf("%w: resolve project repository: %v", ErrConflict, err)
	}
	if repoRes.RepoPath != proj.RepoPath || repoRes.GitCommonDir != proj.GitCommonDir {
		return RunResult{}, fmt.Errorf("%w: registered repository path or git_common_dir drifted since registration", ErrConflict)
	}

	// Inspect pinned executable once before pre-run git capture, then re-open into a sealed
	// immutable executable descriptor and pinned working-directory FD right before spawn.
	if s.beforeExecHook != nil {
		if err := s.beforeExecHook(); err != nil {
			return RunResult{}, err
		}
	}

	resolvedExe, liveSHA, err := inspectPinnedExecutable(val.ExecutableResolvedPath, proj.RepoPath, proj.GitCommonDir, false)
	if err != nil {
		return RunResult{}, err
	}
	if resolvedExe != val.ExecutableResolvedPath || liveSHA != val.ExecutableSHA256 {
		return RunResult{}, fmt.Errorf("%w: pinned validator executable changed since registration", ErrBinaryDrift)
	}
	if wdCheck, _, err := openWorktreeDirFD(proj.RepoPath, val.WorktreeRelSubdir); err != nil {
		return RunResult{}, err
	} else {
		_ = wdCheck.Close()
	}

	preInsp, preErr := gitops.InspectWithOptions(ctx, proj.RepoPath, s.limits, gitops.InspectOptions{
		ExpectedRepoPath:     proj.RepoPath,
		ExpectedGitCommonDir: proj.GitCommonDir,
	})
	if preErr != nil && !isNonFatalCaptureErr(preErr) {
		return RunResult{}, fmt.Errorf("%w: pre-run git capture failed: %v", ErrConflict, preErr)
	}

	// Revalidate registration/validator and pin both a sealed executable memfd and the exact
	// working-directory descriptor immediately before spawn.
	curVal, curProj, err := s.loadValidatedForRun(val.ID, proj.ID, []project.Scope{proj.Scope})
	if err != nil {
		return RunResult{}, err
	}
	if curVal.Disabled ||
		curVal.DefinitionRevision != val.DefinitionRevision ||
		curVal.ExecutableSHA256 != val.ExecutableSHA256 ||
		curProj.RegistrationRevision != proj.RegistrationRevision ||
		curProj.RepoPath != proj.RepoPath ||
		curProj.GitCommonDir != proj.GitCommonDir {
		return RunResult{}, fmt.Errorf("%w: project or validator definition changed before execution", ErrConflict)
	}
	exeF, resolvedExe, liveSHA, err := openSealedVerifiedExecutableFD(val.ExecutableResolvedPath, proj.RepoPath, proj.GitCommonDir, false)
	if err != nil {
		return RunResult{}, err
	}
	defer exeF.Close()
	if resolvedExe != val.ExecutableResolvedPath || liveSHA != val.ExecutableSHA256 {
		return RunResult{}, fmt.Errorf("%w: pinned validator executable changed before spawn", ErrBinaryDrift)
	}
	workDirF, _, err := openWorktreeDirFD(proj.RepoPath, val.WorktreeRelSubdir)
	if err != nil {
		return RunResult{}, err
	}
	defer workDirF.Close()

	if s.beforeSpawnHook != nil {
		if err := s.beforeSpawnHook(); err != nil {
			return RunResult{}, err
		}
	}

	if err := executil.CloseNonStdioFDsOnExec(); err != nil {
		return RunResult{}, fmt.Errorf("harden child file descriptors: %w", err)
	}

	tmpDir, err := os.MkdirTemp("", "agw-val-*")
	if err != nil {
		return RunResult{}, fmt.Errorf("create validator TMPDIR: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		return RunResult{}, fmt.Errorf("chmod validator TMPDIR: %w", err)
	}

	runTimeout := time.Duration(val.TimeoutSeconds) * time.Second
	runCtx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()

	// Execute via the sealed read-only memfd (/proc/self/fd/<fd>) and pinned working-directory FD
	// so neither concurrent path swaps nor in-place binary writes can alter what runs.
	cmd := exec.CommandContext(runCtx, fmt.Sprintf("/proc/self/fd/%d", exeF.Fd()), val.FixedArgv...)
	cmd.Args[0] = val.ExecutableResolvedPath
	cmd.Dir = fmt.Sprintf("/proc/self/fd/%d", workDirF.Fd())
	cmd.Env = executil.SanitizedValidatorEnv(tmpDir)
	cmd.Stdin = nil
	cmd.ExtraFiles = nil
	executil.ConfigureProcessGroup(cmd, 0)

	combined := &executil.BoundedBuffer{Limit: MaxOutputBytes, OnTruncate: cancel}
	cmd.Stdout = combined
	cmd.Stderr = combined

	startedAt := s.now()
	startMono := time.Now()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd.SysProcAttr.Pdeathsig = syscall.SIGKILL
	if startErr := cmd.Start(); startErr != nil {
		runtime.KeepAlive(exeF)
		runtime.KeepAlive(workDirF)
		return RunResult{}, fmt.Errorf("start validator %s: %w", val.ID, startErr)
	}
	runErr := cmd.Wait()
	runtime.KeepAlive(exeF)
	runtime.KeepAlive(workDirF)
	durationMS := time.Since(startMono).Milliseconds()
	if durationMS < 1 {
		durationMS = 1
	}

	outputTruncated := combined.Truncated()
	timedOut := errors.Is(runCtx.Err(), context.DeadlineExceeded) || (runErr != nil && ctx.Err() != nil)
	exitCode := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}

	postInsp, postErr := gitops.InspectWithOptions(ctx, proj.RepoPath, s.limits, gitops.InspectOptions{
		ExpectedRepoPath:     proj.RepoPath,
		ExpectedGitCommonDir: proj.GitCommonDir,
	})
	if postErr != nil && !isNonFatalCaptureErr(postErr) {
		return RunResult{}, fmt.Errorf("%w: post-run git capture failed: %v", ErrConflict, postErr)
	}

	// Revalidate on-disk binary after execution.
	postExe, postSHA, err := inspectPinnedExecutable(val.ExecutableResolvedPath, proj.RepoPath, proj.GitCommonDir, false)
	if err != nil {
		return RunResult{}, err
	}
	if postExe != val.ExecutableResolvedPath || postSHA != val.ExecutableSHA256 {
		return RunResult{}, fmt.Errorf("%w: pinned validator executable changed during execution", ErrBinaryDrift)
	}

	worktreeChanged := preInsp.WorktreeFingerprint == "" ||
		postInsp.WorktreeFingerprint == "" ||
		preInsp.WorktreeFingerprint != postInsp.WorktreeFingerprint ||
		preInsp.GitState.UntrackedCount != postInsp.GitState.UntrackedCount

	status := "passed"
	switch {
	case !postInsp.CaptureComplete || postInsp.ChangedDuringCapture:
		status = "unknown"
	case timedOut || outputTruncated:
		status = "untrusted"
	case !preInsp.CaptureComplete || preInsp.ChangedDuringCapture || worktreeChanged || postInsp.GitState.UntrackedCount > 0:
		status = "stale"
	case exitCode != 0:
		status = "failed"
	}

	observed := handoff.ObservedTest{
		Status:                  status,
		CommandRef:              val.CommandRef,
		ExitCode:                exitCode,
		DurationMS:              durationMS,
		ObservedAt:              startedAt,
		TestWorktreeFingerprint: postInsp.WorktreeFingerprint,
	}
	normalized := handoff.EvaluateObservedTestFreshness(
		[]handoff.ObservedTest{observed},
		postInsp.CaptureComplete,
		postInsp.ChangedDuringCapture,
		postInsp.WorktreeFingerprint,
		postInsp.GitState.UntrackedCount,
	)
	observed = normalized[0]

	if s.beforeAttachHook != nil {
		if err := s.beforeAttachHook(); err != nil {
			return RunResult{}, err
		}
	}

	// Revalidate live validator + project and (if requested) attach the observation under ONE
	// scope lock transaction so concurrent disable/rebind cannot slip between check and attach.
	var reVal Validator
	var attached bool
	if input.CheckpointID != "" {
		if strings.TrimSpace(postInsp.WorktreeFingerprint) == "" {
			return RunResult{}, fmt.Errorf("%w: cannot attach observed test without captured post-run worktree_fingerprint", ErrConflict)
		}
		err = s.store.WithScopeWriteLock(proj.Scope, func(scopeDir *os.File) error {
			curV, curP, err := s.loadValidatedInScopeLocked(scopeDir, proj.Scope, val.ID, proj.ID)
			if err != nil {
				return err
			}
			if curV.Disabled ||
				curV.DefinitionRevision != val.DefinitionRevision ||
				curV.ExecutableSHA256 != val.ExecutableSHA256 ||
				curP.RegistrationRevision != proj.RegistrationRevision ||
				curP.RepoPath != proj.RepoPath ||
				curP.GitCommonDir != proj.GitCommonDir {
				return fmt.Errorf("%w: project or validator definition changed during execution", ErrConflict)
			}
			if _, err := s.handoffs.AttachObservedTestInScopeLocked(scopeDir, curP.Scope, curP.ID, targetChk.TaskID, handoff.AttachObservedTestInput{
				CheckpointID:                 input.CheckpointID,
				ExpectedProjectID:            curP.ID,
				ExpectedScope:                curP.Scope,
				ExpectedRegistrationRevision: curP.RegistrationRevision,
				ExpectedWorktreeFingerprint:  postInsp.WorktreeFingerprint,
				Test:                         observed,
			}); err != nil {
				return mapHandoffErr(err)
			}
			reVal = curV
			attached = true
			return nil
		})
		if err != nil {
			return RunResult{}, err
		}
	} else {
		err = s.store.WithScopeReadLock(proj.Scope, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				return fmt.Errorf("%w: scope %s unavailable", ErrNotFound, proj.Scope)
			}
			curV, curP, err := s.loadValidatedInScopeLocked(scopeDir, proj.Scope, val.ID, proj.ID)
			if err != nil {
				return err
			}
			if curV.Disabled ||
				curV.DefinitionRevision != val.DefinitionRevision ||
				curV.ExecutableSHA256 != val.ExecutableSHA256 ||
				curP.RegistrationRevision != proj.RegistrationRevision ||
				curP.RepoPath != proj.RepoPath ||
				curP.GitCommonDir != proj.GitCommonDir {
				return fmt.Errorf("%w: project or validator definition changed during execution", ErrConflict)
			}
			reVal = curV
			return nil
		})
		if err != nil {
			return RunResult{}, err
		}
	}

	result := RunResult{
		Validator:                reVal,
		ObservedTest:             observed,
		CheckpointID:             input.CheckpointID,
		AttachedToCheckpoint:     attached,
		PreWorktreeFingerprint:   preInsp.WorktreeFingerprint,
		PostWorktreeFingerprint:  postInsp.WorktreeFingerprint,
		WorktreeChangedDuringRun: worktreeChanged,
		TimedOut:                 timedOut,
		OutputTruncated:          outputTruncated,
		Summary:                  summarizeEphemeralOutput(combined.String()),
	}
	return result, nil
}

func (s *Service) acquireProjectRunSlot(scope project.Scope, projectID string) (func(), error) {
	s.mu.Lock()
	if s.activeProjects[projectID] {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: another validator run is already active for project %s", ErrConflict, projectID)
	}
	s.activeProjects[projectID] = true
	s.mu.Unlock()

	releaseInProc := func() {
		s.mu.Lock()
		delete(s.activeProjects, projectID)
		s.mu.Unlock()
	}

	lockName := ".validator-" + projectID + ".lock"
	var lockF *os.File
	if err := s.store.WithScopeWriteLock(scope, func(scopeDir *os.File) error {
		valDir, err := project.EnsurePrivateDirAt(int(scopeDir.Fd()), registryDirName)
		if err != nil {
			return err
		}
		defer valDir.Close()
		const baseFlags = syscall.O_RDWR | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
		var f *os.File
		for attempt := 0; attempt < 2; attempt++ {
			fd, openErr := syscall.Openat(int(valDir.Fd()), lockName, baseFlags, 0)
			if openErr == nil {
				f = os.NewFile(uintptr(fd), lockName)
				break
			}
			if errors.Is(openErr, syscall.ELOOP) || errors.Is(openErr, syscall.ENXIO) {
				return fmt.Errorf("%w: validator lock file must not be a symlink or FIFO", project.ErrInsecurePermissions)
			}
			if !errors.Is(openErr, os.ErrNotExist) {
				return fmt.Errorf("open validator project lock: %w", openErr)
			}
			fd, creatErr := syscall.Openat(int(valDir.Fd()), lockName, baseFlags|syscall.O_CREAT|syscall.O_EXCL, 0o600)
			if creatErr == nil {
				f = os.NewFile(uintptr(fd), lockName)
				if cerr := f.Chmod(0o600); cerr != nil {
					_ = f.Close()
					return fmt.Errorf("%w: chmod validator project lock: %v", project.ErrInsecurePermissions, cerr)
				}
				break
			}
			if !errors.Is(creatErr, syscall.EEXIST) {
				return fmt.Errorf("create validator project lock: %w", creatErr)
			}
		}
		if f == nil {
			return fmt.Errorf("%w: validator project lock changed during initialization", project.ErrInsecurePermissions)
		}
		var st syscall.Stat_t
		if serr := syscall.Fstat(int(f.Fd()), &st); serr != nil {
			_ = f.Close()
			return fmt.Errorf("fstat validator project lock: %w", serr)
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Mode&0o7777 != 0o600 {
			_ = f.Close()
			return fmt.Errorf("%w: validator project lock must be a 0600 regular file", project.ErrInsecurePermissions)
		}
		lockF = f
		return nil
	}); err != nil {
		releaseInProc()
		return nil, mapProjectErr(err)
	}

	if err := syscall.Flock(int(lockF.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lockF.Close()
		releaseInProc()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("%w: another validator run is already active for project %s", ErrConflict, projectID)
		}
		return nil, fmt.Errorf("acquire validator project lock: %w", err)
	}

	return func() {
		_ = syscall.Flock(int(lockF.Fd()), syscall.LOCK_UN)
		_ = lockF.Close()
		releaseInProc()
	}, nil
}

func (s *Service) loadValidatedInScopeLocked(scopeDir *os.File, scope project.Scope, validatorID, projectID string) (Validator, project.Project, error) {
	regDir, regExists, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), registryDirName)
	if err != nil {
		return Validator{}, project.Project{}, mapProjectErr(err)
	}
	if !regExists {
		return Validator{}, project.Project{}, fmt.Errorf("%w: validator %s", ErrNotFound, validatorID)
	}
	defer regDir.Close()

	st, err := readValidatorsAt(regDir, scope)
	if err != nil {
		return Validator{}, project.Project{}, err
	}
	var val Validator
	found := false
	for _, v := range st.Validators {
		if v.ID == validatorID {
			val = v
			found = true
			break
		}
	}
	if !found {
		return Validator{}, project.Project{}, fmt.Errorf("%w: validator %s", ErrNotFound, validatorID)
	}
	if val.ProjectID != projectID {
		return Validator{}, project.Project{}, fmt.Errorf("%w: validator %s belongs to project %s, not %s",
			ErrPolicyDenied, val.ID, val.ProjectID, projectID)
	}
	proj, err := s.store.GetProjectInScopeLocked(scopeDir, scope, projectID)
	if err != nil {
		return Validator{}, project.Project{}, mapProjectErr(err)
	}
	return val, proj, nil
}

func (s *Service) loadValidatedForRun(validatorID, projectID string, selected []project.Scope) (Validator, project.Project, error) {
	for _, sc := range selected {
		var val Validator
		var proj project.Project
		var ok bool
		err := s.store.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				return nil
			}
			v, p, err := s.loadValidatedInScopeLocked(scopeDir, sc, validatorID, projectID)
			if errors.Is(err, ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			val = v
			proj = p
			ok = true
			return nil
		})
		if err != nil {
			return Validator{}, project.Project{}, err
		}
		if ok {
			return val, proj, nil
		}
	}
	return Validator{}, project.Project{}, fmt.Errorf("%w: validator %s", ErrNotFound, validatorID)
}

func normalizeMode(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	switch trimmed {
	case "", ModeTrustedRepoCLI:
		return ModeTrustedRepoCLI, nil
	case ModeOSConfinedReadOnly:
		return "", fmt.Errorf("%w: %s is disabled in Phase 1.2 without OS read-only mount and network isolation", ErrUnsupportedMode, ModeOSConfinedReadOnly)
	default:
		return "", fmt.Errorf("%w: unsupported validator mode %q", ErrInvalidInput, raw)
	}
}

func validateAndDigestArgv(raw []string) ([]string, string, error) {
	if len(raw) > MaxArgvCount {
		return nil, "", fmt.Errorf("%w: fixed_argv exceeds %d items", ErrInvalidInput, MaxArgvCount)
	}
	argv := make([]string, len(raw))
	h := sha256.New()
	totalBytes := 0
	for i, a := range raw {
		if !utf8.ValidString(a) {
			return nil, "", fmt.Errorf("%w: fixed_argv[%d] must be UTF-8", ErrInvalidInput, i)
		}
		if strings.ContainsRune(a, 0) {
			return nil, "", fmt.Errorf("%w: fixed_argv[%d] contains NUL byte", ErrInvalidInput, i)
		}
		totalBytes += len(a)
		if totalBytes > MaxArgvBytes {
			return nil, "", fmt.Errorf("%w: fixed_argv exceeds %d total bytes", ErrInvalidInput, MaxArgvBytes)
		}
		argv[i] = a
		_, _ = fmt.Fprintf(h, "%d:%s\x00", len(a), a)
	}
	return argv, hex.EncodeToString(h.Sum(nil))[:16], nil
}

func cleanRelSubdir(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsRune(trimmed, 0) || strings.HasPrefix(trimmed, "/") || strings.Contains(trimmed, "\\") {
		return "", fmt.Errorf("%w: worktree_rel_subdir %q must be a clean relative path", ErrInvalidInput, raw)
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("%w: worktree_rel_subdir %q escapes repository root", ErrPolicyDenied, raw)
	}
	return cleaned, nil
}

func scanRegistrationSecrets(label string, argv []string, cmdRef string) error {
	if len(redaction.ScanText("validator.label", label)) > 0 || len(redaction.ScanText("validator.command_ref", cmdRef)) > 0 {
		return fmt.Errorf("%w: validator label or command_ref matched secret rule", ErrPolicyDenied)
	}
	for i, arg := range argv {
		if len(redaction.ScanText(fmt.Sprintf("validator.fixed_argv[%d]", i), arg)) > 0 {
			return fmt.Errorf("%w: validator fixed_argv[%d] matched secret rule", ErrPolicyDenied, i)
		}
	}
	return nil
}

func inspectPinnedExecutable(rawPath, repoPath, gitCommonDir string, isRegistration bool) (string, string, error) {
	f, resolved, sha, err := openVerifiedExecutableFD(rawPath, repoPath, gitCommonDir, isRegistration, false)
	if err != nil {
		return "", "", err
	}
	_ = f.Close()
	return resolved, sha, nil
}

func openSealedVerifiedExecutableFD(rawPath, repoPath, gitCommonDir string, isRegistration bool) (*os.File, string, string, error) {
	return openVerifiedExecutableFD(rawPath, repoPath, gitCommonDir, isRegistration, true)
}

func openVerifiedExecutableFD(rawPath, repoPath, gitCommonDir string, isRegistration bool, sealMemFD bool) (*os.File, string, string, error) {
	errKind := ErrBinaryDrift
	if isRegistration {
		errKind = ErrPolicyDenied
	}

	cleaned := filepath.Clean(strings.TrimSpace(rawPath))
	if cleaned == "" || cleaned == "." || !filepath.IsAbs(cleaned) || strings.ContainsRune(cleaned, 0) {
		return nil, "", "", fmt.Errorf("%w: executable path must be an absolute path", errKind)
	}

	rawBase := strings.ToLower(filepath.Base(cleaned))
	if _, banned := disallowedExecutables[rawBase]; banned {
		return nil, "", "", fmt.Errorf("%w: shell or wrapper executable %q is prohibited", ErrPolicyDenied, rawBase)
	}

	resolved, err := filepath.EvalSymlinks(cleaned)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if isRegistration {
				return nil, "", "", fmt.Errorf("%w: executable %q not found", ErrInvalidInput, cleaned)
			}
			return nil, "", "", fmt.Errorf("%w: pinned executable %q missing", ErrBinaryDrift, cleaned)
		}
		return nil, "", "", fmt.Errorf("%w: resolve executable %q: %v", errKind, cleaned, err)
	}

	resolvedBase := strings.ToLower(filepath.Base(resolved))
	if _, banned := disallowedExecutables[resolvedBase]; banned {
		return nil, "", "", fmt.Errorf("%w: resolved executable %q is a prohibited shell/wrapper", ErrPolicyDenied, resolvedBase)
	}

	if isWithinAnyBase(resolved, true, repoPath, gitCommonDir) || isWithinAnyBase(cleaned, false, repoPath, gitCommonDir) {
		return nil, "", "", fmt.Errorf("%w: repository-local executable %q is prohibited", ErrPolicyDenied, resolved)
	}

	parentDir, err := openAbsDirChainNoFollow(filepath.Dir(resolved))
	if err != nil {
		return nil, "", "", fmt.Errorf("%w: open executable parent dir: %v", errKind, err)
	}
	defer parentDir.Close()

	leafName := filepath.Base(resolved)
	fd, err := syscall.Openat(int(parentDir.Fd()), leafName, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENXIO) {
			return nil, "", "", fmt.Errorf("%w: unsafe executable leaf %q (%v)", errKind, resolved, err)
		}
		return nil, "", "", fmt.Errorf("%w: open executable %q: %v", errKind, resolved, err)
	}
	f := os.NewFile(uintptr(fd), leafName)
	keepOpen := false
	defer func() {
		if !keepOpen {
			_ = f.Close()
		}
	}()

	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		return nil, "", "", fmt.Errorf("%w: fstat executable %q: %v", errKind, resolved, err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, "", "", fmt.Errorf("%w: executable %q must be a regular file", errKind, resolved)
	}
	if st.Mode&(syscall.S_ISUID|syscall.S_ISGID) != 0 {
		return nil, "", "", fmt.Errorf("%w: executable %q must not have setuid/setgid bits (mode %05o)", errKind, resolved, st.Mode&0o7777)
	}
	perm := st.Mode & 0o777
	var fsStat syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.Fd()), &fsStat); err != nil {
		return nil, "", "", fmt.Errorf("%w: fstatfs executable %q: %v", errKind, resolved, err)
	}
	const stNoExec = 0x8
	if fsStat.Flags&stNoExec != 0 {
		return nil, "", "", fmt.Errorf("%w: executable %q resides on a noexec mount", errKind, resolved)
	}
	mask := uint32(0o001)
	switch uid := uint32(os.Geteuid()); {
	case uid == 0:
		mask = 0o111
	case uid == st.Uid:
		mask = 0o100
	case uint32(os.Getegid()) == st.Gid:
		mask = 0o010
	default:
		groups, err := os.Getgroups()
		if err != nil {
			return nil, "", "", fmt.Errorf("%w: read supplementary groups: %v", errKind, err)
		}
		if slices.Contains(groups, int(st.Gid)) {
			mask = 0o010
		}
	}
	if perm&mask == 0 {
		return nil, "", "", fmt.Errorf("%w: %q is not executable (mode %04o)", errKind, resolved, perm)
	}
	if perm&0o022 != 0 {
		return nil, "", "", fmt.Errorf("%w: executable %q must not be group/world writable (mode %04o)", errKind, resolved, perm)
	}
	uid := uint32(os.Geteuid())
	if st.Uid != 0 && st.Uid != uid {
		return nil, "", "", fmt.Errorf("%w: executable %q owner uid=%d must be 0 or current uid=%d", errKind, resolved, st.Uid, uid)
	}
	if st.Size < 0 || st.Size > MaxExecutableBytes {
		return nil, "", "", fmt.Errorf("%w: executable %q exceeds %d bytes", errKind, resolved, MaxExecutableBytes)
	}

	if sealMemFD {
		sealedF, digest, sealErr := createSealedExecutableMemFD(f, MaxExecutableBytes)
		if sealErr != nil {
			return nil, "", "", fmt.Errorf("%w: seal executable %q: %v", errKind, resolved, sealErr)
		}
		return sealedF, resolved, digest, nil
	}

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, MaxExecutableBytes+1))
	if err != nil {
		return nil, "", "", fmt.Errorf("%w: hash executable %q: %v", errKind, resolved, err)
	}
	if n > MaxExecutableBytes {
		return nil, "", "", fmt.Errorf("%w: executable %q exceeds %d bytes", errKind, resolved, MaxExecutableBytes)
	}
	keepOpen = true
	return f, resolved, "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func isWithinAnyBase(candidate string, resolveCand bool, bases ...string) bool {
	cleanCand := filepath.Clean(candidate)
	if resolveCand {
		if resCand, err := filepath.EvalSymlinks(cleanCand); err == nil {
			cleanCand = resCand
		}
	}
	for _, b := range bases {
		if strings.TrimSpace(b) == "" {
			continue
		}
		cleanBase := filepath.Clean(b)
		candidatesBase := []string{cleanBase}
		if resBase, err := filepath.EvalSymlinks(cleanBase); err == nil && resBase != cleanBase {
			candidatesBase = append(candidatesBase, resBase)
		}
		for _, base := range candidatesBase {
			rel, err := filepath.Rel(base, cleanCand)
			if err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))) {
				return true
			}
		}
	}
	return false
}

func openAbsDirChainNoFollow(absDir string) (*os.File, error) {
	cleaned := filepath.Clean(absDir)
	if !filepath.IsAbs(cleaned) {
		return nil, fmt.Errorf("directory %q is not absolute", absDir)
	}
	curFD, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	cur := os.NewFile(uintptr(curFD), "/")
	trimmed := strings.TrimPrefix(cleaned, string(filepath.Separator))
	if trimmed == "" {
		return cur, nil
	}
	for _, seg := range strings.Split(trimmed, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		nextFD, err := syscall.Openat(int(cur.Fd()), seg, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		_ = cur.Close()
		if err != nil {
			if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
				return nil, fmt.Errorf("%w: symlinked or non-directory component %q", project.ErrInsecurePermissions, seg)
			}
			return nil, err
		}
		cur = os.NewFile(uintptr(nextFD), seg)
	}
	return cur, nil
}

func openWorktreeDirFD(repoPath, relSubdir string) (*os.File, string, error) {
	cur, err := openAbsDirChainNoFollow(repoPath)
	if err != nil {
		return nil, "", fmt.Errorf("%w: open repo directory: %v", ErrConflict, err)
	}
	if relSubdir == "" {
		return cur, repoPath, nil
	}
	for _, seg := range strings.Split(relSubdir, "/") {
		nextFD, err := syscall.Openat(int(cur.Fd()), seg, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		_ = cur.Close()
		if err != nil {
			if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
				return nil, "", fmt.Errorf("%w: worktree_rel_subdir %q traverses symlink or non-directory %q", ErrPolicyDenied, relSubdir, seg)
			}
			return nil, "", fmt.Errorf("%w: open worktree_rel_subdir %q: %v", ErrInvalidInput, relSubdir, err)
		}
		cur = os.NewFile(uintptr(nextFD), seg)
	}
	return cur, filepath.Join(repoPath, filepath.FromSlash(relSubdir)), nil
}

func readValidatorsAt(regDir *os.File, scope project.Scope) (ValidatorStore, error) {
	st, err := project.ReadJSONFileAt(regDir, validatorsFileName, ValidatorStore{SchemaVersion: SchemaVersion}, func(vs ValidatorStore) error {
		return validateValidatorStore(vs, scope)
	})
	if err != nil {
		return ValidatorStore{}, mapProjectErr(err)
	}
	if st.Validators == nil {
		st.Validators = []Validator{}
	}
	return st, nil
}

func validateValidatorStore(vs ValidatorStore, scope project.Scope) error {
	if vs.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: validators schema_version=%d", ErrUnsupportedSchema, vs.SchemaVersion)
	}
	for _, v := range vs.Validators {
		if v.SchemaVersion != SchemaVersion {
			return fmt.Errorf("%w: validator %s schema_version=%d", ErrUnsupportedSchema, v.ID, v.SchemaVersion)
		}
		if !IsValidValidatorID(v.ID) || !project.IsValidProjectID(v.ProjectID) {
			return fmt.Errorf("%w: corrupt validator record ID", ErrUnsupportedSchema)
		}
		if v.DefinitionRevision < 1 || v.ProjectRegistrationRevision < 1 {
			return fmt.Errorf("%w: validator %s has invalid revision numbers", ErrUnsupportedSchema, v.ID)
		}
		if v.Scope != scope {
			return fmt.Errorf("%w: validator %s scope=%q in %s store", ErrCrossScopeConflict, v.ID, v.Scope, scope)
		}
		if !validLabelRe.MatchString(v.Label) {
			return fmt.Errorf("%w: validator %s has invalid label %q", ErrUnsupportedSchema, v.ID, v.Label)
		}
		if v.Mode != ModeTrustedRepoCLI {
			return fmt.Errorf("%w: validator %s has unsupported mode %q", ErrUnsupportedSchema, v.ID, v.Mode)
		}
		if v.TimeoutSeconds < 1 || v.TimeoutSeconds > MaxTimeoutSeconds {
			return fmt.Errorf("%w: validator %s has invalid timeout_seconds=%d", ErrUnsupportedSchema, v.ID, v.TimeoutSeconds)
		}
		cleanedExe := filepath.Clean(v.ExecutableResolvedPath)
		if v.ExecutableResolvedPath == "" || cleanedExe != v.ExecutableResolvedPath || !filepath.IsAbs(cleanedExe) || strings.ContainsRune(cleanedExe, 0) {
			return fmt.Errorf("%w: validator %s has invalid executable_resolved_path", ErrUnsupportedSchema, v.ID)
		}
		if _, banned := disallowedExecutables[strings.ToLower(filepath.Base(cleanedExe))]; banned {
			return fmt.Errorf("%w: validator %s references prohibited executable", ErrUnsupportedSchema, v.ID)
		}
		if !isValidSHA256Digest(v.ExecutableSHA256) {
			return fmt.Errorf("%w: validator %s has invalid executable_sha256", ErrUnsupportedSchema, v.ID)
		}
		cleanedSubdir, err := cleanRelSubdir(v.WorktreeRelSubdir)
		if err != nil || cleanedSubdir != v.WorktreeRelSubdir {
			return fmt.Errorf("%w: validator %s has invalid worktree_rel_subdir %q", ErrUnsupportedSchema, v.ID, v.WorktreeRelSubdir)
		}
		_, digest, err := validateAndDigestArgv(v.FixedArgv)
		if err != nil {
			return fmt.Errorf("%w: validator %s has invalid fixed_argv: %v", ErrUnsupportedSchema, v.ID, err)
		}
		expectedCmdRef := fmt.Sprintf("%s:%s#%s", v.Label, filepath.Base(cleanedExe), digest)
		if v.CommandRef != expectedCmdRef {
			return fmt.Errorf("%w: validator %s command_ref does not match label/executable/fixed_argv", ErrUnsupportedSchema, v.ID)
		}
		if err := scanRegistrationSecrets(v.Label, v.FixedArgv, v.CommandRef); err != nil {
			return fmt.Errorf("%w: validator %s failed secret validation", ErrUnsupportedSchema, v.ID)
		}
	}
	return nil
}

func isValidSHA256Digest(s string) bool {
	if !strings.HasPrefix(s, "sha256:") || len(s) != len("sha256:")+64 {
		return false
	}
	for _, b := range []byte(s[len("sha256:"):]) {
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return false
		}
	}
	return true
}

func summarizeEphemeralOutput(raw string) string {
	redacted := redaction.RedactText(raw)
	collapsed := strings.Join(strings.Fields(redacted), " ")
	if len(collapsed) <= MaxSummaryBytes {
		return collapsed
	}
	trimmed := collapsed[:MaxSummaryBytes]
	for len(trimmed) > 0 && !utf8.ValidString(trimmed) {
		_, size := utf8.DecodeLastRuneInString(trimmed)
		if size == 0 {
			break
		}
		trimmed = trimmed[:len(trimmed)-size]
	}
	return trimmed
}

func isNonFatalCaptureErr(err error) bool {
	return errors.Is(err, gitops.ErrLimitExceeded) ||
		errors.Is(err, gitops.ErrIncompleteCapture) ||
		errors.Is(err, gitops.ErrChangedDuringCapture)
}

func mapProjectErr(err error) error {
	switch {
	case errors.Is(err, project.ErrNotFound):
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	case errors.Is(err, project.ErrInvalidInput):
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	case errors.Is(err, project.ErrConflict):
		return fmt.Errorf("%w: %v", ErrConflict, err)
	case errors.Is(err, project.ErrCrossScopeConflict):
		return fmt.Errorf("%w: %v", ErrCrossScopeConflict, err)
	case errors.Is(err, project.ErrUnsupportedSchema):
		return fmt.Errorf("%w: %v", ErrUnsupportedSchema, err)
	default:
		return err
	}
}

func mapHandoffErr(err error) error {
	switch {
	case errors.Is(err, handoff.ErrInvalidInput):
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	case errors.Is(err, handoff.ErrNotFound):
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	case errors.Is(err, handoff.ErrConflict):
		return fmt.Errorf("%w: %v", ErrConflict, err)
	case errors.Is(err, handoff.ErrPolicyDenied):
		return fmt.Errorf("%w: %v", ErrPolicyDenied, err)
	case errors.Is(err, handoff.ErrCrossScopeConflict):
		return fmt.Errorf("%w: %v", ErrCrossScopeConflict, err)
	case errors.Is(err, handoff.ErrUnsupportedSchema):
		return fmt.Errorf("%w: %v", ErrUnsupportedSchema, err)
	default:
		return err
	}
}
