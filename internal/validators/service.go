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

	mu              sync.Mutex
	activeProjects  map[string]bool
	beforeExecHook  func() error
	beforeSpawnHook func() error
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
		store:           s.store,
		handoffs:        s.handoffs,
		limits:          limits,
		now:             s.now,
		activeProjects:  make(map[string]bool),
		beforeExecHook:  s.beforeExecHook,
		beforeSpawnHook: s.beforeSpawnHook,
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
	if _, err := resolveWorktreeDir(proj.RepoPath, relSubdir); err != nil {
		return Validator{}, err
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

	releaseSlot, err := s.acquireProjectRunSlot(proj.ID)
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

	// Inspect pinned executable once before pre-run git capture, then re-open and hold the
	// verified descriptor after pre-run inspection to close path-swap TOCTOU gaps.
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
	workDir, err := resolveWorktreeDir(proj.RepoPath, val.WorktreeRelSubdir)
	if err != nil {
		return RunResult{}, err
	}

	preInsp, preErr := gitops.InspectWithOptions(ctx, proj.RepoPath, s.limits, gitops.InspectOptions{
		ExpectedRepoPath:     proj.RepoPath,
		ExpectedGitCommonDir: proj.GitCommonDir,
	})
	if preErr != nil && !isNonFatalCaptureErr(preErr) {
		return RunResult{}, fmt.Errorf("%w: pre-run git capture failed: %v", ErrConflict, preErr)
	}

	// Revalidate registration/validator and pin an open regular-file descriptor immediately before spawn.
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
	exeF, resolvedExe, liveSHA, err := openVerifiedExecutableFD(val.ExecutableResolvedPath, proj.RepoPath, proj.GitCommonDir, false)
	if err != nil {
		return RunResult{}, err
	}
	defer exeF.Close()
	if resolvedExe != val.ExecutableResolvedPath || liveSHA != val.ExecutableSHA256 {
		return RunResult{}, fmt.Errorf("%w: pinned validator executable changed before spawn", ErrBinaryDrift)
	}

	if s.beforeSpawnHook != nil {
		if err := s.beforeSpawnHook(); err != nil {
			return RunResult{}, err
		}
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

	// Execute via the already-verified open file descriptor (/proc/self/fd/<fd>) so a concurrent
	// rename at val.ExecutableResolvedPath cannot swap the executing inode.
	cmd := exec.CommandContext(runCtx, fmt.Sprintf("/proc/self/fd/%d", exeF.Fd()), val.FixedArgv...)
	cmd.Args[0] = val.ExecutableResolvedPath
	cmd.Dir = workDir
	cmd.Env = executil.SanitizedValidatorEnv(tmpDir)
	cmd.Stdin = nil
	cmd.ExtraFiles = nil
	executil.ConfigureProcessGroup(cmd, 0)

	combined := &executil.BoundedBuffer{Limit: MaxOutputBytes, OnTruncate: cancel}
	cmd.Stdout = combined
	cmd.Stderr = combined

	startedAt := s.now()
	startMono := time.Now()
	runErr := cmd.Run()
	runtime.KeepAlive(exeF)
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

	// Revalidate project registration, validator definition, and on-disk binary after execution.
	postExe, postSHA, err := inspectPinnedExecutable(val.ExecutableResolvedPath, proj.RepoPath, proj.GitCommonDir, false)
	if err != nil {
		return RunResult{}, err
	}
	if postExe != val.ExecutableResolvedPath || postSHA != val.ExecutableSHA256 {
		return RunResult{}, fmt.Errorf("%w: pinned validator executable changed during execution", ErrBinaryDrift)
	}
	reVal, reProj, err := s.loadValidatedForRun(val.ID, proj.ID, []project.Scope{proj.Scope})
	if err != nil {
		return RunResult{}, err
	}
	if reVal.Disabled ||
		reVal.DefinitionRevision != val.DefinitionRevision ||
		reVal.ExecutableSHA256 != val.ExecutableSHA256 ||
		reProj.RegistrationRevision != proj.RegistrationRevision ||
		reProj.RepoPath != proj.RepoPath ||
		reProj.GitCommonDir != proj.GitCommonDir {
		return RunResult{}, fmt.Errorf("%w: project or validator definition changed during execution", ErrConflict)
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

	result := RunResult{
		Validator:                reVal,
		ObservedTest:             observed,
		CheckpointID:             input.CheckpointID,
		PreWorktreeFingerprint:   preInsp.WorktreeFingerprint,
		PostWorktreeFingerprint:  postInsp.WorktreeFingerprint,
		WorktreeChangedDuringRun: worktreeChanged,
		TimedOut:                 timedOut,
		OutputTruncated:          outputTruncated,
		Summary:                  summarizeEphemeralOutput(combined.String()),
	}

	if input.CheckpointID != "" {
		if strings.TrimSpace(postInsp.WorktreeFingerprint) == "" {
			return RunResult{}, fmt.Errorf("%w: cannot attach observed test without captured post-run worktree_fingerprint", ErrConflict)
		}
		if _, err := s.handoffs.AttachObservedTest(handoff.AttachObservedTestInput{
			CheckpointID:                 input.CheckpointID,
			ExpectedProjectID:            reProj.ID,
			ExpectedScope:                reProj.Scope,
			ExpectedRegistrationRevision: reProj.RegistrationRevision,
			ExpectedWorktreeFingerprint:  postInsp.WorktreeFingerprint,
			Test:                         observed,
		}, reProj.Scope); err != nil {
			return RunResult{}, mapHandoffErr(err)
		}
		result.AttachedToCheckpoint = true
	}

	return result, nil
}

func (s *Service) acquireProjectRunSlot(projectID string) (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activeProjects[projectID] {
		return nil, fmt.Errorf("%w: another validator run is already active for project %s", ErrConflict, projectID)
	}
	s.activeProjects[projectID] = true
	return func() {
		s.mu.Lock()
		delete(s.activeProjects, projectID)
		s.mu.Unlock()
	}, nil
}

func (s *Service) loadValidatedForRun(validatorID, projectID string, selected []project.Scope) (Validator, project.Project, error) {
	val, err := s.GetValidator(validatorID, selected...)
	if err != nil {
		return Validator{}, project.Project{}, err
	}
	if val.ProjectID != projectID {
		return Validator{}, project.Project{}, fmt.Errorf("%w: validator %s belongs to project %s, not %s",
			ErrPolicyDenied, val.ID, val.ProjectID, projectID)
	}
	var proj project.Project
	err = s.store.WithScopeReadLock(val.Scope, func(scopeDir *os.File, exists bool) error {
		if !exists || scopeDir == nil {
			return fmt.Errorf("%w: scope %s unavailable", ErrNotFound, val.Scope)
		}
		p, err := s.store.GetProjectInScopeLocked(scopeDir, val.Scope, projectID)
		if err != nil {
			return mapProjectErr(err)
		}
		proj = p
		return nil
	})
	if err != nil {
		return Validator{}, project.Project{}, err
	}
	return val, proj, nil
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
	f, resolved, sha, err := openVerifiedExecutableFD(rawPath, repoPath, gitCommonDir, isRegistration)
	if err != nil {
		return "", "", err
	}
	_ = f.Close()
	return resolved, sha, nil
}

func openVerifiedExecutableFD(rawPath, repoPath, gitCommonDir string, isRegistration bool) (*os.File, string, string, error) {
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
	if perm&0o111 == 0 {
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

func resolveWorktreeDir(repoPath, relSubdir string) (string, error) {
	cur, err := openAbsDirChainNoFollow(repoPath)
	if err != nil {
		return "", fmt.Errorf("%w: open repo directory: %v", ErrConflict, err)
	}
	defer cur.Close()
	if relSubdir == "" {
		return repoPath, nil
	}
	for _, seg := range strings.Split(relSubdir, "/") {
		nextFD, err := syscall.Openat(int(cur.Fd()), seg, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
				return "", fmt.Errorf("%w: worktree_rel_subdir %q traverses symlink or non-directory %q", ErrPolicyDenied, relSubdir, seg)
			}
			return "", fmt.Errorf("%w: open worktree_rel_subdir %q: %v", ErrInvalidInput, relSubdir, err)
		}
		next := os.NewFile(uintptr(nextFD), seg)
		_ = cur.Close()
		cur = next
	}
	return filepath.Join(repoPath, filepath.FromSlash(relSubdir)), nil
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
	}
	return nil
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
