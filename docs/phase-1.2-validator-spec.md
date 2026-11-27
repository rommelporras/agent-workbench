# Phase 1.2 Design Spec — Allowlisted CLI Validator Runner (Approved & Implemented)

> **Status:** **Approved & Implemented (`Phase 1.2`)**. Signed-off configuration: `trusted_repo_cli` execution mode (`os_confined_readonly` disabled), resolved path + owner/non-writable mode + exact SHA-256 binary pinning, 120s hard timeout cap, and ephemeral redacted summaries (64 KiB output cap, zero raw logs persisted).

---

## 1. Purpose & Problem Statement

In Phase 1 (`v0.2`), `Checkpoint.ObservedTests` is always empty because Agent Workbench executes no project tests or linters itself; `ReportedTests` inside advisory notes remain unverified claims (`architecture.md` §3). Phase 1.2 adds a tightly constrained, **CLI-driven, pre-registered allowlisted validator runner** so a checkpoint can record machine-observed verification results (`ObservedTest`) bound to the exact repository state at execution time.

---

## 2. Explicit Non-Goals & Trust-Boundary Modes

- **Not a generic task runner (`agw exec`):** No arbitrary shell commands, pipelines, or caller/HTTP-supplied flags are ever permitted.
- **Explicit execution mode separation:** A fixed `make`, `npm`, or test runner binary can still execute repository-controlled build scripts, plugins, or test code, and a same-UID child inherits host filesystem/network reach even with a scrubbed environment (`architecture.md` §5.1). Phase 1.2 must therefore distinguish:
  1. **OS-confined read-only mode:** Requires OS-enforced read-only mounts, isolated scratch, zero host secrets or inherited FDs, network denial, and descendant/resource containment; disable this mode automatically wherever kernel/sandbox enforcement is unavailable.
  2. **Trusted-repo CLI mode:** Requires explicit user trust for repository build/test code and displays the exact same-UID exposure boundary before running.
- **No HTTP execution by default under zero-login localhost:** Validator registration and execution stay CLI-only (`agw validator ...`) under Phase 1.2 unless an independent user-bound auth mechanism is introduced later. `GET`/`HEAD` routes and background goroutines never auto-run validators.

---

## 3. Registration & Storage Contract

Validator definitions live alongside project registrations inside the partitioned scope store under per-scope `flock` (`registry/validators.json` inside `personal/` or `work/`), never inside project repositories:

1. **CLI-only registration:** Managed strictly via `agw validator add`, `agw validator list`, and `agw validator disable` (no HTTP mutation endpoints). Any definition change or project re-registration bumps `registration_revision` and invalidates prior confirmation/authorization.
2. **Project & scope binding:** Each validator record binds explicitly to:
   - `id` (`val_<16 hex>` via `project.NewOpaqueID`), `project_id`, `scope` (`personal` or `work`), and `registration_revision`.
   - `executable_resolved_path` (resolved offline via regular-file + executable-mode check at registration; reject shell interpreters `/bin/sh`, `bash`, `sh`, `zsh`, `dash`, `eval`, relative `.` paths, and any repo-resolved executables inside `RepoPath` or `GitCommonDir`).
   - `fixed_argv` (`[]string` allowlisted arguments fixed at registration; zero runtime caller-supplied args or interpolation).
   - `worktree_rel_subdir` (optional clean relative subdirectory verified within `RepoPath` using `openat` + `O_NOFOLLOW`, rejecting escapes/symlinks).
   - `timeout_seconds` (capped at a hard Phase 1.2 maximum, e.g., `<= 120s`).
3. **Immutable `CommandRef`:** Derived deterministically at registration from a fixed label + basename + fixed argv digest so `ObservedTest.CommandRef` cannot smuggle host paths or secrets, and still passes `redaction.ScanArtifact`.

---

## 4. Runtime Verification, Environment Scrubbing & Confinement

Before spawning any child process, `agw validator run --project <id> --id <id> --expected-project-revision <n> --expected-definition-revision <m> --confirm-exec` must verify:

1. **Execute outside scope locks:** Read/validate registration metadata under short scope read/write locks, release all scope `flock` FDs before spawning the child process, and re-acquire the lock only after completion/revalidation to attach results.
2. **Executable & working-directory integrity (TOCTOU reduction):** At registration, resolve any alias once via `EvalSymlinks` and store the canonical `executable_resolved_path` and `executable_sha256` (rejecting repo-local or shell/wrapper targets). At runtime, open `executable_resolved_path` via no-follow FD checks, verify regular file (no setuid/setgid, caller execute mode allowed, source mount permits execution, non-group/world-writable, owner `0` or current UID, outside repo), copy and hash into a sealed read-only Linux `memfd` (`F_SEAL_WRITE|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_SEAL`) before executing `/proc/self/fd/<memfd>` (native ELF executables; `#!` scripts are not supported under `O_CLOEXEC` descriptor exec), pin the working directory via a no-follow directory FD (`/proc/self/fd/<dirfd>`), and reject on-disk SHA-256 drift with `ErrBinaryDrift` (requiring explicit CLI re-registration).
3. **Repository identity parity:** Re-resolve registered `Project` (`RepoPath`, `GitCommonDir`, `RegistrationRevision`) and validator `registration_revision` via `internal/project` + `internal/executil`; abort on repo drift, cross-scope mismatch, or definition change.
4. **Hostile & secret-free child environment:** Construct child env via a dedicated `internal/executil` validator helper (explicit tiny allowlist: `PATH` from trusted system dirs, `HOME=/nonexistent`, `TMPDIR` to a private `0700` per-run directory, `LC_ALL=C`, `NO_COLOR=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`).
   - **Never inherit ambient host environment or extra FDs:** Close non-stdio FDs, and exclude `AWS_*` credentials, cloud tokens, SSH agent sockets (`SSH_AUTH_SOCK`), `DOCKER_*`, npm/PyPI tokens, proxy secrets, and `LD_PRELOAD`/`DYLD_*`.
   - **`work` vs `personal` AWS separation:** Live AWS tests continue to run manually in Kiro CLI outside Workbench (`architecture.md` §5.1 invariant 1).
5. **Explicit confirmation:** Interactive CLI confirmation displaying project, scope, execution mode, resolved repo path, executable path, exact fixed argv, and redacted environment policy before execution (or explicit `--confirm-exec` flag bound to the exact validator ID and `registration_revision`).
6. **Bounded runtime, concurrency, memory & cleanup:** Enforce per-project concurrency cap, child process count/memory bounds (or disable confined mode when unsupported), `executil.ConfigureProcessGroup` (`SIGKILL` process group + `WaitDelay`), child reaping, `executil.BoundedBuffer` stdout/stderr caps, hard deadline timer, and removal of temporary `TMPDIR`.

---

## 5. Freshness Binding to `Checkpoint.ObservedTests` & Required Negative Tests

Every completed validator run creates an immutable `ObservedTest` attachment candidate ONLY when wired into checkpoint creation (`agw checkpoint` / validator workflow):

1. Capture pre-run and post-run offline Git `WorktreeFingerprint` (`internal/gitops`), and revalidate project registration, scope, and validator `registration_revision` before recording results.
2. Compute `ObservedTest` (in `internal/handoff/types.go`, supporting `"not_run" | "observed" | "passed" | "failed" | "stale" | "untrusted" | "unknown"` and `DurationMS`):
   - `Status`: `"passed"` (exit `0`, non-timed-out, un-truncated, unchanged fingerprint), `"failed"` (non-zero exit), or `"stale"` / `"untrusted"` if pre- vs post-run `WorktreeFingerprint` changed during execution (`changed_during_capture`), repo drifted, or output truncated.
   - `TestWorktreeFingerprint`: exact `WorktreeFingerprint` verified after run exit.
   - `ExitCode`, `CommandRef`, `DurationMS`, `ObservedAt`.
3. **Never auto-mark green when dirty/inconclusive:** Phase 1.2 updates `handoff.EvaluateObservedTestFreshness` so it downgrades `"passed"` (and `"observed"` / `"failed"` when stale) whenever `TestWorktreeFingerprint` mismatches the exported checkpoint's fingerprint or `CaptureComplete == false`.
4. **Output & DLP hygiene:** Full raw validator logs stay off canonical handoffs (either discarded or stored separately outside exports); `CommandRef` and any surfaced summary remain scanned independently by `internal/redaction` (`ScanArtifact` checks `ObservedTests[].CommandRef`), invalidating prior export approvals on mismatch.
5. **Required negative tests before Phase 1.2 merge:** Timeout kill/reap, worktree mutation during execution (`stale`/`changed_during_capture`), denied execution (repo-local binary, shell binary, changed definition/registration, missing confirmation), incomplete capture downgrade, and cross-scope validator reuse rejection.

---

## 6. Approved Signoff Decisions

User signoff confirmed for Phase 1.2 implementation (`83ac98a+`):
1. **CLI-only registration & execution:** Managed exclusively via `agw validator <add|list|disable|run>` with zero HTTP execution or registration routes in Phase 1.2.
2. **Execution trust mode:** **Explicit `trusted_repo_cli` mode only** (runs outside scope locks with scrubbed env and explicit confirmation + pinned revisions; `os_confined_readonly` fails closed with `ErrUnsupportedMode`).
3. **Binary pinning:** Pinned resolved absolute path + owner (`0` or current UID) + non-group/world-writable (`mode&0o022 == 0`) + exact SHA-256 (`ErrBinaryDrift` on change; requires re-registration).
4. **Timeout & output policy:** Supervised runs have a `120s` maximum timeout; ephemeral bounded capture (`64 KiB` cap) yielding redacted summary text (`<= 240` bytes) with zero persisted raw validator logs under `~/.local/share/agent-workbench/`.

During a supervised run, timeout, SIGINT, or SIGTERM cancels execution, kills the validator process group, and removes its temporary `TMPDIR`. On abrupt CLI death, Linux delivers `SIGKILL` to the direct validator child through `Pdeathsig`. Grandchildren can survive an abruptly killed CLI, and its scratch directory can remain. Descendant containment after supervisor loss is outside Phase 1.2 `trusted_repo_cli` until `os_confined_readonly`.
