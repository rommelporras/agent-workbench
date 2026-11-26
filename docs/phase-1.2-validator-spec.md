# Phase 1.2 Design Spec — Allowlisted Read-Only Validator Runner (Pending Signoff)

> **Status:** Draft specification (`F-18`). Phase 1.2 implementation remains paused until the user explicitly reviews and approves the trust boundary, validator registration model, and execution contract below.

---

## 1. Purpose & Problem Statement

In Phase 1 (`v0.2`), `Checkpoint.ObservedTests` is always empty because Agent Workbench executes no project tests or linters itself; `ReportedTests` inside advisory notes remain unverified claims (`architecture.md` §3). Phase 1.2 adds a tightly constrained, **CLI-driven, pre-registered allowlisted validator runner** so a checkpoint can record machine-observed verification results (`ObservedTest`) bound to the exact repository state at execution time.

---

## 2. Explicit Non-Goals & Trust-Boundary Disclosure

- **Not a generic task runner (`agw exec`):** No arbitrary shell commands, pipelines, or user/HTTP-supplied flags are ever permitted.
- **Not an OS container or sandbox:** Consistent with `architecture.md` §5.1, validators execute as the invoking WSL user process. A project build script, Makefile target, or test file inside a repository can read anything that user account can access; Workbench provides **selection confinement, secret-free child environments, explicit confirmation, and deterministic provenance**, not OS isolation against malicious repo code.
- **No HTTP execution by default under zero-login localhost:** Validator execution stays CLI-only (`agw validator run ...`) under Phase 1.2 unless an independent user-bound auth mechanism is introduced later. `GET`/`HEAD` routes and background goroutines never auto-run validators.

---

## 3. Registration & Storage Contract

Validator definitions live alongside project registrations inside the partitioned scope store under per-scope `flock` (`registry/validators.json` inside `personal/` or `work/`), never inside project repositories:

1. **CLI-only registration:** Managed strictly via `agw validator add`, `agw validator list`, and `agw validator disable` (no HTTP mutation endpoints).
2. **Project & scope binding:** Each validator record binds explicitly to:
   - `id` (`val_<16 hex>` via `project.NewOpaqueID`), `project_id`, `scope` (`personal` or `work`), and `registration_revision`.
   - `executable_resolved_path` (resolved offline via regular-file + executable-mode check at registration; never `/bin/sh`, `bash`, `sh`, `zsh`, `dash`, `eval`, or relative `.` paths).
   - `fixed_argv` (`[]string` allowlisted arguments fixed at registration; zero runtime caller-supplied args or interpolation).
   - `worktree_rel_subdir` (optional clean relative subdirectory verified within `RepoPath` using `openat` + `O_NOFOLLOW`, rejecting escapes/symlinks).
   - `timeout_seconds` (capped at a hard Phase 1.2 maximum, e.g., `<= 120s`).
3. **Immutable `CommandRef`:** Derived deterministically at registration from a fixed label + basename + fixed argv digest so `ObservedTest.CommandRef` cannot smuggle host paths or secrets, and still passes `redaction.ScanArtifact`.

---

## 4. Runtime Verification, Environment Scrubbing & Confinement

Before spawning any child process, `agw validator run --project <id> --validator <id>` must verify:

1. **Executable integrity (TOCTOU reduction):** Open `executable_resolved_path` via no-follow FD checks, verify regular file (not world-writable, mode/owner matches current UID or root system binary directory), and reject symlinks or modified binaries whose recorded size/inode or SHA-256 drifted since registration (requiring explicit CLI re-registration).
2. **Repository identity parity:** Re-resolve registered `Project` (`RepoPath`, `GitCommonDir`, `RegistrationRevision`) via `internal/project` + `internal/executil`; abort on repo drift or worktree relocation.
3. **Hostile & secret-free child environment:** Construct child env via a dedicated `internal/executil` validator helper (explicit tiny allowlist: `PATH` from trusted system dirs, `HOME=/nonexistent`, `TMPDIR` to a private `0700` per-run directory, `LC_ALL=C`, `NO_COLOR=1`, plus `GIT_CONFIG_GLOBAL=/dev/null` / `GIT_CONFIG_NOSYSTEM=1`).
   - **Never inherit ambient host environment:** Zero `AWS_*` credentials, cloud tokens, SSH agent sockets (`SSH_AUTH_SOCK`), `DOCKER_*`, npm/PyPI tokens, proxy secrets, or `LD_PRELOAD`/`DYLD_*`.
   - **`work` vs `personal` AWS separation:** Live AWS tests continue to run manually in Kiro CLI outside Workbench (`architecture.md` §5.1 invariant 1).
4. **Explicit confirmation:** Interactive CLI confirmation displaying project, resolved repo path, executable path, exact fixed argv, and redacted environment policy before execution (or explicit `--confirm-exec` flag naming the expected `registration_revision`).
5. **Bounded execution & cleanup:** Use `executil.ConfigureProcessGroup`, `executil.BoundedBuffer` for combined stdout/stderr caps (`OnTruncate` cancels context + `SIGKILL` process group), hard deadline timer, and removal of temporary `TMPDIR`.

---

## 5. Freshness Binding to `Checkpoint.ObservedTests`

Every completed validator run creates an immutable `ObservedTest` attachment candidate ONLY when wired into checkpoint creation (`agw checkpoint` / validator workflow):

1. Capture pre-run and post-run offline Git `WorktreeFingerprint` (`internal/gitops`).
2. Compute `ObservedTest` (extending Phase 1's `handoff.ObservedTest` schema in `internal/handoff/types.go`, which currently supports `"not_run" | "observed" | "stale" | "unknown"` without `DurationMS`):
   - `Status`: `"passed"` (exit `0`, non-timed-out, un-truncated), `"failed"` (non-zero exit), or `"stale"` / `"untrusted"` if pre- vs post-run `WorktreeFingerprint` changed during execution (`changed_during_capture`), repo drifted, or output truncated.
   - `TestWorktreeFingerprint`: exact `WorktreeFingerprint` verified after run exit.
   - `ExitCode`, `CommandRef`, `DurationMS`, `ObservedAt`.
3. **Never auto-mark green when dirty/inconclusive:** Phase 1.2 updates `handoff.EvaluateObservedTestFreshness` so it downgrades `"passed"` (and `"observed"` / `"failed"` when stale) whenever `TestWorktreeFingerprint` mismatches the exported checkpoint's fingerprint or `CaptureComplete == false`.
4. **Output & DLP hygiene:** Full raw validator logs stay off canonical handoffs (either discarded or stored separately outside exports); `CommandRef` and any surfaced summary remain scanned by `internal/redaction` (`ScanArtifact` checks `ObservedTests[].CommandRef`).

---

## 6. Signoff Criteria Before Implementation Starts

Phase 1.2 code edits remain gated until the user confirms:
1. CLI-only registration & execution (`agw validator ...`) with zero HTTP run routes in Phase 1.2.
2. Exact fixed binary SHA-256 / inode pinning semantics for registered validators on WSL ext4 (vs system binaries updated by `apt`/Homebrew).
3. Maximum allowed validator timeout and bounded log retention policy (ephemeral exit/summary only vs private run logs under `~/.local/share/agent-workbench/<scope>/`).
