# Agent Workbench user guide

This walkthrough uses a disposable Git repository, config directory, usage log, and Workbench state. Run the commands from the Agent Workbench checkout in a WSL2 Ubuntu terminal. See the [README Quickstart](../README.md#quickstart-v03) for Go, Node.js, npm, and Git prerequisites, and the [setup guide](setup.md) for port settings and the optional always-on service.

## Build and prepare a demo workspace

Install frontend dependencies once, then build the single binary.

```bash
npm --prefix web ci
make build
agw="$PWD/bin/agw"

demo_dir="$(mktemp -d)"
export AGW_STATE_DIR="$demo_dir/state"
mkdir -p "$demo_dir/repo/docs" "$demo_dir/config/agents" "$demo_dir/usage"
"$agw" doctor
```

Create a Git repository and commit the initial files. Use `##` headings to group tasks, `- [ ]` for open items, and `- [x]` for completed items. Put exact repository-relative paths in backticks so the board can match them to Git changes.

```bash
git -C "$demo_dir/repo" init -b main
git -C "$demo_dir/repo" config user.name "Workbench Demo"
git -C "$demo_dir/repo" config user.email "demo@example.invalid"
printf '# Demo repository\n' > "$demo_dir/repo/README.md"
cat > "$demo_dir/repo/TODO.md" <<'EOF'
# Tasks

## Documentation
- [ ] DEMO-1 Update `README.md`.
- [x] Create the demo plan in `docs/demo-spec.md`.
EOF
cat > "$demo_dir/repo/docs/demo-spec.md" <<'EOF'
# Demo plan

> **Status:** Draft
EOF
git -C "$demo_dir/repo" add README.md TODO.md docs/demo-spec.md
git -C "$demo_dir/repo" commit -m "Add the demo task and plan"
printf '\nThe demo has a pending documentation edit.\n' >> "$demo_dir/repo/README.md"
```

## Register the repository, config, and usage logs

Register the repo with the agents you want to hand off between. Limit the config root to the files the agents need. Usage registration points at a local log directory.

```bash
"$agw" project add --scope personal --name demo --path "$demo_dir/repo" \
  --agent codex-cli --agent claude-code

printf '# Demo rule\nKeep this repository local.\n' > "$demo_dir/config/agents/rule.md"
chmod 600 "$demo_dir/config/agents/rule.md"
"$agw" config add --scope personal --tool kiro-cli --surface wsl_cli \
  --path "$demo_dir/config" --include-glob 'agents/**'

printf '{"timestamp":"%s","session_id":"demo","model":"demo","usage":{"input_tokens":120,"output_tokens":30}}\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$demo_dir/usage/usage.jsonl"
"$agw" stats add-root --scope personal --tool generic-jsonl \
  --path "$demo_dir/usage" --label "Demo usage"
```

## Open the board and usage views

1. Run `"$agw" serve` and open `http://localhost:47821`. The Overview stays locked to local diagnostics.
2. Stop the server with Ctrl+C. Run `"$agw" serve --enable-personal-reads` and reload the page. This opt-in exposes personal-scope reads **and** personal-scope HTTP writes to any native caller that can reach the loopback port: checkpoint capture (`POST /api/v1/checkpoints`), revision-checked checkpoint notes updates (`PUT /api/v1/checkpoints/{id}/notes`), handoff preview and dirty-Git recovery (`POST /api/v1/handoffs/preview`, `POST /api/v1/handoffs/recover`), and Config Studio snapshot creation and restore previews (`POST /api/v1/config-roots/{id}/snapshots`, `POST /api/v1/config-roots/{id}/restore-preview`). Final handoff export approval/delivery (`agw handoff export`) and single-file config restore execution (`agw config restore --execute`) remain strictly CLI-only, along with registration/removal, validators, and GC. Enable this flag only when that local exposure is acceptable.
3. Find **demo** on Overview. Check its spec count and checklist progress. Select **Refresh Git status** to load the branch and changed-path count.
4. Select **Open Board**, then **Compare Git changes**. The open README task should show `README.md` as changed. If a different repo has no supported checklist, the board can supply a copyable `TODO.md` starter.
5. Open **Usage Stats** and choose **7d**. The demo log contributes one request with 120 input tokens and 30 output tokens.

The CLI equivalents for inspecting the board and usage are:

```bash
"$agw" board --scope personal --git --drift
"$agw" stats --scope personal --days 7
```

Use a second terminal for CLI commands while the server is running. From the checkout, set `agw="$PWD/bin/agw"` and export the same `AGW_STATE_DIR` as in the server terminal. Set `demo_dir` to the parent of that state directory if you need to edit the demo files.

## Create a handoff and export it

1. On Overview, select **Start Handoff** for **demo**. Confirm the project, enter `DEMO-1` as the task reference, and continue.
2. Pick `codex-cli` as the source and `claude-code` as the destination. Choose **Standard** and leave **Inherit policy** selected. Optionally enter an objective and a next step, then select **Generate handoff preview**.
3. Inspect the preview and redaction result. The wizard captures a checkpoint when needed. If it asks you to reconcile an uncertain write, check the stored records and select the intended candidate before resuming. In a notes conflict, use **Reload latest checkpoint** to retain your draft and retry against the latest revision.

The command below the preview includes the `hof_…` ID. In the CLI, use that ID to generate a reviewable export report:

```bash
handoff_id=hof_REPLACE_WITH_THE_ID_FROM_THE_PREVIEW
"$agw" handoff export --handoff "$handoff_id" --channel file --json
```

The first call prints the report and exits pending approval. Check that `scan_outcome` is `passed`, `blocked_by_policy` is false, and the destination is correct. If the report is clean and you approve this delivery, use its `red_…` ID:

```bash
report_id=red_REPLACE_WITH_THE_REPORT_ID
"$agw" handoff export --handoff "$handoff_id" --report "$report_id" --channel file --approve
```

Open the exported Markdown path printed by the CLI before sharing it. If notes or policy changed, generate a fresh preview and review its new report.

## Snapshot and restore a config file

Open **Config Studio** and choose the demo config root by its tool, surface, and path. Inspect `agents/rule.md`. Select **Create Snapshot** to capture eligible files, or run the CLI equivalent using the config ID shown in Config Studio:

```bash
config_id=cfg_REPLACE_WITH_THE_CONFIG_ROOT_ID
"$agw" config snapshot --id "$config_id" --reason "Before demo edit" --json
printf '\nA temporary edit.\n' >> "$demo_dir/config/agents/rule.md"
```

Inspect the edited file again and use **Restore preview** with the private snapshot. You can also request the preview from the CLI:

```bash
snapshot_id=snap_REPLACE_WITH_THE_SNAPSHOT_ID
"$agw" config restore --preview --id "$config_id" --file agents/rule.md \
  --source private_configs_git --snapshot "$snapshot_id" --json
```

Check the target path and diff. Stop the agent that uses the file before confirming the restore. Run the command from the preview, or substitute the displayed `rst_…` ID here:

```bash
preview_id=rst_REPLACE_WITH_THE_RESTORE_PREVIEW_ID
"$agw" config restore --execute --preview-id "$preview_id" --confirm-agent-stopped --json
cat "$demo_dir/config/agents/rule.md"
```

The original rule should be back, and the result includes the backup snapshot for the replaced file. Restore is limited to eligible existing files on supported filesystems. If an intentionally removed config directory still appears, review the root’s registered path before using the copyable `agw config remove --id` command.

## Try read-only MCP and inspect retention candidates

The MCP server uses stdio and is pinned to one scope. This example asks for its capabilities and available tools without starting an HTTP listener:

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' |
  "$agw" mcp serve --scope personal
```

GC defaults to reporting what it would remove. Inspect that report before considering `--apply`.

```bash
"$agw" gc --scope personal
```

Stop the foreground server when finished. Keep the demo directory if you want to inspect its outputs again. Unset `AGW_STATE_DIR` to return to your usual Workbench state.
