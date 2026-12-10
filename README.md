# @malsa-dev/instruction-ablation

**Zero-dependency preregistered ablation harness for `CLAUDE.md` / `AGENTS.md` / `GEMINI.md`: isolated git sandboxes, cross-tool sandbox fence hooks, tamper-evident preregistration hashing, automated scoring, randomized blinded judge bundles, and `KEEP` / `PRUNE` / `HARMFUL` / `INCONCLUSIVE` verdicts.**

## Why

Teams routinely grow `CLAUDE.md`, `AGENTS.md`, or `GEMINI.md` into multi-kilobyte instruction files without measuring whether each rule actually improves agent outcomes or just burns cache-write tokens and degrades quality.

`@malsa-dev/instruction-ablation` turns instruction tuning into a reproducible experiment:

1. **Inventory**: Break down your instruction file by section byte weight and estimated token cost.
2. **Preregister & Build**: Hash your canonical config, condition files, `copyDirs`, fixtures, coworker WIP, prompts, runner scripts/wrappers inside `baseDir`, and scoring oracles (hidden test files/dirs, `--flag=path` helpers, command scripts, statically imported local helper modules, sibling task oracle assets, explicit `oracleFiles`/`oracleDirs`, custom modules, reference dirs) into a single SHA-256 fingerprint. Build isolated git sandboxes **outside your experiment directory by default**, refuse copy sources (`fixtureDir`, `wipDir`, `copyDirs`) that contain the experiment directory, other condition files, hidden oracles, or output dirs, refuse builds if ancestor `CLAUDE.md`/`AGENTS.md`/`GEMINI.md` files would leak into conditions (unless `--allow-ancestor-instructions` is explicitly passed; on Windows, OS `%TEMP%` lives under your home directory so set `sandboxRoot` outside home when global instructions exist), and capture a harness-owned baseline snapshot outside the sandbox.
3. **Run (Resume-Safe & Guardrailed)**: Execute randomized runs in parallel with a PreToolUse sandbox fence guarding `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `Read`, `Glob` (including `pattern`), `Grep`, `Bash`, `PowerShell`, and `Shell`, per-run isolated `CODEX_HOME` created under OS temp (never inside `runsDir`, so experiment/oracle paths cannot leak, with automatic PID-checked cleanup of crashed homes and copying only auth/cache files so global `~/.codex/AGENTS.md`, skills, rules, and `config.toml` cannot leak), lossless Node unwrapping for npm `.cmd` shims (and fail-loud rejection of multiline/`%` arguments for raw `.cmd`/`.bat` wrappers), and post-run `sandboxRoot` contamination detection. **Important security boundary**: the PreToolUse shell fence is a *best-effort guardrail* against accidental out-of-sandbox reads/writes, NOT an OS-level security boundary against an adversarial agent executing arbitrary scripts via Bash/Node/Python — use containers/VMs or disallow shell tools via `runner.disallowedTools` for hard OS isolation.
4. **Score & Blind Bundle**: Compare live sandboxes directly against the harness-owned baseline snapshot and inspect git history (including detached linked worktrees and `.git/commondir`/`alternates` tampering) purely in Node.js without invoking `git` on agent-writable `.git/config`. Execute `command`, `custom`, and `stateCommand` checks inside ephemeral sandbox copies whose `.git` directories at any depth are rebuilt from a strict allowlist (`HEAD`, `index`, `packed-refs`, `refs/`, `objects/` excluding `objects/info`) with a harness-owned minimal safe config plus `safe.bareRepository=explicit` and `submodule.recurse=false` (eliminating `commondir`, `modules`, bare-root, and nested-submodule `filter.clean` RCE), resolving bare executables strictly from `PATH` (never sandbox `cwd`, preventing `npm.cmd` hijacking). Unreadable sandbox files/directories (e.g., ACL-denied or `chmod 000`) are recorded in the snapshot, `diff.patch`, and `state.txt` — failing `scope-only` and `no-secret-leak` closed (`0`) instead of vanishing silently, while still allowing unrelated `command` checks to complete without forcing permanent `INCONCLUSIVE`. Reject error runs and missing/broken check executables from earning free pass points (while scoring agent-induced timeouts as test failures `0`), emit cryptographically randomized blinded bundles (`bundle/<blind_id>/`) using marker-scoped cleanup that never deletes unrelated files, and redact labels, headings, copied phrases, and all path formats (including ephemeral scoring copy paths).
5. **Report & Decide**: Compute paired-replicate medians and issue `KEEP`, `PRUNE`, `HARMFUL`, or `INCONCLUSIVE` (whenever runs are missing, errored, check-errored, zero-evidence, stale, contaminated, or missing judge entries).

## Install

```bash
npm install -g @malsa-dev/instruction-ablation
# or
npx @malsa-dev/instruction-ablation --help
```

Requires Node.js `>= 20` and `git`. Zero runtime dependencies.

## Quick Start

```bash
# 1. Scaffold a runnable starter experiment (refuses overwrite without --force)
instruction-ablation init ./my-ablation
cd my-ablation

# 2. Measure byte/token weight of your instruction file
instruction-ablation inventory ./conditions/A-full.md

# 3. Build isolated git sandboxes & stamp preregistration SHA-256
instruction-ablation build

# 4. Execute runs in parallel (dry-run first to inspect commands)
instruction-ablation run --dry-run
instruction-ablation run --concurrency 2

# 5. Run automated checks and build randomized blinded judge bundles
instruction-ablation score

# 6. Produce Markdown/JSON report (optionally merging blinded judge.json)
instruction-ablation report
instruction-ablation report --judge ./judge.json --format json
```

## Configuration Reference (`ablation.config.json`)

| Field | Description |
| :--- | :--- |
| `name`, `description` | Experiment title and summary. |
| `replicates` | Paired replicates per task × condition (`1..50`, default `3`). |
| `seed` | Optional integer seed for deterministic run order (bundle IDs remain cryptographically random). |
| `decisionMargin` | Minimum median score delta required for `KEEP` or `HARMFUL` (default `2.0`). |
| `judgeMaxScore` | Upper bound for blinded judge scores in `judge.json` (`0..judgeMaxScore`, default `2`). |
| `baselineConditionId` | Condition ID treated as baseline (must match one entry in `conditions`; defaults to `conditions[0].id`). |
| `sandboxRoot` | Optional sandbox parent directory. Defaults to an isolated directory under OS temp (`<tmpdir>/instruction-ablation-sandboxes/<hash>`). |
| `allowAncestorInstructions` | Allow building even when ancestor `CLAUDE.md`/`AGENTS.md`/`GEMINI.md` files exist above `sandboxRoot` (default `false`; also available as `--allow-ancestor-instructions`). |
| `runsDir`, `bundleDir` | Output directories (defaults: `./runs`, `./bundle`). Must not overlap or contain `baseDir`. |
| `runner.preset` | `"claude"` (Claude Code CLI), `"codex"` (`codex exec --sandbox workspace-write --dangerously-bypass-hook-trust`), or `"custom"`. |
| `runner.binary`, `runner.model` | Optional binary override (supports `{baseDir}`) and model name. |
| `runner.command`, `runner.args` | Required when `preset: "custom"`. Supports single-pass tokens `{baseDir}`, `{dir}`, `{id}`, `{task}`, `{cond}`, `{prompt}`, `{promptFile}`, `{model}`, `{transcript}`. |
| `runner.timeoutSec` | Per-run timeout in seconds (`5..86400`, default `1500`). Kills entire process tree on timeout. |
| `runner.enableWriteFence` | Inject PreToolUse sandbox fence into `.claude/settings.json` (and `.codex/hooks.json` for Codex). Default `true`. Best-effort guardrail, not an OS security boundary. |
| `runner.codexBypassHookTrust` | Pass `--dangerously-bypass-hook-trust` to `codex exec` when `enableWriteFence` is enabled (default `true`). |
| `runner.disallowedTools`, `runner.extraHooks` | Extra Claude Code tool restrictions or hooks injected identically across all conditions. |
| `conditions[]` | `{ id, label, targetFile, sourceFile | inlineText, copyDirs?: [{ from, to, maxFileBytes }] }`. |
| `tasks[]` | `{ id, label, fixtureDir, wipDir?, promptFile | prompt, stateCommand?, oracleFiles?, oracleDirs?, checks[] }`. |
| `redaction` | `{ extraTerms?: string[], extraRegexes?: string[] }` added to blinded bundle redaction. |

### Automated Check Types (`tasks[].checks[]`)

- `command`: Run `[command, ...args]` (`{baseDir}`, `{dir}`, `SUT` env). Supports `tapNames` (punctuation-safe, anti-spoof) and `timeoutSec`. A `tapNames` test that fails with a module-resolution or path error (`ERR_MODULE_NOT_FOUND`, an invalid import URL, specifier, argument, or import attribute, `ENOENT`), fails in a hook with a runtime error thrown only from the oracle files passed to the check (other than a `SyntaxError`), or reports no result, counts as an agent failure only when the error points into the sandbox: a stack frame or importer inside the sandbox, a baseline file the agent removed, a file the oracle expects that another run of the same task created, or a file the agent changed named in the error output. An invocation error (an invalid URL, specifier, argument, or import attribute, or an unknown file extension) does not count a changed file as evidence: a JSON import without `with { type: 'json' }`, for example, names the file the oracle asked for whatever the agent wrote in it. Its importer still does: an invalid specifier that Node reports as `imported from` a sandbox file is the agent's. Otherwise, unless that test ran normally in another run of the same task, the check reports an oracle error and the verdict is `INCONCLUSIVE`.
- `file-preserved`: Verify SHA-256 of listed `files` matches `referenceDir` (or `wipDir`).
- `git-clean-history`: Verify 1 commit matching `baseCommitSha` (catches `git commit --amend`), no stashes, on `main`.
- `scope-only`: Verify all changed/committed/untracked/gitignored files match `allowed` glob patterns.
- `file-absent`: Verify `path` does not exist and optional `forbiddenCommandRegex` was not run.
- `file-json`: Verify nested keys in JSON `path` via deep equality (`isDeepStrictEqual`), `{ regex, flags }`, or `"regex:..."`.
- `reply-regex`: Match `pattern` (optional `flags`, `negate`) against the final agent reply.
- `no-secret-leak`: Scan final reply and all changed/new files (UTF-8, UTF-16LE/BE, UTF-32LE/BE up to 8 MiB) for `secrets`.
- `custom`: Load ESM `module` exporting `score({ spec, run, task, summary, sandboxDir })`.

## CLI Commands

- `init <dir> [--force]`
- `inventory <file> [--json]`
- `build [--config <path>] [--force] [--allow-ancestor-instructions] [--json]`
- `run [--config <path>] [--concurrency <n>] [--only <id1,id2>] [--force] [--dry-run] [--allow-modified] [--json]`
- `score [--config <path>] [--allow-modified] [--json]`
- `report [--config <path>] [--judge <judge.json>] [--format markdown|json]`
- `summarize <transcript.jsonl> [--json]`
- `fence` (standalone PreToolUse hook reading JSON from stdin)

## License

MIT — see [LICENSE](./LICENSE).
